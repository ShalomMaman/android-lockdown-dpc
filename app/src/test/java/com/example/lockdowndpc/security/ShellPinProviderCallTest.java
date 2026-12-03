package com.example.lockdowndpc.security;

import android.content.ContentProvider;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.Settings;

import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.testing.MemoryPreferences;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowBinder;
import org.robolectric.shadows.ShadowSystemClock;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.time.Duration;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Drives the real provider entry point, caller check and PIN store together. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ShellPinProviderCallTest {
    private static final String PIN = "123456";
    private static final String WRONG_PIN = "000000";
    private static final String NEW_PIN = "654321";
    private static final int THRESHOLD = PinLockoutPolicy.FIRST_PENALTY_FAILURE;
    private static final String[] METHODS = {
            ShellPinProvider.METHOD_SET_INITIAL, ShellPinProvider.METHOD_VERIFY, ShellPinProvider.METHOD_REPLACE};
    private final Provider keystore = new TestKeyStoreProvider();
    private Context context;
    private SharedPreferences prefs;
    private ShellPinProvider provider;

    @Before
    public void attachProvider() {
        Security.addProvider(keystore);
        context = RuntimeEnvironment.getApplication();
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 1));
        prefs = context.getSharedPreferences("admin_security", Context.MODE_PRIVATE);
        provider = attached(context);
        ShadowBinder.setCallingUid(Process.SHELL_UID);
    }

    @After
    public void resetProcess() {
        Security.removeProvider(keystore.getName());
        ShadowBinder.reset();
        AdminPinStore.clearRecoveryGrant();
        AdminSession.lock();
    }

    @Test
    public void everyCallerExceptShellIsRefusedWithoutTouchingThePin() {
        setPin();
        var before = prefs.getAll();
        int[] refused = {Process.ROOT_UID, Process.SYSTEM_UID, Process.PHONE_UID, Process.myUid(),
                Process.FIRST_APPLICATION_UID, Process.SHELL_UID - 1, Process.SHELL_UID + 1,
                // The shell app id inside another Android user is a different UID.
                100_000 + Process.SHELL_UID, -1};
        for (int uid : refused) {
            ShadowBinder.setCallingUid(uid);
            for (String method : new String[]{METHODS[0], METHODS[1], METHODS[2], "unknown", null}) {
                for (Bundle extras : new Bundle[]{null, generatedNonce()}) {
                    Bundle result = provider.call(method, null, extras);
                    assertEquals("uid=" + uid, ShellPinProvider.STATUS_REFUSED_CALLER, status(result));
                    assertEquals(Set.of(ShellPinProvider.KEY_STATUS), result.keySet());
                }
            }
        }
        assertEquals(before, prefs.getAll());
    }

    @Test
    public void shellCanSetVerifyAndReplaceThePin() {
        assertEquals(ShellPinProvider.STATUS_NOT_CONFIGURED, status(verify(PIN)));

        Bundle set = setPin();
        assertNotNull(set.getString(ShellPinProvider.KEY_RECOVERY));
        assertEquals(ShellPinProvider.STATUS_PIN_EXISTS, status(call(METHODS[0], null, NEW_PIN)));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(verify(NEW_PIN)));

        Bundle replaced = call(METHODS[2], PIN, NEW_PIN);
        assertEquals(ShellPinProvider.STATUS_OK, status(replaced));
        assertNotNull(replaced.getString(ShellPinProvider.KEY_RECOVERY));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(NEW_PIN)));
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(verify(PIN)));
        assertFalse(AdminSession.isUnlocked());
    }

    @Test
    public void shellAttemptsHaveTheirOwnSmallBudget() {
        setPin();
        int limit = ShellPinGuard.SHELL_ATTEMPT_LIMIT;
        assertTrue(limit < THRESHOLD);
        for (int failure = 1; failure <= limit; failure++) {
            Bundle result = failure % 2 == 0 ? verify(WRONG_PIN) : call(METHODS[2], WRONG_PIN, NEW_PIN);
            assertEquals(ShellPinProvider.STATUS_MISMATCH, status(result));
            assertEquals(failure, prefs.getInt("pin_failures", -1));
        }
        // Spent: nothing more is compared, so the on-device counter stays below a penalty.
        assertEquals(ShellPinProvider.STATUS_SHELL_LOCKED, status(verify(PIN)));
        assertEquals(ShellPinProvider.STATUS_SHELL_LOCKED, status(call(METHODS[2], PIN, NEW_PIN)));
        assertEquals(limit, prefs.getInt("pin_failures", -1));

        // The on-device prompt still works and restores the shell budget.
        assertEquals(AdminPinStore.Status.SUCCESS, AdminPinStore.verify(context, PIN).status());
        assertEquals(0, prefs.getInt("pin_failures", -1));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
    }

    @Test
    public void verifyingBeforeAPinExistsDoesNotUseTheShellBudget() {
        for (int call = 0; call <= ShellPinGuard.SHELL_ATTEMPT_LIMIT; call++) {
            assertEquals(ShellPinProvider.STATUS_NOT_CONFIGURED, status(verify(PIN)));
        }
        setPin();
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
    }

    @Test
    public void shellStillHonoursTheSharedLockout() {
        setPin();
        for (int failure = 0; failure < THRESHOLD; failure++) {
            AdminPinStore.verify(context, WRONG_PIN);
        }
        assertLocked(verify(PIN));
        assertLocked(call(METHODS[2], PIN, NEW_PIN));

        ShadowSystemClock.advanceBy(Duration.ofMillis(PinLockoutPolicy.penaltyMillis(THRESHOLD)));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
        assertEquals(0, prefs.getInt("pin_failures", -1));
    }

    @Test
    public void recoveryCodesAreOnlyReturnedWhenAsked() {
        Bundle set = provider.call(METHODS[0], null, stage(provider, METHODS[0], PIN, new Bundle()));
        assertEquals(Set.of(ShellPinProvider.KEY_STATUS), set.keySet());
        assertEquals(ShellPinProvider.STATUS_OK, status(set));
        Bundle replaced = provider.call(METHODS[2], null, stage(provider, METHODS[2], PIN + "\n" + NEW_PIN, new Bundle()));
        assertEquals(Set.of(ShellPinProvider.KEY_STATUS), replaced.keySet());
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(NEW_PIN)));
        assertNull(prefs.getString("recovery_salt", null));

        Bundle revealed = call(METHODS[2], NEW_PIN, NEW_PIN);
        assertNotNull(AdminPinStore.verify(
                context, revealed.getString(ShellPinProvider.KEY_RECOVERY)).recoveryGrant());
    }

    @Test
    public void theBridgeCanBeTurnedOffAndOnlyTheDeviceCanTurnItBackOn() {
        setPin();
        assertEquals(ShellPinProvider.STATUS_OK, status(call(ShellPinProvider.METHOD_DISABLE, null, null)));
        var before = prefs.getAll();
        for (String method : METHODS) {
            String current = ShellPinProvider.METHOD_REPLACE.equals(method) ? PIN : null;
            assertEquals(ShellPinProvider.STATUS_DISABLED, status(call(method, current, NEW_PIN)));
        }
        assertEquals(before, prefs.getAll());
        assertEquals(ShellPinProvider.STATUS_CONSOLE_SESSION_REQUIRED,
                status(call(ShellPinProvider.METHOD_ENABLE, PIN, null)));
        // A component re-enabled from the shell does not bypass the stored switch.
        assertEquals(ShellPinProvider.STATUS_DISABLED, status(call(attached(context), METHODS[1], null, PIN)));

        assertEquals(AdminPinStore.Status.SUCCESS, AdminPinStore.verifyAndUnlock(context, PIN).status());
        assertEquals(ShellPinProvider.STATUS_OK, status(call(ShellPinProvider.METHOD_ENABLE, null, null)));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
    }

    @Test
    public void shellCannotUseTheRecoveryCode() {
        String recovery = setPin().getString(ShellPinProvider.KEY_RECOVERY);
        String verifier = prefs.getString("pin_verifier", null);
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(verify(recovery)));
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(call(METHODS[2], recovery, NEW_PIN)));
        assertNull(AdminPinStore.getRecoveryGrant(context));
        assertEquals(verifier, prefs.getString("pin_verifier", null));
    }

    @Test
    public void aGrantTheConsoleOpensRightAfterAShellAttemptIsKept() {
        String recovery = setPin().getString(ShellPinProvider.KEY_RECOVERY);
        for (String method : new String[]{METHODS[1], METHODS[2]}) {
            AdminPinStore.RecoveryGrant[] console = new AdminPinStore.RecoveryGrant[1];
            var store = new ShellPinProvider.AndroidPinStore(context) {
                @Override
                public AdminPinStore.Verification verify(String pin) {
                    var result = super.verify(pin);
                    console[0] = AdminPinStore.verify(context, recovery).recoveryGrant();
                    return result;
                }

                @Override
                public AdminPinStore.ReplaceResult replaceWithCurrent(String current, String pin) {
                    var result = super.replaceWithCurrent(current, pin);
                    console[0] = AdminPinStore.verify(context, recovery).recoveryGrant();
                    return result;
                }
            };
            String pin = METHODS[1].equals(method) ? recovery : NEW_PIN;
            assertEquals(ShellPinProvider.STATUS_MISMATCH, ShellPinProvider.handleCall(
                    Process.SHELL_UID, method, recovery, pin, store).status());
            assertNotNull(method, console[0]);
            assertSame(method, console[0], AdminPinStore.getRecoveryGrant(context));
            AdminPinStore.clearRecoveryGrant();
        }
    }

    @Test
    public void onlyASuccessfulReplacementLocksAnOpenConsoleSession() {
        setPin();
        AdminSession.unlock();
        verify(PIN);
        verify(WRONG_PIN);
        call(METHODS[2], WRONG_PIN, NEW_PIN);
        call(METHODS[2], PIN, "invalid");
        assertTrue(AdminSession.isUnlocked());

        assertEquals(ShellPinProvider.STATUS_OK, status(call(METHODS[2], PIN, NEW_PIN)));
        assertFalse(AdminSession.isUnlocked());
        // The session the old PIN opened cannot overwrite the new PIN.
        assertFalse(AdminPinStore.replacePin(context, PIN));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(NEW_PIN)));
    }

    @Test
    public void aConsoleRotationPendingAcrossAShellReplacementKeepsTheShellsCode() {
        setPin();
        AdminSession.unlock();
        long session = AdminSession.activeGeneration();
        String code = call(METHODS[2], PIN, NEW_PIN).getString(ShellPinProvider.KEY_RECOVERY);
        assertNull(AdminPinStore.rotateRecoveryCode(context, session));
        assertNotNull(AdminPinStore.verify(context, code).recoveryGrant());
    }

    @Test
    public void replacingThePinWithItselfRotatesTheRecoveryCode() {
        String old = setPin().getString(ShellPinProvider.KEY_RECOVERY);
        Bundle replaced = call(METHODS[2], PIN, PIN);
        assertEquals(ShellPinProvider.STATUS_OK, status(replaced));
        assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(PIN)));
        assertEquals(AdminPinStore.Status.INVALID, AdminPinStore.verify(context, old).status());
        assertNotNull(AdminPinStore.verify(
                context, replaced.getString(ShellPinProvider.KEY_RECOVERY)).recoveryGrant());
    }

    @Test
    public void pinChangesAreAuditedOnDiskBeforeTheCallReturns() {
        MemoryPreferences audit = new MemoryPreferences(Map.of());
        audit.failCommit = false;
        // This store has no asynchronous apply().
        Context audited = withStore("admin_audit", audit.preferences());
        provider = attached(audited);
        setPin();
        assertEquals(ShellPinProvider.STATUS_OK, status(call(METHODS[2], PIN, NEW_PIN)));
        audit.restart();
        assertEquals(List.of(AuditEvent.PIN_SET.code(), AuditEvent.PIN_REPLACED.code()),
                AuditLog.codes(audited).stream().map(AuditLog.CodeEntry::code).toList());
    }

    @Test
    public void aFailedAuditWriteDoesNotFailTheCompletedPinChange() {
        for (boolean throwing : new boolean[]{false, true}) {
            assertTrue(prefs.edit().clear().commit());
            MemoryPreferences audit = new MemoryPreferences(Map.of());
            audit.throwBeforeCommit = throwing;
            provider = attached(withStore("admin_audit", audit.preferences()));
            assertNotNull(setPin().getString(ShellPinProvider.KEY_RECOVERY));
            Bundle replaced = call(METHODS[2], PIN, NEW_PIN);
            assertEquals(ShellPinProvider.STATUS_OK, status(replaced));
            assertNotNull(replaced.getString(ShellPinProvider.KEY_RECOVERY));
            assertEquals(ShellPinProvider.STATUS_MATCH, status(verify(NEW_PIN)));
        }
    }

    @Test
    public void aRecoveryCodeThatCannotBeSavedIsReportedAsSuch() {
        MemoryPreferences failing = new MemoryPreferences(Map.of());
        failing.beforeCommit = keys -> failing.failCommit = keys.contains("recovery_salt");
        provider = attached(withStore("admin_security", failing.preferences()));
        Bundle result = call(METHODS[0], null, PIN);
        assertEquals(ShellPinProvider.STATUS_PIN_SAVED_RECOVERY_FAILED, status(result));
        assertEquals("recovery-code-save-failed", result.getString(ShellPinProvider.KEY_CODE));
        assertEquals(Set.of(ShellPinProvider.KEY_STATUS, ShellPinProvider.KEY_CODE), result.keySet());

        Security.removeProvider(keystore.getName());
        assertEquals("recovery-code-create-failed", assertThrows(SecurityException.class,
                () -> AdminPinStore.rotateRecoveryCode(context)).getMessage());
    }

    @Test
    public void shellCannotReplaceWhileTheConsoleHoldsARecoveryGrant() {
        String recovery = setPin().getString(ShellPinProvider.KEY_RECOVERY);
        var grant = AdminPinStore.verify(context, recovery).recoveryGrant();
        assertNotNull(grant);
        assertError("verify-failed", call(METHODS[2], PIN, NEW_PIN));
        assertEquals(grant, AdminPinStore.getRecoveryGrant(context));
    }

    @Test
    public void shellIsRefusedOutsideLocalPinMode() {
        setPin();
        var before = prefs.getAll();
        assertTrue(context.getSharedPreferences("management_mode", Context.MODE_PRIVATE)
                .edit().putString("mode", "ENROLLING").commit());
        assertError("verify-failed", verify(PIN));
        assertError("verify-failed", call(METHODS[2], PIN, NEW_PIN));
        assertEquals(before, prefs.getAll());

        assertTrue(prefs.edit().clear().commit());
        assertEquals(ShellPinProvider.STATUS_REFUSED, status(call(METHODS[0], null, PIN)));
        assertEquals(Map.of(), prefs.getAll());
    }

    @Test
    public void unknownMethodsAreRefusedWithoutTouchingThePin() {
        setPin();
        var before = prefs.getAll();
        for (String method : new String[]{null, "", "reset", "VERIFY", "verify ", "x".repeat(100_000)}) {
            assertError("unknown-method", provider.call(method, null, null));
        }
        assertEquals(before, prefs.getAll());
    }

    @Test
    public void missingArgumentsAreRefusedWithoutUsingAnAttempt() {
        Bundle wrongType = new Bundle();
        wrongType.putInt(ShellPinTransfer.EXTRA_NONCE, 1);
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[0], null, wrongType)));
        assertFalse(AdminPinStore.hasPin(context));

        setPin();
        var before = prefs.getAll();
        for (Bundle missing : new Bundle[]{null, new Bundle(), wrongType}) {
            assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], null, missing)));
            assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[2], null, missing)));
        }
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], PIN, null)));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(call(METHODS[2], PIN, null)));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(call(METHODS[2], null, NEW_PIN)));
        assertEquals(before, prefs.getAll());
    }

    @Test
    public void overlongGuessWithinTransferBoundStillUsesAnAttempt() {
        String pin = "1234567890123";
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(call(METHODS[0], null, pin)));
        assertFalse(AdminPinStore.hasPin(context));

        setPin();
        String verifier = prefs.getString("pin_verifier", null);
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(call(METHODS[2], PIN, pin)));
        assertEquals(0, prefs.getInt("pin_failures", -1));
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(verify(pin)));
        assertEquals(1, prefs.getInt("pin_failures", -1));
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(call(METHODS[2], pin, NEW_PIN)));
        assertEquals(2, prefs.getInt("pin_failures", -1));
        assertEquals(verifier, prefs.getString("pin_verifier", null));
    }

    @Test
    public void aNonceIsConsumedEvenWhenThePinIsWrong() {
        setPin();
        Bundle transfer = stage(provider, METHODS[1], WRONG_PIN, new Bundle());
        assertEquals(ShellPinProvider.STATUS_MISMATCH, status(provider.call(METHODS[1], null, transfer)));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], null, transfer)));
        assertEquals(1, prefs.getInt("pin_failures", -1));
    }

    @Test
    public void aNonceExpiresAndCannotBeUsedForAnotherMethod() {
        Bundle expired = stage(provider, METHODS[0], PIN, new Bundle());
        ShadowSystemClock.advanceBy(Duration.ofMillis(ShellPinTransfer.TTL_MILLIS));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[0], null, expired)));

        Bundle otherMethod = stage(provider, METHODS[0], PIN, new Bundle());
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], null, otherMethod)));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[0], null, otherMethod)));
        assertFalse(AdminPinStore.hasPin(context));
    }

    @Test
    public void oversizedAndMalformedTransfersAreDiscarded() {
        setPin();
        var before = prefs.getAll();
        for (String payload : List.of("1".repeat(ShellPinTransfer.MAX_BYTES) + "\n", PIN + "\n" + NEW_PIN + "\n",
                "", PIN)) {
            Bundle transfer = stageBytes(provider, METHODS[1], payload, new Bundle());
            assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], null, transfer)));
            assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[1], null, transfer)));
        }
        assertEquals(before, prefs.getAll());
    }

    @Test
    public void nonShellCannotOpenTheWritePipeOrConsumeAStagedPin() {
        Bundle transfer = stage(provider, METHODS[0], PIN, new Bundle());
        ShadowBinder.setCallingUid(Process.ROOT_UID);
        assertThrows(SecurityException.class, () -> provider.openFile(transferUri(METHODS[0], generatedNonce()), "w"));
        assertEquals(ShellPinProvider.STATUS_REFUSED_CALLER, status(provider.call(METHODS[0], null, transfer)));
        ShadowBinder.setCallingUid(Process.SHELL_UID);
        assertEquals(ShellPinProvider.STATUS_OK, status(provider.call(METHODS[0], null, transfer)));
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[0], null, transfer)));
    }

    @Test
    public void legacyExtrasAreRefusedAndDiscardTheSuppliedTransfer() {
        Bundle transfer = stage(provider, METHODS[0], PIN, new Bundle());
        transfer.putString(ShellPinProvider.EXTRA_PIN, PIN);
        assertEquals(ShellPinTransfer.STATUS_STDIN_REQUIRED, status(provider.call(METHODS[0], null, transfer)));
        transfer.remove(ShellPinProvider.EXTRA_PIN);
        assertEquals(ShellPinProvider.STATUS_INVALID_PIN, status(provider.call(METHODS[0], null, transfer)));
        assertFalse(AdminPinStore.hasPin(context));
    }

    @Test
    public void shellAttemptsAreRefusedWhenTheyCannotBeCharged() {
        setPin();
        MemoryPreferences failing = new MemoryPreferences(prefs.getAll());
        SharedPreferences store = failing.preferences();
        ShellPinProvider faulted = attached(withStore("admin_security", store));
        String verifier = store.getString("pin_verifier", null);
        assertError("verify-failed", call(faulted, METHODS[1], null, PIN));
        assertError("verify-failed", call(faulted, METHODS[2], PIN, NEW_PIN));
        assertEquals(verifier, store.getString("pin_verifier", null));

        failing.failCommit = false;
        assertEquals(ShellPinProvider.STATUS_MATCH,
                status(call(faulted, METHODS[1], null, PIN)));
    }

    @Test
    public void anUnavailableKeystoreIsReportedWithoutUsingAnAttempt() {
        setPin();
        var before = prefs.getAll();
        Security.removeProvider(keystore.getName());
        assertError("verify-failed", verify(PIN));
        assertEquals(before, prefs.getAll());

        assertTrue(prefs.edit().clear().commit());
        assertError("admin-pin-save-failed", call(METHODS[0], null, PIN));
        assertFalse(AdminPinStore.hasPin(context));
    }

    @Test
    public void aProviderWithoutAContextIsRefused() {
        assertError("context-unavailable", new ShellPinProvider().call(METHODS[1], null, null));
    }

    private Context withStore(String replaced, SharedPreferences store) {
        return new ContextWrapper(context) {
            @Override
            public Context getApplicationContext() {
                return this;
            }

            @Override
            public SharedPreferences getSharedPreferences(String name, int mode) {
                return replaced.equals(name) ? store : super.getSharedPreferences(name, mode);
            }
        };
    }

    private static ShellPinProvider attached(Context context) {
        // Robolectric models a pipe with two descriptors over a temporary file.
        ShellPinProvider provider = new ShellPinProvider(new ShellPinTransfer(reader -> true));
        provider.attachInfo(context, null);
        return provider;
    }

    private Bundle setPin() {
        Bundle result = call(METHODS[0], null, PIN);
        assertEquals(ShellPinProvider.STATUS_OK, status(result));
        return result;
    }

    private Bundle verify(String pin) {
        return call(METHODS[1], null, pin);
    }

    private Bundle call(String method, String current, String pin) {
        return call(provider, method, current, pin);
    }

    private static Bundle call(ShellPinProvider provider, String method, String current, String pin) {
        Bundle extras = new Bundle();
        extras.putBoolean(ShellPinProvider.EXTRA_REVEAL_RECOVERY, true);
        if (pin != null) {
            String payload = current == null ? pin : current + "\n" + pin;
            stage(provider, method, payload, extras);
        }
        return provider.call(method, null, extras);
    }

    static Bundle stage(ContentProvider target, String method, String payload, Bundle extras) {
        return stageBytes(target, method, payload + "\n", extras);
    }

    private static Bundle stageBytes(ContentProvider target, String method, String payload, Bundle extras) {
        extras.putAll(generatedNonce());
        try (OutputStream stream = new ParcelFileDescriptor.AutoCloseOutputStream(
                target.openFile(transferUri(method, extras), "w"))) {
            stream.write(payload.getBytes(StandardCharsets.US_ASCII));
        } catch (IOException exception) {
            throw new AssertionError(exception);
        }
        return extras;
    }

    private static Bundle generatedNonce() {
        Bundle bundle = new Bundle();
        bundle.putString(ShellPinTransfer.EXTRA_NONCE, UUID.randomUUID().toString().replace("-", ""));
        return bundle;
    }

    private static Uri transferUri(String method, Bundle extras) {
        return Uri.parse("content://provider/pin/" + method + "/" + extras.getString(ShellPinTransfer.EXTRA_NONCE));
    }

    private static String status(Bundle result) {
        return result.getString(ShellPinProvider.KEY_STATUS);
    }

    private static void assertError(String code, Bundle result) {
        assertEquals(ShellPinProvider.STATUS_ERROR, status(result));
        assertEquals(code, result.getString(ShellPinProvider.KEY_CODE));
        assertEquals(Set.of(ShellPinProvider.KEY_STATUS, ShellPinProvider.KEY_CODE), result.keySet());
    }

    private static void assertLocked(Bundle result) {
        assertEquals(ShellPinProvider.STATUS_LOCKED, status(result));
        assertEquals(PinLockoutPolicy.penaltyMillis(THRESHOLD),
                result.getLong(ShellPinProvider.KEY_REMAINING_MILLIS));
    }

    /** The JVM has no AndroidKeyStore; this one always holds a fixed test key. */
    public static final class TestKeyStoreProvider extends Provider {
        public TestKeyStoreProvider() {
            super("ShellPinProviderCallTest", 1.0, "Fixed HMAC key for tests");
            put("KeyStore.AndroidKeyStore", TestKeyStore.class.getName());
        }
    }

    public static final class TestKeyStore extends KeyStoreSpi {
        @Override
        public Key engineGetKey(String alias, char[] password) {
            return new SecretKeySpec(new byte[32], "HmacSHA256");
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return true;
        }

        @Override
        public void engineLoad(InputStream stream, char[] password) {}

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            return null;
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            return null;
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            return null;
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetCertificateEntry(String alias, Certificate certificate) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineDeleteEntry(String alias) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.emptyEnumeration();
        }

        @Override
        public int engineSize() {
            return 1;
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return true;
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            return false;
        }

        @Override
        public String engineGetCertificateAlias(Certificate certificate) {
            return null;
        }

        @Override
        public void engineStore(OutputStream stream, char[] password) {
            throw new UnsupportedOperationException();
        }
    }
}
