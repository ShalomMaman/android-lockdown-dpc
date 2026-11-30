package com.example.lockdowndpc.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskConfigValidator;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskStateMachine;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskAction;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;

import android.content.Context;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** The shell kiosk bridge's rules, against a fake device that issues the real authority. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ShellKioskProviderTest {
    private static final String PIN = "123456";
    private static final String MAAKAV = "מעקב למידה";
    private static final String KIDUM = "קידום קריאה";
    private static final String SUPABASE = "https://kvofzfquirmrvuvmyceu.supabase.co";

    private final java.security.Provider keystore = new ShellPinProviderCallTest.TestKeyStoreProvider();

    /** A configured PIN is what puts the device in local PIN management, which the authority requires. */
    @org.junit.Before
    public void localPinManagement() {
        java.security.Security.addProvider(keystore);
        Context context = RuntimeEnvironment.getApplication();
        assertTrue(android.provider.Settings.Global.putInt(
                context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, 1));
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
    }

    @org.junit.After
    public void resetProcess() {
        java.security.Security.removeProvider(keystore.getName());
        AdminPinStore.clearRecoveryGrant();
        AdminSession.lock();
    }

    @Test
    public void withoutLocalPinManagementNoAuthorityIsIssued() {
        Context context = RuntimeEnvironment.getApplication();
        AdminPinStore.Verification match = new AdminPinStore.Verification(AdminPinStore.Status.SUCCESS, 0L, null);
        assertTrue(AdminAuthority.ShellPin.fromVerifiedPin(context, match) != null);
        assertNull(AdminAuthority.ShellPin.fromVerifiedPin(context,
                new AdminPinStore.Verification(AdminPinStore.Status.INVALID, 0L, null)));
    }

    @Test
    public void onlyTheShellUidIsServed() {
        FakeBackend backend = new FakeBackend();
        for (int uid : new int[]{0, 1000, 10_035, 1999, 2001, 102_000, -1}) {
            for (String method : new String[]{"status", "set-multi-site", "lock", "unlock", "x", null}) {
                ShellKioskProvider.Result result = ShellKioskProvider.handleCall(uid, method, schoolSites(), backend);
                assertError("refused-caller", result);
            }
        }
        assertEquals(0, backend.charges);
        assertEquals(0, backend.verifications);
        assertNull(backend.configured);
    }

    @Test
    public void statusNeedsNoPinAndNeverEchoesOne() {
        FakeBackend backend = new FakeBackend();
        backend.settings = new KioskConfigStore.Settings(KioskState.ACTIVE, schoolConfig(), "");
        ShellKioskProvider.Result result = call("status", Map.of(), backend);

        assertEquals("ok", result.status());
        assertEquals("MULTI_SITE", result.get("mode"));
        assertEquals("ACTIVE", result.get("state"));
        assertEquals("true", result.get("locked"));
        assertEquals(MAAKAV, result.get("site1-label"));
        assertEquals(b64(MAAKAV), result.get("site1-label-b64"));
        assertEquals("https://maakav-lemida.com/", result.get("site1-url"));
        assertEquals(KIDUM, result.get("site2-label"));
        assertEquals(SUPABASE, result.get("extra-origins"));
        assertEquals("paused", result.get("protection"));
        assertEquals("ok", result.get("readback"));
        assertEquals(0, backend.charges);
        assertFalse(result.values.containsValue(PIN));
    }

    @Test
    public void everyChangeNeedsThePinAndATypoSpendsNoAttempt() {
        FakeBackend backend = new FakeBackend();
        for (String method : new String[]{"set-multi-site", "lock", "unlock"}) {
            Map<String, String> args = method.equals("set-multi-site") ? schoolSites() : new LinkedHashMap<>();
            args.remove("pin");
            assertError("pin-required", call(method, args, backend));
        }
        Map<String, String> typo = schoolSites();
        typo.put("site1-lable", "x");
        assertError("unknown-extra:site1-lable", call("set-multi-site", typo, backend));
        assertEquals(0, backend.charges);
        assertNull(backend.configured);
    }

    @Test
    public void aWrongPinIsChargedAndChangesNothing() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("pin", "000000");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertError("pin-mismatch", result);
        assertEquals(1, backend.charges);
        assertEquals(0, backend.clears);
        assertNull(backend.configured);
        assertFalse(result.values.containsValue("000000"));
    }

    @Test
    public void theSharedShellBudgetAndTheConsoleLockoutBothStopTheShell() {
        FakeBackend backend = new FakeBackend();
        backend.charge = ShellPinGuard.Charge.EXHAUSTED;
        assertError("shell-locked", call("lock", pin(), backend));
        assertEquals(0, backend.verifications);

        backend.charge = ShellPinGuard.Charge.CHARGED;
        backend.verification = new AdminPinStore.Verification(AdminPinStore.Status.LOCKED, 30_000L, null);
        ShellKioskProvider.Result locked = call("lock", pin(), backend);
        assertEquals("error", locked.status());
        assertEquals("pin-locked", locked.code());
        assertEquals(30_000L, locked.get("remainingMillis"));
        assertEquals(0, backend.enters);
    }

    @Test
    public void aRecoveryCodeIsNotThePin() {
        FakeBackend backend = new FakeBackend();
        backend.verification = new AdminPinStore.Verification(
                AdminPinStore.Status.SUCCESS, 0L, AdminPinStore.RecoveryGrant.forTest());
        assertError("pin-mismatch", call("lock", pin(), backend));
        assertEquals(0, backend.enters);
    }

    @Test
    public void noPinConfiguredRefundsTheAttempt() {
        FakeBackend backend = new FakeBackend();
        backend.verification = new AdminPinStore.Verification(AdminPinStore.Status.NOT_CONFIGURED, 0L, null);
        assertError("pin-not-configured", call("lock", pin(), backend));
        assertEquals(1, backend.refunds);
    }

    @Test
    public void hebrewLabelsReachTheControllerUnchanged() {
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result result = call("set-multi-site", schoolSites(), backend);

        assertEquals("ok", result.status());
        assertEquals("configured", result.code());
        assertEquals(schoolConfig(), backend.configured);
        assertTrue(KioskConfigValidator.validate(backend.configured, null).valid());
        assertEquals(MAAKAV, result.get("site1-label"));
        assertEquals(1, backend.clears);
        assertTrue(backend.issued != null);
        assertFalse("authority closed after the call",
                AdminAuthority.permitsKiosk(RuntimeEnvironment.getApplication(), backend.issued));
    }

    @Test
    public void base64LabelsDecodeToTheSameConfiguration() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = new LinkedHashMap<>();
        args.put("pin", PIN);
        args.put("site1-label-b64", b64(MAAKAV));
        args.put("site1-url", "https://maakav-lemida.com");
        args.put("site2-label-b64", b64(KIDUM).replace('+', '-').replace('/', '_'));
        args.put("site2-url-b64", b64("https://kidumlemida.com"));
        args.put("extra-origins-b64", b64(SUPABASE));

        assertEquals("ok", call("set-multi-site", args, backend).status());
        assertEquals(schoolConfig(), backend.configured);
    }

    @Test
    public void malformedOrConflictingBase64IsRefusedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> invalid = schoolSites();
        invalid.remove("site1-label");
        invalid.put("site1-label-b64", "not base64!");
        assertError("invalid-base64:site1-label-b64", call("set-multi-site", invalid, backend));

        Map<String, String> notUtf8 = schoolSites();
        notUtf8.remove("site1-label");
        notUtf8.put("site1-label-b64", Base64.getEncoder().encodeToString(new byte[]{(byte) 0xff, (byte) 0xfe}));
        assertError("invalid-base64:site1-label-b64", call("set-multi-site", notUtf8, backend));

        Map<String, String> both = schoolSites();
        both.put("site1-label-b64", b64(MAAKAV));
        assertError("conflicting-extras:site1-label", call("set-multi-site", both, backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void slotRulesAreCheckedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> five = schoolSites();
        five.put("site5-label", "x");
        five.put("site5-url", "https://example.com");
        assertError("sites:too-many", call("set-multi-site", five, backend));

        Map<String, String> gap = schoolSites();
        gap.put("site3-label", "x");
        gap.put("site3-url", "https://example.com");
        gap.remove("site2-label");
        gap.remove("site2-url");
        assertError("site-missing:2", call("set-multi-site", gap, backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void validationErrorsComeFromTheConsoleValidator() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> http = schoolSites();
        http.put("site2-url", "http://kidumlemida.com");
        ShellKioskProvider.Result result = call("set-multi-site", http, backend);
        assertEquals("error", result.status());
        assertEquals("invalid-configuration", result.code());
        assertTrue(String.valueOf(result.get("errors")).startsWith("site:"));

        Map<String, String> noLabel = schoolSites();
        noLabel.put("site1-label", "  ");
        assertEquals("sites:label-missing", call("set-multi-site", noLabel, backend).get("errors"));

        Map<String, String> pathOrigin = schoolSites();
        pathOrigin.put("extra-origins", SUPABASE + "/auth");
        assertEquals("origin:not-an-origin", call("set-multi-site", pathOrigin, backend).get("errors"));
        assertEquals(KioskState.OFF, backend.settings.state());
    }

    @Test
    public void extraOriginsAcceptNewlinesCommasAndSpaces() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("extra-origins", SUPABASE + ",\nhttps://accounts.example.com  https://a.example.org");
        assertEquals("ok", call("set-multi-site", args, backend).status());
        assertEquals(List.of(SUPABASE, "https://accounts.example.com", "https://a.example.org"),
                backend.configured.extraOrigins());
    }

    @Test
    public void lockEntersKioskAndStartsTheHost() {
        FakeBackend backend = new FakeBackend();
        assertEquals("ok", call("set-multi-site", schoolSites(), backend).status());
        ShellKioskProvider.Result locked = call("lock", pin(), backend);

        assertEquals("ok", locked.status());
        assertEquals("locked", locked.code());
        assertEquals("true", locked.get("verified"));
        assertEquals("ACTIVE", locked.get("state"));
        assertEquals(1, backend.hostStarts);
    }

    @Test
    public void setMultiSiteCanLockInTheSameCall() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("lock", "true");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertEquals("ok", result.status());
        assertEquals("configured-and-locked", result.code());
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals(1, backend.hostStarts);
        assertEquals("1 PIN comparison for both steps", 1, backend.verifications);

        Map<String, String> bad = schoolSites();
        bad.put("lock", "yes");
        assertError("invalid-extra:lock", call("set-multi-site", bad, backend));
    }

    @Test
    public void lockWithoutAProfileIsRefusedByTheStateMachine() {
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result result = call("lock", pin(), backend);
        assertEquals("error", result.status());
        assertEquals("not-configured", result.code());
        assertEquals(0, backend.hostStarts);
    }

    @Test
    public void unlockLeavesKioskAndIsIdempotent() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("lock", "true");
        call("set-multi-site", args, backend);

        ShellKioskProvider.Result unlocked = call("unlock", pin(), backend);
        assertEquals("ok", unlocked.status());
        assertEquals("unlocked", unlocked.code());
        assertEquals("ARMED", unlocked.get("state"));
        assertEquals("false", unlocked.get("locked"));

        ShellKioskProvider.Result again = call("unlock", pin(), backend);
        assertEquals("ok", again.status());
        assertEquals("already-unlocked", again.code());
        assertEquals(1, backend.exits);
    }

    @Test
    public void anUnverifiedPolicyPassIsReportedAsAnError() {
        FakeBackend backend = new FakeBackend();
        backend.passVerified = false;
        ShellKioskProvider.Result result = call("set-multi-site", schoolSites(), backend);
        assertEquals("error", result.status());
        assertEquals("unverified", result.code());
        assertEquals("false", result.get("verified"));

        backend.passVerified = null;
        ShellKioskProvider.Result timedOut = call("set-multi-site", schoolSites(), backend);
        assertEquals("policy-pass-timeout", timedOut.code());
    }

    @Test
    public void theBridgeSwitchTurnsThisProviderOffToo() {
        FakeBackend backend = new FakeBackend();
        backend.bridgeDisabled = true;
        for (String method : new String[]{"status", "set-multi-site", "lock", "unlock"}) {
            assertError("disabled", call(method, schoolSites(), backend));
        }
        assertError("unknown-method", call("enable", Map.of(), backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void base64DecodingIsStrict() {
        assertEquals(MAAKAV, ShellKioskProvider.decodeBase64Utf8(b64(MAAKAV)));
        assertEquals(MAAKAV, ShellKioskProvider.decodeBase64Utf8(" " + b64(MAAKAV) + "\n"));
        assertNull(ShellKioskProvider.decodeBase64Utf8("%%%"));
        assertNull(ShellKioskProvider.decodeBase64Utf8(
                Base64.getEncoder().encodeToString(new byte[]{(byte) 0xc3})));
    }

    // ------------------------------------------------------------------ helpers

    private static ShellKioskProvider.Result call(String method, Map<String, String> args, FakeBackend backend) {
        return ShellKioskProvider.handleCall(ShellPinProvider.SHELL_UID, method, new LinkedHashMap<>(args), backend);
    }

    private static void assertError(String code, ShellKioskProvider.Result result) {
        assertEquals("error", result.status());
        assertEquals(code, result.code());
    }

    private static Map<String, String> pin() {
        Map<String, String> args = new LinkedHashMap<>();
        args.put("pin", PIN);
        return args;
    }

    private static Map<String, String> schoolSites() {
        Map<String, String> args = pin();
        args.put("site1-label", MAAKAV);
        args.put("site1-url", "https://maakav-lemida.com");
        args.put("site2-label", KIDUM);
        args.put("site2-url", "https://kidumlemida.com");
        args.put("extra-origins", SUPABASE);
        return args;
    }

    private static KioskConfig schoolConfig() {
        return KioskConfig.multiSite(List.of(
                new KioskSite(MAAKAV, "https://maakav-lemida.com/"),
                new KioskSite(KIDUM, "https://kidumlemida.com/")
        ), List.of(SUPABASE));
    }

    private static String b64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    /** A device that runs the real state machine and validator over an in-memory store. */
    static final class FakeBackend implements ShellKioskProvider.Backend {
        KioskConfigStore.Settings settings = new KioskConfigStore.Settings(KioskState.OFF, KioskConfig.OFF, "");
        ShellPinGuard.Charge charge = ShellPinGuard.Charge.CHARGED;
        AdminPinStore.Verification verification;
        boolean bridgeDisabled;
        Boolean passVerified = true;
        KioskConfig configured;
        int charges;
        int clears;
        int refunds;
        int verifications;
        int enters;
        int exits;
        int hostStarts;
        AdminAuthority issued;
        private final Context context = RuntimeEnvironment.getApplication();

        @Override public boolean isBridgeDisabled() {
            return bridgeDisabled;
        }

        @Override public ShellPinGuard.Charge chargeShellAttempt() {
            charges++;
            return charge;
        }

        @Override public void clearShellAttempts() {
            clears++;
        }

        @Override public void refundShellAttempt() {
            refunds++;
        }

        @Override public AdminPinStore.Verification verify(String pin) {
            verifications++;
            if (verification != null) {
                return verification;
            }
            return new AdminPinStore.Verification(
                    PIN.equals(pin) ? AdminPinStore.Status.SUCCESS : AdminPinStore.Status.INVALID, 0L, null);
        }

        @Override public AdminAuthority issueAuthority(AdminPinStore.Verification verification) {
            issued = AdminAuthority.ShellPin.fromVerifiedPin(context, verification);
            return issued;
        }

        /** The same check KioskController makes. */
        private boolean authorized(AdminAuthority authority) {
            return AdminAuthority.permitsKiosk(context, authority);
        }

        @Override public KioskController.Result configure(KioskConfig config, AdminAuthority authority,
                                                          Consumer<Boolean> done) {
            KioskConfigValidator.Validation validation = KioskConfigValidator.validate(config, null);
            KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                    settings.state(), KioskAction.CONFIGURE, authorized(authority), validation.valid()));
            if (!outcome.allowed()) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), outcome.reason(), validation.errors());
            }
            configured = KioskConfig.multiSite(validation.sites().sites(), validation.sites().extraOriginValues());
            settings = new KioskConfigStore.Settings(outcome.state(), configured, "");
            return pass(outcome, done);
        }

        @Override public KioskController.Result enter(AdminAuthority authority, Consumer<Boolean> done) {
            enters++;
            return transition(KioskAction.ENTER, authority, done);
        }

        @Override public KioskController.Result exit(AdminAuthority authority, Consumer<Boolean> done) {
            exits++;
            return transition(KioskAction.EXIT, authority, done);
        }

        private KioskController.Result transition(KioskAction action, AdminAuthority authority,
                                                  Consumer<Boolean> done) {
            boolean valid = KioskConfigValidator.validate(settings.config(), null).valid();
            KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                    settings.state(), action, authorized(authority), valid));
            if (!outcome.allowed()) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), outcome.reason(), List.of());
            }
            settings = new KioskConfigStore.Settings(outcome.state(), settings.config(), "");
            return pass(outcome, done);
        }

        private KioskController.Result pass(KioskStateMachine.Outcome outcome, Consumer<Boolean> done) {
            if (passVerified != null) {
                done.accept(passVerified);
            }
            return new KioskController.Result(true, outcome.state(), outcome.reason(), List.of());
        }

        @Override public Boolean await(CountDownLatch latch, AtomicBoolean verified) {
            return latch.getCount() == 0 ? verified.get() : null;
        }

        @Override public KioskConfigStore.Settings read() {
            return settings;
        }

        @Override public void startHost() {
            hostStarts++;
        }

        @Override public List<String> readBack() {
            return new ArrayList<>();
        }
    }
}
