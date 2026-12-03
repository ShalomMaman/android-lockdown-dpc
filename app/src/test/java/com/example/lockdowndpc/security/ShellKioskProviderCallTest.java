package com.example.lockdowndpc.security;

import static com.example.lockdowndpc.security.ShellPinProviderCallTest.stage;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.provider.Settings;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.LocalPolicyDocument;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowBinder;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.Base64;
import java.util.List;

/** Drives the real provider entry point, caller check, PIN store and kiosk store together. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ShellKioskProviderCallTest {
    private static final String PIN = "123456";
    private static final String WRONG_PIN = "000000";
    private static final String MAAKAV = "מעקב למידה";
    private static final String KIDUM = "קידום קריאה";
    private static final String SUPABASE = "https://kvofzfquirmrvuvmyceu.supabase.co";

    private final Provider keystore = new ShellPinProviderCallTest.TestKeyStoreProvider();
    private Context context;
    private SharedPreferences pinPrefs;
    private ShellKioskProvider provider;

    @Before
    public void attachProvider() {
        Security.addProvider(keystore);
        context = RuntimeEnvironment.getApplication();
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 1));
        pinPrefs = context.getSharedPreferences("admin_security", Context.MODE_PRIVATE);
        provider = new ShellKioskProvider(new ShellPinTransfer(reader -> true));
        provider.attachInfo(context, null);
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
    public void everyCallerExceptShellIsRefusedWithoutTouchingAnything() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        var pinBefore = pinPrefs.getAll();
        var kioskBefore = KioskConfigStore.read(context);
        for (int uid : new int[]{Process.ROOT_UID, Process.SYSTEM_UID, Process.myUid(),
                Process.SHELL_UID + 1, 100_000 + Process.SHELL_UID}) {
            ShadowBinder.setCallingUid(uid);
            for (String method : new String[]{"status", "set-multi-site", "lock", "unlock", null}) {
                Bundle result = provider.call(method, null, schoolExtras());
                assertEquals("error", result.getString("status"));
                assertEquals("refused-caller", result.getString("code"));
                assertEquals(2, result.keySet().size());
            }
        }
        assertEquals(pinBefore, pinPrefs.getAll());
        assertEquals(kioskBefore, KioskConfigStore.read(context));
    }

    @Test
    public void hebrewLabelsFromAdbExtrasAreStoredThroughTheKioskController() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));

        Bundle result = call("set-multi-site", PIN, schoolExtras());

        // Robolectric is not the device owner, so the device step is refused after
        // the authorized write, exactly as the console reports it.
        assertEquals("error", result.getString("status"));
        assertEquals("not-device-owner", result.getString("code"));
        KioskConfigStore.Settings stored = KioskConfigStore.read(context);
        assertEquals(KioskState.ARMED, stored.state());
        assertEquals(KioskConfig.multiSite(List.of(
                new KioskSite(MAAKAV, "https://maakav-lemida.com/"),
                new KioskSite(KIDUM, "https://kidumlemida.com/")
        ), List.of(SUPABASE)), stored.config());
        // No console session was opened by the shell PIN.
        assertFalse(AdminSession.isUnlocked());

        Bundle status = provider.call("status", null, null);
        assertEquals("ok", status.getString("status"));
        assertEquals(KioskMode.MULTI_SITE.name(), status.getString("mode"));
        assertEquals(MAAKAV, status.getString("site1-label"));
        assertEquals(KIDUM, status.getString("site2-label"));
        assertEquals(MAAKAV, new String(Base64.getDecoder().decode(status.getString("site1-label-b64")),
                StandardCharsets.UTF_8));
        assertEquals(SUPABASE, status.getString("extra-origins"));
        for (String key : status.keySet()) {
            assertFalse(key, PIN.equals(String.valueOf(status.get(key))));
        }
    }

    @Test
    public void base64ExtrasStoreTheSameLabels() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        Bundle extras = new Bundle();
        extras.putString("site1-label-b64", b64(MAAKAV));
        extras.putString("site1-url", "https://maakav-lemida.com");
        extras.putString("site2-label-b64", b64(KIDUM));
        extras.putString("site2-url", "https://kidumlemida.com");
        extras.putString("extra-origins", SUPABASE);

        call("set-multi-site", PIN, extras);

        List<KioskSite> sites = KioskConfigStore.readConfig(context).sites();
        assertEquals(MAAKAV, sites.get(0).label());
        assertEquals(KIDUM, sites.get(1).label());
    }

    @Test
    public void aWrongPinChangesNothingAndSharesTheShellBudgetWithThePinBridge() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        var kioskBefore = KioskConfigStore.read(context);

        assertCode("pin-mismatch", call("set-multi-site", WRONG_PIN, schoolExtras()));
        assertCode("pin-mismatch", call("lock", WRONG_PIN, new Bundle()));
        ShellPinProvider pinBridge = new ShellPinProvider(new ShellPinTransfer(reader -> true));
        pinBridge.attachInfo(context, null);
        Bundle transfer = stage(pinBridge, ShellPinProvider.METHOD_VERIFY, WRONG_PIN, new Bundle());
        assertEquals(ShellPinProvider.STATUS_MISMATCH,
                pinBridge.call(ShellPinProvider.METHOD_VERIFY, null, transfer).getString("status"));

        // Three shell comparisons in all: the correct PIN is no longer compared.
        assertCode("shell-locked", call("set-multi-site", PIN, schoolExtras()));
        assertEquals(ShellPinGuard.SHELL_ATTEMPT_LIMIT, pinPrefs.getInt("pin_failures", -1));
        assertTrue(ShellPinGuard.SHELL_ATTEMPT_LIMIT < PinLockoutPolicy.FIRST_PENALTY_FAILURE);
        assertEquals(kioskBefore, KioskConfigStore.read(context));

        // An on-device unlock restores the shell budget.
        assertEquals(AdminPinStore.Status.SUCCESS, AdminPinStore.verify(context, PIN).status());
        assertCode("not-device-owner", call("set-multi-site", PIN, schoolExtras()));
    }

    @Test
    public void switchingFiltersInOneDocumentIsRefusedBeforeAnyWrite() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        SharedPreferences homeFilter = context.getSharedPreferences("home_filter", Context.MODE_PRIVATE);
        assertTrue(homeFilter.edit().putString("pac_url", "https://filter.example/home.pac")
                .putBoolean("enabled", true).commit());
        var homeBefore = homeFilter.getAll();
        var pinBefore = pinPrefs.getAll();
        String policyBefore = LocalPolicyDocument.export(context);

        Bundle extras = new Bundle();
        extras.putString("policy", "{\"schemaVersion\":1,\"homeFilter\":{\"enabled\":false},"
                + "\"filter\":{\"familyDns\":{\"enabled\":true}},"
                + "\"classroom\":{\"deviceName\":\"Changed\"}}");
        assertFilterSwitchRefused(provider.call("validate-policy", null, extras));
        assertFilterSwitchRefused(call("apply-policy", PIN, extras));

        assertEquals(homeBefore, homeFilter.getAll());
        assertEquals(pinBefore, pinPrefs.getAll());
        assertEquals(policyBefore, LocalPolicyDocument.export(context));
    }

    private void assertFilterSwitchRefused(Bundle result) {
        assertCode("invalid-policy", result);
        assertEquals("filter:familyDns:needs-home-filter-off-first", result.getString("errors"));
        assertEquals(context.getString(R.string.local_policy_family_dns_needs_home_filter_off_first),
                result.getString("detail"));
        assertFalse(result.containsKey("steps"));
    }

    @Test
    public void lockAndUnlockNeedThePinAndAProfile() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        assertCode("pin-required", provider.call("lock", null, null));
        assertCode("not-configured", call("lock", PIN, new Bundle()));
        assertCode("already-unlocked", call("unlock", PIN, new Bundle()));
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context));
    }

    @Test
    public void theBridgeSwitchAlsoTurnsTheKioskBridgeOff() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        assertTrue(ShellPinGuard.setDisabled(context, true));
        assertCode("disabled", provider.call("status", null, null));
        assertCode("disabled", call("set-multi-site", PIN, schoolExtras()));
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context));
    }

    private static void assertCode(String code, Bundle result) {
        assertEquals(code, result.getString("code"));
    }

    @Test
    public void onlyShellCanWriteAndOnlyTheNonceCanSupplyThePin() {
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        Bundle transfer = stage(provider, "unlock", PIN, new Bundle());
        ShadowBinder.setCallingUid(Process.SYSTEM_UID);
        Uri uri = Uri.parse("content://provider/pin/unlock/" + "a".repeat(32));
        assertThrows(SecurityException.class, () -> provider.openFile(uri, "w"));
        assertCode("refused-caller", provider.call("unlock", null, transfer));
        ShadowBinder.setCallingUid(Process.SHELL_UID);
        assertCode("already-unlocked", provider.call("unlock", null, transfer));
        assertCode("pin-required", provider.call("unlock", null, transfer));
        Bundle legacy = new Bundle();
        legacy.putString("pin", PIN);
        assertCode(ShellPinTransfer.STATUS_STDIN_REQUIRED, provider.call("unlock", null, legacy));
    }

    private Bundle call(String method, String pin, Bundle extras) {
        return provider.call(method, null, stage(provider, method, pin, extras));
    }

    private static Bundle schoolExtras() {
        Bundle extras = new Bundle();
        extras.putString("site1-label", MAAKAV);
        extras.putString("site1-url", "https://maakav-lemida.com");
        extras.putString("site2-label", KIDUM);
        extras.putString("site2-url", "https://kidumlemida.com");
        extras.putString("extra-origins", SUPABASE);
        return extras;
    }

    private static String b64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
