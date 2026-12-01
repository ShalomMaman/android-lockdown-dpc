package com.example.lockdowndpc.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.policy.FactoryResetProtectionStore;

import java.security.Provider;
import java.security.Security;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** frp-status, frp-set and frp-confirm over the PIN-guarded shell bridge, against the real store and authority. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ShellFrpProviderTest {
    private static final String PIN = "123456";
    private static final int SHELL = ShellPinProvider.SHELL_UID;

    private final Provider keystore = new ShellPinProviderCallTest.TestKeyStoreProvider();
    private Context context;
    private ShellKioskProviderTest.FakeBackend backend;

    @Before
    public void localPinManagement() {
        Security.addProvider(keystore);
        context = RuntimeEnvironment.getApplication();
        assertTrue(android.provider.Settings.Global.putInt(
                context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, 1));
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        backend = new ShellKioskProviderTest.FakeBackend();
        backend.protectionOn = true;
    }

    @After
    public void resetProcess() {
        Security.removeProvider(keystore.getName());
        AdminPinStore.clearRecoveryGrant();
        AdminSession.lock();
    }

    private static Map<String, String> args(String... pairs) {
        Map<String, String> args = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            args.put(pairs[i], pairs[i + 1]);
        }
        return args;
    }

    private ShellKioskProvider.Result call(String method, Map<String, String> args) {
        return ShellKioskProvider.handleCall(SHELL, method, args, backend);
    }

    private static void assertCode(String status, String code, ShellKioskProvider.Result result) {
        assertEquals(result.values.toString(), status, result.status());
        assertEquals(result.values.toString(), code, result.code());
    }

    @Test
    public void statusNeedsNoPinAndRevealsNoSecret() {
        ShellKioskProvider.Result result = call("frp-status", args());
        assertCode("ok", "frp-status", result);
        assertEquals("NOT_CONFIGURED", result.get(ShellKioskProvider.KEY_FRP_OUTCOME));
        assertEquals("", result.get(ShellKioskProvider.KEY_FRP_ACCOUNTS));
        assertEquals(0, backend.verifications);
        assertCode("error", "unknown-extra:pin", call("frp-status", args("pin", PIN)));
    }

    @Test
    public void setRequiresTheListTwiceAndThePin() {
        ShellKioskProvider.Result saved = call("frp-set",
                args("pin", PIN, "accounts", "222,111", "confirm-accounts", "111 222"));
        assertCode("ok", "frp-saved", saved);
        assertEquals("111,222", saved.get(ShellKioskProvider.KEY_FRP_ACCOUNTS));
        assertEquals("true", saved.get(ShellKioskProvider.KEY_FRP_CONFIRMED));
        assertEquals("true", saved.get(ShellKioskProvider.KEY_VERIFIED));
        assertEquals(1, backend.passes);
        assertEquals(List.of("111", "222"), FactoryResetProtectionStore.readAccounts(context));
        assertTrue(FactoryResetProtectionStore.isConfirmed(context));
    }

    @Test
    public void aMismatchedRepeatOrBadListNeverSpendsAPinAttempt() {
        assertCode("error", "confirm-accounts-mismatch",
                call("frp-set", args("pin", PIN, "accounts", "111", "confirm-accounts", "112")));
        assertCode("error", "invalid-extra:accounts",
                call("frp-set", args("pin", PIN, "accounts", "owner@example.com", "confirm-accounts", "1")));
        assertCode("error", "missing-extra:confirm-accounts",
                call("frp-set", args("pin", PIN, "accounts", "111")));
        assertCode("error", "clear-with-accounts",
                call("frp-set", args("pin", PIN, "clear", "true", "accounts", "111")));
        assertCode("error", "invalid-extra:clear", call("frp-set", args("pin", PIN, "clear", "yes")));
        assertEquals(0, backend.charges);
        assertEquals(0, backend.verifications);
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void aWrongPinChangesNothing() {
        assertCode("error", "pin-mismatch",
                call("frp-set", args("pin", "000000", "accounts", "111", "confirm-accounts", "111")));
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void clearRemovesTheAccounts() {
        call("frp-set", args("pin", PIN, "accounts", "111", "confirm-accounts", "111"));
        ShellKioskProvider.Result cleared = call("frp-set", args("pin", PIN, "clear", "true"));
        assertCode("ok", "frp-cleared", cleared);
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void confirmAcceptsOnlyTheExactProvisionedList() {
        assertTrue(com.example.lockdowndpc.policy.FactoryResetProtectionTestAccess.provision(context, "111,222"));
        assertFalse(FactoryResetProtectionStore.isConfirmed(context));

        assertCode("error", "frp-confirm-mismatch", call("frp-confirm", args("pin", PIN, "accounts", "111")));
        assertFalse(FactoryResetProtectionStore.isConfirmed(context));

        ShellKioskProvider.Result confirmed = call("frp-confirm", args("pin", PIN, "accounts", "222,111"));
        assertCode("ok", "frp-confirmed", confirmed);
        assertTrue(FactoryResetProtectionStore.isConfirmed(context));
    }

    @Test
    public void pausedProtectionSavesAndSaysSo() {
        backend.protectionOn = false;
        ShellKioskProvider.Result saved = call("frp-set",
                args("pin", PIN, "accounts", "111", "confirm-accounts", "111"));
        assertCode("ok", "frp-saved", saved);
        assertEquals("paused", saved.get(ShellKioskProvider.KEY_VERIFIED));
    }

    @Test
    public void onlyTheShellUidAndAnEnabledBridgeAreServed() {
        assertCode("error", "refused-caller", ShellKioskProvider.handleCall(1000, "frp-status", args(), backend));
        backend.bridgeDisabled = true;
        assertCode("error", "disabled", call("frp-set", args("pin", PIN, "clear", "true")));
    }
}
