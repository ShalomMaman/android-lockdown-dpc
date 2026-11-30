package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.os.PersistableBundle;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.admin.LockdownAdminReceiver;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** Every FRP path through the store: provisioning, confirmation, each pass outcome, wiring and the localized text. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class FactoryResetProtectionStoreTest {
    private Context context;

    private static final class Device implements FactoryResetProtection.Gateway {
        FactoryResetProtection.Observed stored;
        RuntimeException failure;
        final List<List<String>> writes = new ArrayList<>();

        @Override public void write(List<String> accounts) {
            if (failure != null) throw failure;
            writes.add(accounts);
            stored = accounts == null ? null : new FactoryResetProtection.Observed(true, accounts);
        }

        @Override public FactoryResetProtection.Observed read() {
            return stored;
        }
    }

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    private Context inLocale(String tag) {
        Configuration configuration = new Configuration(context.getResources().getConfiguration());
        configuration.setLocale(Locale.forLanguageTag(tag));
        return context.createConfigurationContext(configuration);
    }

    private static Intent provisioningIntent(String accounts) {
        PersistableBundle extras = new PersistableBundle();
        extras.putString(FactoryResetProtectionStore.PROVISIONING_EXTRA, accounts);
        return new Intent(android.app.admin.DeviceAdminReceiver.ACTION_PROFILE_PROVISIONING_COMPLETE)
                .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
    }

    @Test
    public void provisioningIntentStoresAccountsUnconfirmed() {
        FactoryResetProtectionStore.recordFromProvisioning(context, provisioningIntent("222,111"));
        assertEquals(List.of("111", "222"), FactoryResetProtectionStore.readAccounts(context));
        assertFalse(FactoryResetProtectionStore.isConfirmed(context));
    }

    @Test
    public void provisioningIntentWithoutTheExtraChangesNothing() {
        FactoryResetProtectionStore.recordFromProvisioning(context,
                new Intent(android.app.admin.DeviceAdminReceiver.ACTION_PROFILE_PROVISIONING_COMPLETE));
        FactoryResetProtectionStore.recordFromProvisioning(context, null);
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void invalidProvisioningExtraIsIgnoredAndAudited() {
        FactoryResetProtectionStore.recordFromProvisioning(context, provisioningIntent("owner@example.com"));
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
        assertTrue(AuditLog.formatted(context).contains(context.getString(R.string.audit_frp_provisioning_invalid)));
    }

    @Test
    public void provisionedAccountsWaitForConfirmationThenApply() {
        Device device = new Device();
        FactoryResetProtectionStore.recordProvisioningValue(context, "111");
        FactoryResetProtection.Result waiting = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.AWAITING_CONFIRMATION, waiting.outcome());
        assertTrue(device.writes.isEmpty());
        assertTrue(FactoryResetProtectionStore.readStatusText(inLocale("en")).contains("111"));

        // Only the exact list the administrator saw can be confirmed.
        assertFalse(FactoryResetProtectionStore.confirmAccounts(context, List.of("112")));
        assertTrue(FactoryResetProtectionStore.confirmAccounts(context, List.of("111")));
        FactoryResetProtection.Result applied = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, applied.outcome());
        assertEquals(List.of(List.of("111")), device.writes);
    }

    @Test
    public void passAppliesRecordsAndThenClearsWhatItApplied() {
        Device device = new Device();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111"), true));
        FactoryResetProtection.Result applied = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, applied.outcome());
        assertTrue(FactoryResetProtectionStore.wasAppliedOnDevice(context));
        assertEquals(List.of("111"), FactoryResetProtectionStore.readOnDevice(context));

        // A second pass finds the policy in place and writes nothing.
        FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(1, device.writes.size());

        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of(), true));
        FactoryResetProtection.Result cleared = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.CLEARED, cleared.outcome());
        assertFalse(FactoryResetProtectionStore.wasAppliedOnDevice(context));
        assertEquals(List.of(), FactoryResetProtectionStore.readOnDevice(context));
        assertNull(device.stored);
    }

    @Test
    public void aRefusedFirstWriteIsStillClearedLater() {
        Device device = new Device();
        device.failure = new SecurityException();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111"), true));
        FactoryResetProtection.Result result = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertTrue(result.faultsProtection());
        assertTrue(FactoryResetProtectionStore.wasAppliedOnDevice(context));

        device.failure = null;
        device.stored = new FactoryResetProtection.Observed(true, List.of("111"));
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of(), true));
        assertEquals(FactoryResetProtection.Outcome.CLEARED,
                FactoryResetProtectionStore.reconcile(context, 34, device).outcome());
        assertNull(device.stored);
    }

    @Test
    public void nothingConfiguredNeverTouchesTheDevice() {
        Device device = new Device();
        FactoryResetProtectionStore.reconcile(context, 34, device);
        assertTrue(device.writes.isEmpty());
        assertEquals(FactoryResetProtection.Outcome.NOT_CONFIGURED, FactoryResetProtectionStore.readLastOutcome(context));
    }

    @Test
    public void unreadableStoredAccountsFailClosedWithoutClearing() {
        assertTrue(context.getSharedPreferences("factory_reset_protection", Context.MODE_PRIVATE)
                .edit().putString("accounts", "not-a-number").commit());
        Device device = new Device();
        FactoryResetProtection.Result result = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals("stored-accounts-unreadable", result.detail());
        assertTrue(result.faultsProtection());
        assertTrue(device.writes.isEmpty());
    }

    /** Review finding: the controller wiring adds the frp: error locally and skips a remote pass. */
    @Test
    public void policyPassAddsTheFrpErrorLocallyAndSkipsRemotePasses() {
        assertTrue(context.getSharedPreferences("factory_reset_protection", Context.MODE_PRIVATE)
                .edit().putString("accounts", "not-a-number").commit());
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);

        List<String> remote = new ArrayList<>();
        LockdownPolicyController.reconcileOwnerDeviceSettings(
                context, dpm, LockdownAdminReceiver.componentName(context), true, remote);
        assertEquals(List.of(), remote);
        assertEquals(FactoryResetProtection.Outcome.NOT_CONFIGURED, FactoryResetProtectionStore.readLastOutcome(context));

        List<String> local = new ArrayList<>();
        LockdownPolicyController.reconcileOwnerDeviceSettings(
                context, dpm, LockdownAdminReceiver.componentName(context), false, local);
        assertEquals(List.of("frp:stored-accounts-unreadable"), local);
    }

    @Test
    public void statusCountComesFromTheDeviceNotTheStore() {
        Device device = new Device();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111", "222"), true));
        FactoryResetProtectionStore.reconcile(context, 34, device);
        // A new list is saved but not applied yet: the console still reports what is on the device.
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111", "222", "333"), true));

        String english = FactoryResetProtectionStore.readStatusText(inLocale("en"));
        String hebrew = FactoryResetProtectionStore.readStatusText(inLocale("iw"));
        assertTrue(english, english.startsWith("On.") && english.contains("2"));
        assertFalse(english, english.contains("3"));
        assertTrue(hebrew, hebrew.startsWith("פעילה") && hebrew.contains("2"));
    }

    @Test
    public void failedDetailCodeIsIsolatedInsideHebrewText() {
        String hebrew = FactoryResetProtectionLabels.statusText(inLocale("iw"),
                FactoryResetProtection.Outcome.FAILED, 0, "readback-mismatch");
        assertTrue(hebrew, hebrew.contains("⁦readback-mismatch⁩"));
    }

    @Test
    public void everyOutcomeHasTextInBothLanguages() {
        for (FactoryResetProtection.Outcome outcome : FactoryResetProtection.Outcome.values()) {
            for (String tag : List.of("en", "iw")) {
                String text = FactoryResetProtectionLabels.statusText(inLocale(tag), outcome, 1, "x");
                assertFalse(outcome + " " + tag, text.isBlank());
            }
            assertFalse(FactoryResetProtectionLabels.statusText(inLocale("en"), outcome, 1, "x")
                    .equals(FactoryResetProtectionLabels.statusText(inLocale("iw"), outcome, 1, "x")));
        }
    }
}
