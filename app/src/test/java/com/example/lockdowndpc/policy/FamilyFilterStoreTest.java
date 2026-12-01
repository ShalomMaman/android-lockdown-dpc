package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.os.PersistableBundle;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.security.AdminSession;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** The family filter through provisioning, the writer, the floor, the pass wiring and the localized status. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class FamilyFilterStoreTest {
    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @After
    public void lock() {
        AdminSession.lock();
    }

    private Context inLocale(String tag) {
        Configuration configuration = new Configuration(context.getResources().getConfiguration());
        configuration.setLocale(Locale.forLanguageTag(tag));
        return context.createConfigurationContext(configuration);
    }

    private static Intent provisioningIntent(String value) {
        PersistableBundle extras = new PersistableBundle();
        extras.putString(FamilyFilterStore.PROVISIONING_EXTRA, value);
        return new Intent(DeviceAdminReceiver.ACTION_PROFILE_PROVISIONING_COMPLETE)
                .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
    }

    @Test
    public void offByDefault() {
        assertFalse(FamilyFilterStore.isEnabled(context));
        assertEquals(FamilyFilter.DEFAULT_HOST, FamilyFilterStore.read(context).host());
    }

    @Test
    public void theQrCodeTurnsItOn() {
        FamilyFilterStore.recordFromProvisioning(context, provisioningIntent("family"));
        assertTrue(FamilyFilterStore.isEnabled(context));
        assertEquals(FamilyFilter.FAMILY_FILTER_HOST, FamilyFilterStore.read(context).host());
    }

    @Test
    public void anInvalidQrValueIsIgnoredAndAudited() {
        FamilyFilterStore.recordFromProvisioning(context, provisioningIntent("https://dns.example.org"));
        assertFalse(FamilyFilterStore.isEnabled(context));
        assertTrue(AuditLog.formatted(context)
                .contains(context.getString(R.string.audit_family_filter_provisioning_invalid)));
    }

    @Test
    public void onlyAnAdministratorMayChangeIt() {
        FamilyFilter.Settings on = new FamilyFilter.Settings(true, "adult");
        assertFalse(AuthorizedPolicyWriter.setFamilyFilter(context, null, on));
        assertFalse(FamilyFilterStore.isEnabled(context));
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        assertTrue(AuthorizedPolicyWriter.setFamilyFilter(context, AdminAuthority.localSession(context), on));
        assertTrue(FamilyFilterStore.isEnabled(context));
    }

    @Test
    public void theFloorReachesTheBaseChoicesWhileOn() {
        assertTrue(SystemPolicyStore.setRequested(context, SystemPolicyControl.VPN_CONFIGURATION, false));
        assertFalse(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.VPN_CONFIGURATION));
        FamilyFilterStore.recordProvisioningValue(context, "adult");
        assertTrue(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.VPN_CONFIGURATION));
        FamilyFilterStore.recordProvisioningValue(context, "off");
        assertFalse(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.VPN_CONFIGURATION));
    }

    @Test
    public void aPassRecordsTheOutcomeAndTheStatusIsLocalized() {
        FamilyFilterStore.recordProvisioningValue(context, "adult");
        FamilyFilter.Result result = FamilyFilterStore.reconcile(context, 34, false, new FamilyFilterTest.Device());
        assertEquals(FamilyFilter.Outcome.APPLIED, result.outcome());
        assertTrue(FamilyFilterStore.wasAppliedOnDevice(context));
        String english = FamilyFilterStore.readStatusText(inLocale("en"));
        String hebrew = FamilyFilterStore.readStatusText(inLocale("iw"));
        assertTrue(english, english.startsWith("On.") && english.contains(FamilyFilter.ADULT_FILTER_HOST));
        assertTrue(hebrew, hebrew.startsWith("פעיל") && hebrew.contains("⁦" + FamilyFilter.ADULT_FILTER_HOST));
    }

    @Test
    public void unreadableSettingsFallBackToThePublicFilterAndFault() {
        assertTrue(context.getSharedPreferences("family_filter", Context.MODE_PRIVATE).edit()
                .putBoolean("enabled", true).putString("mac_dns", "8.8.8.8").commit());
        assertFalse(FamilyFilterStore.isReadable(context));
        assertFalse(FamilyFilterStore.read(context).throughMac());
        FamilyFilter.Result result = FamilyFilterStore.reconcile(context, 34, false, new FamilyFilterTest.Device());
        assertTrue(result.fault());
        assertEquals("stored-settings-unreadable", result.detail());
    }

    @Test
    public void everyOutcomeHasTextInBothLanguages() {
        for (FamilyFilter.Outcome outcome : FamilyFilter.Outcome.values()) {
            String english = FamilyFilterLabels.statusText(inLocale("en"), outcome, "x.org");
            String hebrew = FamilyFilterLabels.statusText(inLocale("iw"), outcome, "x.org");
            assertFalse(outcome.name(), english.isBlank() || hebrew.isBlank() || english.equals(hebrew));
        }
    }

    @Test
    public void bothPassesReconcileTheFilterAndDeferToTheHomeFilter() {
        FamilyFilterStore.recordProvisioningValue(context, "adult");
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        // PR5: a fleet policy carries the family filter, so the strict remote pass reconciles it too.
        List<String> remote = new ArrayList<>();
        LockdownPolicyController.reconcileOwnerDeviceSettings(
                context, dpm, LockdownAdminReceiver.componentName(context), true, true, remote);
        assertEquals(FamilyFilter.Outcome.SUPERSEDED_BY_HOME_FILTER, FamilyFilterStore.readLastOutcome(context));
        assertFalse(remote.toString(), remote.stream().anyMatch(error -> error.startsWith("family-filter:")));

        List<String> local = new ArrayList<>();
        LockdownPolicyController.reconcileOwnerDeviceSettings(
                context, dpm, LockdownAdminReceiver.componentName(context), false, true, local);
        assertEquals(FamilyFilter.Outcome.SUPERSEDED_BY_HOME_FILTER, FamilyFilterStore.readLastOutcome(context));
        assertFalse(local.toString(), local.stream().anyMatch(error -> error.startsWith("family-filter:")));
    }
}
