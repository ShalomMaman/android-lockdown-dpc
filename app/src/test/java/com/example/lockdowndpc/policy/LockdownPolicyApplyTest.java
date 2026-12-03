package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.ProxyInfo;
import android.net.Uri;
import android.os.Bundle;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowConnectivityManager;
import org.robolectric.shadows.ShadowDevicePolicyManager;
import org.robolectric.shadows.ShadowPackageManager;
import org.robolectric.shadows.ShadowSigningInfo;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiPredicate;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32, shadows = LockdownPolicyApplyTest.FilterDevicePolicy.class)
public class LockdownPolicyApplyTest {
    private static final String VPN = "com.example.filter";
    private static final String ALLOWED = "com.example.allowed";
    private static final String BLOCKED = "com.example.blocked";
    private static final String SOCIAL = "com.whatsapp";
    private static final byte[] SIGNER = {1, 2, 3};
    private static final String WRONG_PIN = "00".repeat(32);

    private Context context;
    private ComponentName admin;
    private DevicePolicyManager dpm;
    private FilterDevicePolicy devicePolicy;

    @Before
    public void setUp() throws Exception {
        context = RuntimeEnvironment.getApplication();
        // A device past Android's setup: setup.deferHides holds no hide back here.
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 1);
        // The setup deferral needs a readable boot count (issue #177); a real device has one.
        android.provider.Settings.Global.putInt(
                context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, 1);
        admin = LockdownAdminReceiver.componentName(context);
        dpm = context.getSystemService(DevicePolicyManager.class);
        devicePolicy = Shadow.extract(dpm);
        assertTrue(devicePolicy.setDeviceOwner(admin));

        install(VPN);
        install(ALLOWED);
        install(BLOCKED);
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.ALLOW_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(
                context, Set.of(ALLOWED), Set.of(ALLOWED, BLOCKED, VPN), Set.of()));
        assertTrue(dpm.setApplicationHidden(admin, ALLOWED, true));
        HomeFilterStore.write(context, filterSettings(VPN, signerDigest(), true));
    }

    @Test
    public void applyRestoresHiddenFilterVpnBeforeNetworkVerification() throws Exception {
        assertTrue(dpm.setApplicationHidden(admin, VPN, true));

        assertVpnRecoveredInOnePass();
    }

    @Test
    public void applyRestoresFilterVpnSuspendedByScheduleBeforeNetworkVerification() throws Exception {
        assertEquals(0, dpm.setPackagesSuspended(admin, new String[]{VPN}, true).length);
        assertTrue(dpm.isPackageSuspended(admin, VPN));
        assertTrue(ScheduleStore.saveOwned(context, Set.of(VPN)));

        assertVpnRecoveredInOnePass();
        assertTrue(ScheduleStore.readOwned(context).isEmpty());
    }

    @Test
    public void corruptFilterKeepsNetworkEnforcedInLocalMode() throws Exception {
        assertTrue(ManagementModeStore.selectLocal(context));
        assertCorruptFilterKeepsNetworkEnforced(ManagementMode.LOCAL_PIN);
    }

    @Test
    public void corruptFilterKeepsNetworkEnforcedDuringEnrollment() throws Exception {
        setRemoteMarker();
        assertCorruptFilterKeepsNetworkEnforced(ManagementMode.ENROLLING);
    }

    @Test
    public void corruptFilterKeepsNetworkEnforcedInRemoteMode() throws Exception {
        setRemoteMarker();
        assertTrue(context.getSharedPreferences(ManagementModeStore.MODE_PREFS, Context.MODE_PRIVATE)
                .edit().putString(ManagementModeStore.MODE_KEY, ManagementMode.REMOTE.name()).commit());
        assertCorruptFilterKeepsNetworkEnforced(ManagementMode.REMOTE);
    }

    private void setRemoteMarker() {
        assertTrue(context.createDeviceProtectedStorageContext()
                .getSharedPreferences(ManagementModeStore.MARKER_PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(ManagementModeStore.MARKER_KEY, true).commit());
    }

    private void assertCorruptFilterKeepsNetworkEnforced(ManagementMode mode) throws Exception {
        assertEquals(mode, ManagementModeStore.read(context));
        Set<String> exemptions = Set.of(context.getPackageName());
        ProxyInfo proxy = ProxyInfo.buildPacProxy(Uri.parse("https://filter.example/proxy.pac"));
        byte[] certificate = {4, 5, 6};
        dpm.setAlwaysOnVpnPackage(admin, VPN, true, exemptions);
        dpm.setRecommendedGlobalProxy(admin, proxy);
        assertTrue(dpm.installCaCert(admin, certificate));
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        assertEquals(proxy, connectivity.getDefaultProxy());
        assertTrue(context.getSharedPreferences("home_filter", Context.MODE_PRIVATE)
                .edit().remove("pac_url").commit());

        var result = mode.usesLocalPolicy() ? LockdownPolicyController.apply(context)
                : LockdownPolicyController.applyRemoteContainment(context);

        assertFalse(result.applied());
        assertTrue(result.errors().contains(HomeFilterController.CORRUPT_CONFIGURATION));
        assertEquals(VPN, dpm.getAlwaysOnVpnPackage(admin));
        assertTrue(dpm.isAlwaysOnVpnLockdownEnabled(admin));
        assertEquals(exemptions, dpm.getAlwaysOnVpnLockdownWhitelist(admin));
        assertFalse(dpm.isApplicationHidden(admin, VPN));
        assertFalse(dpm.isPackageSuspended(admin, VPN));
        assertEquals(proxy, connectivity.getDefaultProxy());
        assertTrue(dpm.hasCaCertInstalled(admin, certificate));
    }

    @Test
    public void reconcileKeepsHiddenVpnHiddenWhenSignerDoesNotMatch() {
        assertHiddenVpnStaysHidden(filterSettings(VPN, WRONG_PIN, true));
    }

    @Test
    public void reconcileKeepsSuspendedVpnSuspendedWhenSignerDoesNotMatch() throws Exception {
        assertSuspendedVpnStaysSuspended(filterSettings(VPN, WRONG_PIN, true));
    }

    @Test
    public void reconcileKeepsHiddenVpnHiddenWhenFilterIsOff() throws Exception {
        assertHiddenVpnStaysHidden(filterSettings(VPN, signerDigest(), false));
    }

    @Test
    public void reconcileKeepsSuspendedVpnSuspendedWhenFilterIsOff() throws Exception {
        assertSuspendedVpnStaysSuspended(filterSettings(VPN, signerDigest(), false));
    }

    @Test
    public void reconcileKeepsHiddenVpnHiddenWhenAnotherPackageIsConfigured() throws Exception {
        assertHiddenVpnStaysHidden(filterSettings(BLOCKED, signerDigest(), true));
        assertEquals(BLOCKED, dpm.getAlwaysOnVpnPackage(admin));
    }

    @Test
    public void reconcileKeepsSuspendedVpnSuspendedWhenAnotherPackageIsConfigured() throws Exception {
        assertSuspendedVpnStaysSuspended(filterSettings(BLOCKED, signerDigest(), true));
        assertEquals(BLOCKED, dpm.getAlwaysOnVpnPackage(admin));
    }

    @Test
    public void applyVerifiesNetworkBeforeSweepingPackagesAndKeepsAppsContainedOnVpnFailure() throws Exception {
        install(SOCIAL);
        assertTrue(BuiltInBlockExemptionsStore.write(context,
                new BuiltInBlockExemptions.Settings(false, Map.of(SOCIAL, signerDigest()))));
        assertEquals(0, dpm.setPackagesSuspended(admin, new String[]{SOCIAL}, true).length);
        assertTrue(dpm.isPackageSuspended(admin, SOCIAL));
        devicePolicy.beforeVpnWrite = () -> {
            // The ordinary package sweep also hides BLOCKED. Its state at the
            // VPN write checks the order even if an early sweep refuses releases.
            assertFalse(dpm.isApplicationHidden(admin, BLOCKED));
            assertTrue(dpm.isApplicationHidden(admin, ALLOWED));
        };
        devicePolicy.refuseVpn = true;

        LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);

        assertFalse(result.applied());
        assertTrue(result.errors().toString(),
                result.errors().stream().anyMatch(error -> error.startsWith("home-filter:vpn=REFUSED,")));
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertTrue(dpm.isApplicationHidden(admin, ALLOWED));
        assertFalse(dpm.isApplicationHidden(admin, SOCIAL));
        assertTrue(dpm.isPackageSuspended(admin, SOCIAL));
    }

    /** setup.deferHides (default on): nothing is hidden until Android reports setup complete. */
    @Test
    public void deferHidesHoldsEveryHideUntilSetupCompletes() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        LockdownPolicyController.apply(context);
        assertFalse(dpm.isApplicationHidden(admin, BLOCKED));

        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 1);
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
    }

    /**
     * Field regression (0.7.3, SM-X230 QR enrolment, MQ-F07ACDFF): with setup.deferHides,
     * Chrome is still visible during setup and still wins http/https, so the link
     * filter cannot verify yet. That must not fail the provisioning pass; the pass
     * after user_setup_complete hides Chrome and verifies the filter.
     */
    @Test
    public void deferredSetupPassDoesNotFailOnAChromeThatStillWinsLinks() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        installBrowser(BuiltInBlockExemptions.CHROME);
        devicePolicy.preferredActivityIgnored = true;

        LockdownPolicyController.PolicyResult during = LockdownPolicyController.apply(context);

        assertTrue(during.errors().toString(), during.errors().stream()
                .noneMatch(error -> error.startsWith(LinkHandlerSweep.UNVERIFIED)));
        assertFalse(dpm.isApplicationHidden(admin, BuiltInBlockExemptions.CHROME));
    }

    @Test
    public void afterSetupAChromeThatStillWinsLinksIsContained() throws Exception {
        installBrowser(BuiltInBlockExemptions.CHROME);
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BuiltInBlockExemptions.CHROME)
                || dpm.isPackageSuspended(admin, BuiltInBlockExemptions.CHROME));
    }

    private void installBrowser(String name) {
        install(name);
        ShadowPackageManager packages = Shadow.extract(context.getPackageManager());
        ComponentName browser = new ComponentName(name, name + ".Main");
        packages.addActivityIfNotPresent(browser);
        for (String scheme : new String[]{"http", "https"}) {
            android.content.IntentFilter view = new android.content.IntentFilter(android.content.Intent.ACTION_VIEW);
            view.addCategory(android.content.Intent.CATEGORY_DEFAULT);
            view.addCategory(android.content.Intent.CATEGORY_BROWSABLE);
            view.addDataScheme(scheme);
            packages.addIntentFilterForActivity(browser, view);
        }
        android.content.IntentFilter main = new android.content.IntentFilter(android.content.Intent.ACTION_MAIN);
        main.addCategory(android.content.Intent.CATEGORY_APP_BROWSER);
        packages.addIntentFilterForActivity(browser, main);
    }

    /** Issue #177: the deferral holds before its cap, counted from the first deferring pass. */
    @Test
    public void deferHidesStillHoldsBeforeTheCap() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        LockdownPolicyController.apply(context);
        assertFalse(dpm.isApplicationHidden(admin, BLOCKED));
        assertFalse(SetupPolicyStore.deferralCapReached(context));
    }

    /** Issue #177: past the cap the hides apply although Android still reports setup incomplete. */
    @Test
    public void hidesApplyAfterTheDeferralCapEvenIfSetupNeverCompletes() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        long now = System.currentTimeMillis();
        SetupPolicyStore.countDeferral(context, now, 0L, 1L);
        assertTrue(SetupPolicyStore.countDeferral(
                context, now, SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS, 1L).capReached());
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertEquals(AllowedAppsStore.PolicyState.ACTIVE, AllowedAppsStore.getPolicyState(context));
        assertFalse(SetupPolicyStore.readLastPassDeferredHides(context));
    }

    /**
     * Issue #177: when the cap falls due part-way through a pass, after earlier steps
     * already held hides back, those hides apply in this process before the pass
     * returns, and the cap alarm is cancelled only once they have. Nothing depends on
     * a later job or alarm being delivered.
     */
    @Test
    public void aCapReachedMidPassAppliesTheHidesHeldBackEarlierInThatPass() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        java.util.function.LongSupplier realClock = LockdownPolicyController.elapsedRealtime;
        long[] checks = {0L};
        // The first deferral check of the pass starts the deferral; every later check
        // reads the monotonic clock at the cap.
        LockdownPolicyController.elapsedRealtime =
                () -> checks[0]++ == 0L ? 1_000L : 1_000L + SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS;
        try {
            LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);
            assertTrue(checks[0] > 1L);
            assertTrue(SetupPolicyStore.deferralCapReached(context));
            assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
            assertFalse(result.hidesDeferred());
            assertFalse(SetupPolicyStore.readLastPassDeferredHides(context));
            assertEquals(AllowedAppsStore.PolicyState.ACTIVE, AllowedAppsStore.getPolicyState(context));
            for (org.robolectric.shadows.ShadowAlarmManager.ScheduledAlarm alarm : org.robolectric.Shadows.shadowOf(
                    context.getSystemService(android.app.AlarmManager.class)).getScheduledAlarms()) {
                assertFalse(alarm.operation != null && SetupCompleteJobService.ACTION_CAP_ALARM.equals(
                        org.robolectric.Shadows.shadowOf(alarm.operation).getSavedIntent().getAction()));
            }
        } finally {
            LockdownPolicyController.elapsedRealtime = realClock;
        }
    }

    /**
     * Issue #177: the cap falls due after the pass's last deferral check (here: once
     * the pass stores its outcome). The hides held back in that pass still apply in
     * this process before it returns, and the cap alarm is cancelled after them.
     */
    @Test
    public void aCapReachedAfterTheLastDeferralCheckAppliesTheHidesBeforeReturning() throws Exception {
        assertHidesApplyWhenTheCapFallsAfterTheLastCheck();
    }

    /** Issue #177: the same in the LIGHT profile, whose pass checks the deferral once. */
    @Test
    public void lightProfileCapReachedAfterTheLastDeferralCheckAppliesTheSelectionBeforeReturning()
            throws Exception {
        assertTrue(LightProfileStore.write(context, true));
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.BLOCK_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(
                context, Set.of(BLOCKED), Set.of(ALLOWED, BLOCKED, VPN), Set.of()));
        assertHidesApplyWhenTheCapFallsAfterTheLastCheck();
    }

    /**
     * Issue #211: the LIGHT selection goes through the same setup guard as the full
     * pass. A selected setup wizard stays visible while hiding it may delete a saved
     * network (here the whole saved list cannot be read), the rest of the selection
     * is hidden, and the pass records the warning.
     */
    @Test
    public void lightProfileNeverHidesASelectedSetupPackageThatMayOwnANetwork() {
        install(LockdownPackages.SETUP_WIZARD);
        assertTrue(LightProfileStore.write(context, true));
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.BLOCK_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(context, Set.of(BLOCKED, LockdownPackages.SETUP_WIZARD),
                Set.of(ALLOWED, BLOCKED, VPN, LockdownPackages.SETUP_WIZARD), Set.of()));
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertFalse(dpm.isApplicationHidden(admin, LockdownPackages.SETUP_WIZARD));
        assertTrue(com.example.lockdowndpc.wifi.WifiNetworks.setupKept(context));
    }

    /** Issue #211: a selected setup wizard an earlier pass hid is made visible again when the guard keeps it. */
    @Test
    public void lightProfileShowsAnAlreadyHiddenSetupPackageTheGuardKeeps() {
        install(LockdownPackages.SETUP_WIZARD);
        dpm.setApplicationHidden(admin, LockdownPackages.SETUP_WIZARD, true);
        assertTrue(LightProfileStore.write(context, true));
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.BLOCK_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(context, Set.of(BLOCKED, LockdownPackages.SETUP_WIZARD),
                Set.of(ALLOWED, BLOCKED, VPN, LockdownPackages.SETUP_WIZARD), Set.of()));
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertFalse(dpm.isApplicationHidden(admin, LockdownPackages.SETUP_WIZARD));
        assertTrue(com.example.lockdowndpc.wifi.WifiNetworks.setupKept(context));
    }

    /** Issue #211: revoking a failed remote pass's releases asks the same setup guard. */
    @Test
    public void remoteRevokeNeverHidesASetupPackageThatMayOwnANetwork() {
        install(LockdownPackages.SETUP_WIZARD);
        install(BLOCKED);
        Set<String> stuck = LockdownPolicyController.revokeRemoteReleases(
                context, Set.of(BLOCKED, LockdownPackages.SETUP_WIZARD));
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertFalse(dpm.isApplicationHidden(admin, LockdownPackages.SETUP_WIZARD));
        // It stays recorded until a pass verifies with the guard's answer.
        assertEquals(Set.of(LockdownPackages.SETUP_WIZARD), stuck);
        assertTrue(com.example.lockdowndpc.wifi.WifiNetworks.setupKept(context));
    }

    private void assertHidesApplyWhenTheCapFallsAfterTheLastCheck() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        java.util.function.LongSupplier realClock = LockdownPolicyController.elapsedRealtime;
        boolean[] passStoredOutcome = {false};
        // The pass stores its outcome (deferred, or failed) after every step that
        // hides, so after its last deferral check; from then on the monotonic clock
        // reads the cap. The start marker written early in the pass is not an outcome.
        android.content.SharedPreferences.OnSharedPreferenceChangeListener atPassEnd =
                (preferences, key) -> {
                    if (SetupPolicyStore.HIDES_DEFERRED_FLAG.equals(preferences.getString("policy_error", null))
                            || AllowedAppsStore.PolicyState.FAILED.name().equals(
                                    preferences.getString("policy_state", null))) {
                        passStoredOutcome[0] = true;
                    }
                };
        android.content.SharedPreferences outcome =
                context.getSharedPreferences("lockdown_policy", Context.MODE_PRIVATE);
        outcome.registerOnSharedPreferenceChangeListener(atPassEnd);
        LockdownPolicyController.elapsedRealtime = () -> passStoredOutcome[0]
                ? 1_000L + SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS : 1_000L;
        try {
            LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);
            assertTrue(passStoredOutcome[0]);
            assertTrue(SetupPolicyStore.deferralCapReached(context));
            assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
            assertFalse(result.hidesDeferred());
            assertFalse(SetupPolicyStore.readLastPassDeferredHides(context));
            for (org.robolectric.shadows.ShadowAlarmManager.ScheduledAlarm alarm : org.robolectric.Shadows.shadowOf(
                    context.getSystemService(android.app.AlarmManager.class)).getScheduledAlarms()) {
                assertFalse(alarm.operation != null && SetupCompleteJobService.ACTION_CAP_ALARM.equals(
                        org.robolectric.Shadows.shadowOf(alarm.operation).getSavedIntent().getAction()));
            }
        } finally {
            outcome.unregisterOnSharedPreferenceChangeListener(atPassEnd);
            LockdownPolicyController.elapsedRealtime = realClock;
        }
    }

    /**
     * Issue #177: a pass that held hides back is stored as not verified, with the
     * deferral as its error, and health never reads it as verified. The provisioning
     * result is unchanged: the pass itself read back clean.
     */
    @Test
    public void aDeferringPassIsNotStoredOrReportedAsVerified() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);

        assertTrue(result.errors().toString(), result.applied());
        assertFalse(dpm.isApplicationHidden(admin, BLOCKED));
        assertEquals(AllowedAppsStore.PolicyState.APPLYING, AllowedAppsStore.getPolicyState(context));
        assertEquals(SetupPolicyStore.HIDES_DEFERRED_FLAG, AllowedAppsStore.getPolicyError(context));
        assertEquals(0L, AllowedAppsStore.getPolicyVerifiedAt(context));

        com.example.lockdowndpc.health.DeviceHealthSnapshot.Policy health =
                com.example.lockdowndpc.health.DeviceHealthCollector.read(context).policy();
        assertEquals(com.example.lockdowndpc.health.DeviceHealthSnapshot.PolicyVerification.REQUESTED_NOT_VERIFIED,
                health.verification());
        assertEquals(java.util.List.of(SetupPolicyStore.HIDES_DEFERRED_FLAG), health.verificationErrors());

        // The pass after setup completes applies the hides and verifies; the flag clears.
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 1);
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
        assertEquals(AllowedAppsStore.PolicyState.ACTIVE, AllowedAppsStore.getPolicyState(context));
        health = com.example.lockdowndpc.health.DeviceHealthCollector.read(context).policy();
        assertEquals(com.example.lockdowndpc.health.DeviceHealthSnapshot.PolicyVerification.VERIFIED,
                health.verification());
        assertFalse(health.verificationErrors().contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
    }

    /**
     * Issue #177: the reconciliation record of a deferring pass (what the provisioning
     * pass and every lifecycle pass write) is DEFERRED, never VERIFIED, and health
     * shows it as such; the pass result, and so provisioning success, is unchanged.
     */
    @Test
    public void aDeferringPassIsRecordedAsDeferredNotVerified() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);
        // Provisioning keeps its own success: the pass read back clean.
        assertTrue(result.errors().toString(), result.applied());
        // The deferral travels with the pass result: not verified.
        assertTrue(result.hidesDeferred());
        assertFalse(result.verified());

        // The stored outcome and the verification answer agree: DEFERRED, not verified.
        assertFalse(PolicyReconciliationCoordinator.recordResult(
                context, PolicyReconciliationCoordinator.PROVISIONING_COMPLIANCE_REASON, result));
        ReconciliationRecord.Snapshot record = ReconciliationRecord.read(context);
        assertEquals(ReconciliationRecord.Outcome.DEFERRED, record.outcome());
        assertEquals(SetupPolicyStore.HIDES_DEFERRED_FLAG, record.detail());
        com.example.lockdowndpc.health.DeviceHealthSnapshot snapshot =
                com.example.lockdowndpc.health.DeviceHealthCollector.read(context);
        assertEquals(com.example.lockdowndpc.health.DeviceHealthSnapshot.ReconciliationOutcome.DEFERRED,
                snapshot.reconciliation().outcome());
        com.example.lockdowndpc.health.DeviceHealthAssessor.Assessment assessment =
                com.example.lockdowndpc.health.DeviceHealthAssessor.assess(snapshot, System.currentTimeMillis());
        assertFalse(assessment.has(
                com.example.lockdowndpc.health.DeviceHealthAssessor.Finding.RECONCILIATION_VERIFIED));
        assertTrue(assessment.has(
                com.example.lockdowndpc.health.DeviceHealthAssessor.Finding.RECONCILIATION_DEFERRED));

        // A stored VERIFIED (an older record) is still not shown as verified while
        // the last pass deferred.
        ReconciliationRecord.record(context, ReconciliationRecord.Outcome.VERIFIED, "boot", "");
        assertEquals(com.example.lockdowndpc.health.DeviceHealthSnapshot.ReconciliationOutcome.DEFERRED,
                com.example.lockdowndpc.health.DeviceHealthCollector.read(context).reconciliation().outcome());

        // Once setup completes, the pass that applies the hides is recorded as verified.
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 1);
        assertTrue(PolicyReconciliationCoordinator.recordResult(
                context, "user-setup-complete", LockdownPolicyController.apply(context)));
        assertEquals(ReconciliationRecord.Outcome.VERIFIED, ReconciliationRecord.read(context).outcome());
        assertEquals(com.example.lockdowndpc.health.DeviceHealthSnapshot.ReconciliationOutcome.VERIFIED,
                com.example.lockdowndpc.health.DeviceHealthCollector.read(context).reconciliation().outcome());
    }

    /**
     * Issue #177: the stored outcome is decided by the pass result, not by a separate
     * preference that could be unreadable or stale. A deferring result whose
     * preference says otherwise is still DEFERRED and not verified, and a clean
     * result is VERIFIED whatever the preference says.
     */
    @Test
    public void theStoredOutcomeFollowsThePassResultNotTheDeferralPreference() {
        LockdownPolicyController.PolicyResult deferred =
                new LockdownPolicyController.PolicyResult(true, true, 1, 1, java.util.List.of(), true);
        SetupPolicyStore.recordPassDeferredHides(context, false);
        assertFalse(PolicyReconciliationCoordinator.recordResult(context, "boot", deferred));
        assertEquals(ReconciliationRecord.Outcome.DEFERRED, ReconciliationRecord.read(context).outcome());
        assertEquals(SetupPolicyStore.HIDES_DEFERRED_FLAG, ReconciliationRecord.read(context).detail());

        LockdownPolicyController.PolicyResult clean =
                new LockdownPolicyController.PolicyResult(true, true, 1, 1, java.util.List.of());
        assertFalse(clean.hidesDeferred());
        assertTrue(clean.verified());
        SetupPolicyStore.recordPassDeferredHides(context, true);
        assertTrue(PolicyReconciliationCoordinator.recordResult(context, "boot", clean));
        assertEquals(ReconciliationRecord.Outcome.VERIFIED, ReconciliationRecord.read(context).outcome());

        LockdownPolicyController.PolicyResult failed =
                new LockdownPolicyController.PolicyResult(true, false, 0, 0, java.util.List.of("x"), true);
        assertFalse(failed.verified());
        assertFalse(PolicyReconciliationCoordinator.recordResult(context, "boot", failed));
        assertEquals(ReconciliationRecord.Outcome.FAILED, ReconciliationRecord.read(context).outcome());
    }

    /**
     * Issue #177: the verification callback of an unattended pass gives the same
     * answer as the stored record: a pass that deferred hides is not verified.
     */
    @Test
    public void theVerificationCallbackReportsADeferringPassAsNotVerified() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        // The first pass records protection as enabled, as provisioning does.
        assertTrue(LockdownPolicyController.apply(context).applied());
        java.util.concurrent.atomic.AtomicReference<Boolean> verified =
                new java.util.concurrent.atomic.AtomicReference<>();
        PolicyReconciliationCoordinator.reconcileAsyncVerified(context, "boot", verified::set);
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        assertEquals(Boolean.FALSE, verified.get());
        assertEquals(ReconciliationRecord.Outcome.DEFERRED, ReconciliationRecord.read(context).outcome());

        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 1);
        PolicyReconciliationCoordinator.reconcileAsyncVerified(context, "user-setup-complete", verified::set);
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        assertEquals(Boolean.TRUE, verified.get());
        assertEquals(ReconciliationRecord.Outcome.VERIFIED, ReconciliationRecord.read(context).outcome());
    }

    /** Issue #177: a user_setup_complete that cannot be read as a number does not defer. */
    @Test
    public void anUnreadableSetupValueDoesNotDeferHides() throws Exception {
        android.provider.Settings.Secure.putString(context.getContentResolver(), "user_setup_complete", "x");
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
    }

    @Test
    public void withDeferHidesOffTheHideSetAppliesDuringSetup() throws Exception {
        android.provider.Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", 0);
        assertTrue(SetupPolicyStore.setDefersHides(context, false));
        LockdownPolicyController.apply(context);
        assertTrue(dpm.isApplicationHidden(admin, BLOCKED));
    }

    private static HomeFilterPolicy.Settings filterSettings(String packageName, String signerPin, boolean enabled) {
        HomeFilterPolicy.Routing routing = new HomeFilterPolicy.Routing(
                "T123", "https://vpn.example", "node", "Test");
        HomeFilterPolicy.Config config = new HomeFilterPolicy.Config(
                packageName, "https://filter.example/proxy.pac", signerPin, routing, null);
        return new HomeFilterPolicy.Settings(config, enabled, null, false);
    }

    private void assertHiddenVpnStaysHidden(HomeFilterPolicy.Settings settings) {
        assertTrue(dpm.setApplicationHidden(admin, VPN, true));
        assertTrue(dpm.isApplicationHidden(admin, VPN));
        reconcileFilter(settings);
        assertTrue(dpm.isApplicationHidden(admin, VPN));
    }

    private void assertSuspendedVpnStaysSuspended(HomeFilterPolicy.Settings settings) throws Exception {
        assertEquals(0, dpm.setPackagesSuspended(admin, new String[]{VPN}, true).length);
        assertTrue(dpm.isPackageSuspended(admin, VPN));
        reconcileFilter(settings);
        assertTrue(dpm.isPackageSuspended(admin, VPN));
    }

    private void reconcileFilter(HomeFilterPolicy.Settings settings) {
        // Exercise availability recovery without the package sweep re-hiding a released app.
        List<String> errors = new ArrayList<>();
        HomeFilterController.reconcile(context, dpm, admin, errors,
                new BuiltInBlockExemptions.PassFilter(settings, settings, null));
        assertFalse(errors.toString(), errors.stream().anyMatch(error -> error.startsWith("home-filter:vpn-availability:")));
    }

    private void assertVpnRecoveredInOnePass() throws Exception {
        LockdownPolicyController.PolicyResult result = LockdownPolicyController.apply(context);

        assertFalse(result.errors().toString(),
                result.errors().stream().anyMatch(error -> error.startsWith("home-filter:")));
        assertEquals(VPN, dpm.getAlwaysOnVpnPackage(admin));
        assertFalse(dpm.isApplicationHidden(admin, VPN));
        assertFalse(dpm.isPackageSuspended(admin, VPN));
        // This ordinary app can only be shown once networkVerified is true.
        assertFalse(dpm.isApplicationHidden(admin, ALLOWED));
    }

    private void install(String name) {
        PackageInfo info = new PackageInfo();
        info.packageName = name;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = name;
        info.applicationInfo.enabled = true;
        info.signingInfo = Shadow.newInstanceOf(SigningInfo.class);
        ShadowSigningInfo signingInfo = Shadow.extract(info.signingInfo);
        signingInfo.setSignatures(new Signature[]{new Signature(SIGNER)});
        ShadowPackageManager packages = Shadow.extract(context.getPackageManager());
        packages.installPackage(info);
    }

    private static String signerDigest() throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(SIGNER));
    }

    /** Adds the filter-specific Android calls to Robolectric's package policy. */
    @Implements(DevicePolicyManager.class)
    public static class FilterDevicePolicy extends ShadowDevicePolicyManager {
        private String alwaysOnVpn;
        private boolean lockdown;
        private Set<String> exemptions;
        private final Set<String> caCertificates = new HashSet<>();
        boolean refuseVpn;
        String vpnWithoutLockdown;
        Runnable beforeVpnWrite = () -> {};
        boolean refuseProxyChange;
        boolean refuseCaInstall;
        boolean refuseUninstallUnblock;
        boolean refuseManagedConfigChange;
        BiPredicate<String, Bundle> ignoreManagedConfigWrite = (packageName, restrictions) -> false;
        /** The SM-X230 during setup: Chrome, the default browser, keeps winning http/https. */
        boolean preferredActivityIgnored;

        @Implementation
        protected void addPersistentPreferredActivity(ComponentName admin, android.content.IntentFilter filter,
                                                      ComponentName activity) {
            if (!preferredActivityIgnored) {
                super.addPersistentPreferredActivity(admin, filter, activity);
            }
        }

        @Implementation
        protected void setUninstallBlocked(ComponentName admin, String packageName, boolean blocked) {
            if (!blocked && refuseUninstallUnblock) {
                return;
            }
            super.setUninstallBlocked(admin, packageName, blocked);
        }

        @Implementation
        protected void setApplicationRestrictions(ComponentName admin, String packageName, Bundle restrictions) {
            if (refuseManagedConfigChange) {
                throw new SecurityException("Managed configuration refused");
            }
            if (!ignoreManagedConfigWrite.test(packageName, restrictions)) {
                super.setApplicationRestrictions(admin, packageName, restrictions);
            }
        }
        /** Packages Android refuses to make visible. */
        final Set<String> refuseUnhide = new HashSet<>();
        /** Runs after a package became visible, to fail or stop a pass between two releases. */
        java.util.function.Consumer<String> afterUnhide = packageName -> {};

        @Implementation
        protected boolean setApplicationHidden(ComponentName admin, String packageName, boolean hidden) {
            if (!hidden && refuseUnhide.contains(packageName)) {
                return false;
            }
            boolean wasHidden = isApplicationHidden(admin, packageName);
            boolean changed = super.setApplicationHidden(admin, packageName, hidden);
            if (!hidden && wasHidden) {
                afterUnhide.accept(packageName);
            }
            return changed;
        }

        @Implementation
        protected void setAlwaysOnVpnPackage(ComponentName admin, String packageName, boolean lockdown,
                                             Set<String> exemptions) throws PackageManager.NameNotFoundException {
            beforeVpnWrite.run();
            if (packageName != null) {
                assertFalse(isApplicationHidden(admin, packageName));
                assertFalse(isPackageSuspended(admin, packageName));
            }
            if (refuseVpn) {
                throw new SecurityException("VPN refused");
            }
            alwaysOnVpn = packageName;
            this.lockdown = lockdown && !java.util.Objects.equals(vpnWithoutLockdown, packageName);
            this.exemptions = exemptions;
        }

        /** Global Private DNS, which Robolectric does not shadow. */
        int privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
        String privateDnsHost;
        /** Accepts a host write and keeps the old setting, as a device that does not read back. */
        boolean ignorePrivateDnsHost;
        /** Accepts the automatic-mode write and keeps the old setting. */
        boolean ignorePrivateDnsAutomatic;

        @Implementation(minSdk = android.os.Build.VERSION_CODES.Q)
        protected int getGlobalPrivateDnsMode(ComponentName admin) {
            return privateDnsMode;
        }

        @Implementation(minSdk = android.os.Build.VERSION_CODES.Q)
        protected String getGlobalPrivateDnsHost(ComponentName admin) {
            return privateDnsHost;
        }

        @Implementation(minSdk = android.os.Build.VERSION_CODES.Q)
        protected int setGlobalPrivateDnsModeSpecifiedHost(ComponentName admin, String host) {
            if (ignorePrivateDnsHost) return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
            privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
            privateDnsHost = host;
            return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        }

        @Implementation(minSdk = android.os.Build.VERSION_CODES.Q)
        protected int setGlobalPrivateDnsModeOpportunistic(ComponentName admin) {
            if (ignorePrivateDnsAutomatic) return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
            privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
            privateDnsHost = null;
            return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        }

        private final android.os.Bundle userRestrictions = new android.os.Bundle();

        @Implementation
        protected void addUserRestriction(ComponentName admin, String key) {
            userRestrictions.putBoolean(key, true);
        }

        @Implementation
        protected void clearUserRestriction(ComponentName admin, String key) {
            userRestrictions.remove(key);
        }

        @Implementation
        protected android.os.Bundle getUserRestrictions(ComponentName admin) {
            return new android.os.Bundle(userRestrictions);
        }

        @Implementation
        protected String getAlwaysOnVpnPackage(ComponentName admin) {
            return alwaysOnVpn;
        }

        @Implementation
        protected boolean isAlwaysOnVpnLockdownEnabled(ComponentName admin) {
            return lockdown;
        }

        @Implementation
        protected Set<String> getAlwaysOnVpnLockdownWhitelist(ComponentName admin) {
            return exemptions;
        }

        @Implementation
        protected void setRecommendedGlobalProxy(ComponentName admin, ProxyInfo proxy) {
            if (refuseProxyChange) {
                throw new SecurityException("Proxy refused");
            }
            ConnectivityManager cm = RuntimeEnvironment.getApplication().getSystemService(ConnectivityManager.class);
            Network network = cm.getActiveNetwork();
            cm.bindProcessToNetwork(network);
            ShadowConnectivityManager connectivity = Shadow.extract(cm);
            connectivity.setProxyForNetwork(network, proxy);
        }

        @Implementation
        protected boolean installCaCert(ComponentName admin, byte[] certificate) {
            if (refuseCaInstall) {
                return false;
            }
            return caCertificates.add(HexFormat.of().formatHex(certificate));
        }

        @Implementation
        protected boolean hasCaCertInstalled(ComponentName admin, byte[] certificate) {
            return caCertificates.contains(HexFormat.of().formatHex(certificate));
        }

        @Implementation
        protected void uninstallCaCert(ComponentName admin, byte[] certificate) {
            caCertificates.remove(HexFormat.of().formatHex(certificate));
        }
    }
}
