package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.Uri;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;
import android.webkit.WebView;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.maintenance.MaintenanceAppPolicy;
import com.example.lockdowndpc.maintenance.MaintenanceGuard;
import com.example.lockdowndpc.maintenance.MaintenancePlan;
import com.example.lockdowndpc.maintenance.MaintenanceStore;
import com.example.lockdowndpc.maintenance.MaintenanceWindow;
import com.example.lockdowndpc.ui.BlockedBrowserActivity;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

public final class LockdownPolicyController {
    private static final String TAG = "LockdownPolicy";
    private static final int LINK_HANDLER_VERIFY_ATTEMPTS = 20;
    private static final long LINK_HANDLER_VERIFY_RETRY_DELAY_MS = 100L;

    private LockdownPolicyController() {}

    public static synchronized PolicyResult apply(Context context) {
        if (!ManagementModeStore.read(context).usesLocalPolicy()) {
            return RemotePolicyApplier.refusedLegacyPass();
        }
        return runRecordedPass(context, () -> LightProfileStore.isEnabled(context)
                ? applyLight(context)
                : applyProtectionOn(context, true, new ArrayList<>(), null, null, false));
    }

    /**
     * The LIGHT profile's pass ({@link LightProfileStore}): every application
     * visible except the ones an administrator selected to hide, links to the
     * default browser, and the filter, floor and owner settings enforced.
     */
    private static PolicyResult applyLight(Context context) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            String error = "device-owner-required";
            AllowedAppsStore.markApplyFailed(context, error);
            return new PolicyResult(false, false, 0, 0, List.of(error));
        }
        HomeFilterPolicy.Settings homeFilter = HomeFilterController.readStored(context);
        if (homeFilter == null) return corruptHomeFilter();
        ArrayList<String> errors = new ArrayList<>();
        Set<String> selectedToHide = lightSelection(context);
        // The same guard as the full pass: a selected setup or provisioning package
        // stays visible while hiding it may delete a saved Wi-Fi network. It leaves the
        // hide set before the release, so one an earlier pass hid is made visible again.
        boolean keptForNetwork = withoutKeptSetupPackages(context, selectedToHide, setupNetworkGuard(context));
        int visible = releasePackageHiding(context, dpm, admin, homeFilter, selectedToHide, errors);
        int hidden = hideSelection(context, dpm, admin, selectedToHide, errors);
        com.example.lockdowndpc.wifi.WifiNetworks.recordSetupKept(context, keptForNetwork);
        // System controls: the explicit choices plus the floors (SystemPolicyStore.baseChoices
        // knows LIGHT), so a maintenance window still relaxes what it may.
        applySystemPolicy(context, dpm, admin, homeFilter.enabled(), false, false, errors);
        HomeFilterController.reconcile(context, dpm, admin, errors);
        reconcileOwnerDeviceSettings(context, dpm, admin, false, homeFilter.enabled(), errors);
        protectManagementApps(context, dpm, admin, resolveTrustedManagementPackages(context, errors), errors);
        // An active kiosk keeps its lock task allowlist and HOME preference.
        KioskController.reconcile(context, dpm, admin, errors);
        reconcileCredentialsLock(context, dpm, admin, errors);
        boolean verified = errors.isEmpty();
        if (verified) {
            markLocalPassClean(context);
            Log.i(TAG, "Light policy verified; visible=" + visible + ", hidden=" + hidden);
        } else {
            String summary = summarizeErrors(errors);
            AllowedAppsStore.markApplyFailed(context, summary);
            AuditLog.append(context, AuditEvent.POLICY_APPLY_FAILED, "Policy apply failed: " + summary);
            Log.e(TAG, "Light policy failed verification: " + summary);
        }
        return new PolicyResult(true, verified, hidden, visible, errors);
    }

    /** Under LIGHT only BLOCK_SELECTED hides anything: exactly the selected packages. */
    static Set<String> lightSelection(Context context) {
        if (!AllowedAppsStore.isAllowlistConfigured(context)
                || AllowedAppsStore.getProtectionMode(context) != AllowedAppsStore.ProtectionMode.BLOCK_SELECTED) {
            return Set.of();
        }
        Set<String> selection = new LinkedHashSet<>(AllowedAppsStore.getAllowedPackages(context));
        selection.remove(context.getPackageName());
        selection.removeAll(LockdownPackages.managementPackageNames());
        return selection;
    }

    /**
     * Removes from the LIGHT {@code selection} every installed setup or provisioning
     * package the guard keeps visible ({@link #keepsSetupPackage}). True when one was.
     */
    static boolean withoutKeptSetupPackages(Context context, Set<String> selection,
                                            java.util.function.BooleanSupplier setupMayOwnNetwork) {
        boolean kept = false;
        for (java.util.Iterator<String> each = selection.iterator(); each.hasNext(); ) {
            String packageName = each.next();
            if (LockdownPackages.SETUP_AND_PROVISIONING.contains(packageName)
                    && isInstalled(context.getPackageManager(), packageName)
                    && keepsSetupPackage(packageName, setupMayOwnNetwork)) {
                each.remove();
                kept = true;
            }
        }
        return kept;
    }

    private static int hideSelection(Context context, DevicePolicyManager dpm, ComponentName admin,
                                     Set<String> packages, List<String> errors) {
        int hidden = 0;
        if (deferringHides(context)) {
            return hidden;
        }
        for (String packageName : packages) {
            if (!isInstalled(context.getPackageManager(), packageName)) continue;
            try {
                if (!dpm.isApplicationHidden(admin, packageName)) {
                    dpm.setApplicationHidden(admin, packageName, true);
                }
                if (dpm.isApplicationHidden(admin, packageName)) {
                    hidden++;
                } else {
                    errors.add("package-hide-unverified:" + packageName);
                }
            } catch (RuntimeException exception) {
                errors.add("package-hide:" + packageName + ":" + exception.getClass().getSimpleName());
            }
        }
        return hidden;
    }

    /**
     * Reads at most once per pass, and only when asked: whether hiding a setup or
     * provisioning package could delete a saved Wi-Fi network
     * ({@code WifiNetworks.setupMayOwnNetwork}).
     */
    private static java.util.function.BooleanSupplier setupNetworkGuard(Context context) {
        Boolean[] cached = {null};
        return () -> {
            if (cached[0] == null) {
                cached[0] = com.example.lockdowndpc.wifi.WifiNetworks.setupMayOwnNetwork(context);
            }
            return cached[0];
        };
    }

    /**
     * Whether a pass about to hide {@code packageName} must leave it visible:
     * Android deletes every Wi-Fi network an app saved when the app is hidden or
     * disabled, so a setup or provisioning package stays visible while a saved
     * network it may own exists. Every package pass that hides asks this.
     */
    static boolean keepsSetupPackage(String packageName, java.util.function.BooleanSupplier setupMayOwnNetwork) {
        return LockdownPackages.SETUP_AND_PROVISIONING.contains(packageName) && setupMayOwnNetwork.getAsBoolean();
    }

    /** Temporary enforcement while remote policy projection is unavailable. */
    static synchronized PolicyResult applyRemoteContainment(Context context) {
        if (ManagementModeStore.read(context).usesLocalPolicy()) {
            return RemotePolicyApplier.refusedLegacyPass();
        }
        ArrayList<String> errors = new ArrayList<>();
        try {
            var close = MaintenanceGuard.refresh(context);
            if (close != null && (!close.restoreVerified()
                    || MaintenanceStore.restorePending(context))) {
                errors.add("maintenance-restore-unverified");
            }
        } catch (RuntimeException exception) {
            errors.add("maintenance-restore:" + exception.getClass().getSimpleName());
        }
        // A follow-up pass (the cap fell mid-pass) starts from the same errors.
        List<String> startErrors = List.copyOf(errors);
        return runRecordedPass(context,
                () -> applyProtectionOn(context, false, new ArrayList<>(startErrors), null, null, false));
    }

    /**
     * The strict local floor (remote-management.md 8.4): what holds while a remote
     * device owes the restore of its committed policy after an offline administrator
     * window and that policy cannot be applied (journal unavailable, no committed
     * policy, a failed or interrupted restore, or before the first unlock). It raises
     * the student kiosk controls and the app settings control and, when the window
     * included the kiosk scope, restores kiosk containment: lock task and the kiosk
     * HOME. It reads no projected store and no journal, so every fail-closed path,
     * including the locked-boot receiver, uses this one function. A verified pass
     * replaces it.
     *
     * @return what the floor could not apply; empty when all of it holds
     */
    static synchronized List<String> applyStrictLocalFloor(Context context) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) return List.of("not-device-owner");
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        var floor = java.util.EnumSet.copyOf(StudentKioskHardening.requiredControls());
        floor.add(SystemPolicyControl.APP_CONTROL_SETTINGS);
        var report = SystemPolicyEnforcer.enforceFloor(Build.VERSION.SDK_INT, floor,
                new SystemPolicyDeviceGateway(dpm, admin));
        List<String> errors = new ArrayList<>();
        if (!report.faults().isEmpty()) {
            errors.add("restriction-floor:" + report.faults());
        }
        if (AdminRelockFloor.kioskOwed(context)) {
            KioskController.holdForAdminRelock(context, dpm, admin,
                    AdminRelockFloor.storageUnlocked(context), errors);
            if (!AdminRelockFloor.recordKioskHeld(context)) {
                errors.add("relock-kiosk-marker-save-failed");
            }
        }
        if (!errors.isEmpty()) {
            Log.w(TAG, "Strict local floor: " + errors);
        }
        return errors;
    }

    /**
     * The pass for the journal's committed generation.
     *
     * @param recordReleases stores, before the first such write, the hidden packages
     *                       this pass is about to make visible
     */
    static synchronized PolicyResult applyRemoteProjection(Context context, AdminAuthority authority,
                                                           BooleanSupplier stillCurrent, boolean localeVerified,
                                                           Predicate<Set<String>> recordReleases) {
        return applyRemoteProjection(context, authority, stillCurrent, localeVerified, recordReleases, false);
    }

    static synchronized PolicyResult applyRemoteProjection(Context context, AdminAuthority authority,
                                                           BooleanSupplier stillCurrent, boolean localeVerified,
                                                           Predicate<Set<String>> recordReleases,
                                                           boolean allowKioskWifiConfiguration) {
        if (!AdminAuthority.CommittedPolicy.permits(context, authority) || !stillCurrent.getAsBoolean()) {
            return RemotePolicyApplier.refusedLegacyPass();
        }
        ArrayList<String> errors = new ArrayList<>();
        if (!localeVerified) errors.add("remote-locale-unverified");
        List<String> startErrors = List.copyOf(errors);
        return runRecordedPass(context, () -> applyProtectionOn(
                context, false, new ArrayList<>(startErrors), stillCurrent, recordReleases,
                allowKioskWifiConfiguration));
    }

    /**
     * Hides again the packages an unverified remote pass made visible.
     *
     * @return the packages that could not be proven hidden
     */
    static synchronized Set<String> revokeRemoteReleases(Context context, Set<String> packages) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            return new LinkedHashSet<>(packages);
        }
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        Set<String> exposed = new LinkedHashSet<>();
        String liveVpn;
        try {
            liveVpn = dpm.getAlwaysOnVpnPackage(admin);
        } catch (RuntimeException unreadable) {
            return new LinkedHashSet<>(packages);
        }
        // The same guard as every hiding pass: a setup or provisioning package stays
        // visible while hiding it may delete a saved Wi-Fi network.
        java.util.function.BooleanSupplier setupMayOwnNetwork = setupNetworkGuard(context);
        boolean keptForNetwork = false;
        for (String packageName : packages) {
            try {
                if (!isInstalled(context.getPackageManager(), packageName)) {
                    continue;
                }
                if (keepsSetupPackage(packageName, setupMayOwnNetwork)) {
                    // Kept visible, and kept recorded like the live VPN below, until a
                    // pass verifies with the guard's answer.
                    keptForNetwork = true;
                    exposed.add(packageName);
                    continue;
                }
                if (packageName.equals(liveVpn)) {
                    // The application behind the VPN lockdown that is in force. Hiding it
                    // would take the filter down, so it stays visible and stays recorded
                    // until a pass verifies or another VPN takes over.
                    exposed.add(packageName);
                    continue;
                }
                if (!dpm.isApplicationHidden(admin, packageName)) {
                    dpm.setApplicationHidden(admin, packageName, true);
                }
                if (!dpm.isApplicationHidden(admin, packageName)) {
                    exposed.add(packageName);
                }
            } catch (RuntimeException exception) {
                exposed.add(packageName);
            }
        }
        if (keptForNetwork) {
            com.example.lockdowndpc.wifi.WifiNetworks.recordSetupKept(context, true);
        }
        return exposed;
    }

    /** What the remote package sweep leaves for the end of the pass. */
    private static final class RemoteSweep {
        /** Packages the policy shows. A hidden one is released only by a verified pass. */
        final Set<String> releases = new LinkedHashSet<>();
        /** The filter VPN that is live now. It is hidden only once its replacement or its removal is verified. */
        final Set<String> liveFilterVpn;
        final Set<String> deferredHides = new LinkedHashSet<>();

        RemoteSweep(Set<String> liveFilterVpn) {
            this.liveFilterVpn = liveFilterVpn;
        }
    }

    private static PolicyResult applyProtectionOn(Context context, boolean local, ArrayList<String> errors,
                                                  BooleanSupplier stillCurrent,
                                                  Predicate<Set<String>> recordReleases,
                                                  boolean allowKioskWifiConfiguration) {
        boolean strictRemote = stillCurrent != null;
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        boolean deviceOwner = dpm != null && dpm.isDeviceOwnerApp(context.getPackageName());
        HomeFilterPolicy.Settings homeFilter = HomeFilterController.readStored(context);
        boolean filterReadable = homeFilter != null;
        boolean filterEnabled = filterReadable && homeFilter.enabled();
        // A DNS-only filter has no proxy to route Chrome through.
        String pacUrl = filterReadable && homeFilter.configured() && !homeFilter.config().dnsOnly()
                ? homeFilter.config().pacUrl() : null;
        BuiltInBlockExemptions.Settings exemptions = strictRemote
                ? BuiltInBlockExemptions.Settings.NONE : BuiltInBlockExemptionsStore.read(context);
        SocialPass social = new SocialPass(context, exemptions, activeAdminPackages(dpm));
        boolean chromeInScope = !strictRemote && ChromeFilterExemption.inScope(
                Build.VERSION.SDK_INT, resolveWebViewProvider(context.getPackageManager()));
        ChromeFilterExemption.Decision chromeUnavailable = ChromeFilterExemption.unavailableReason(
                Build.VERSION.SDK_INT, currentWebViewProvider());
        ChromeFilterExemption.Gateway chromeGateway = deviceOwner && chromeInScope
                ? new AndroidChromeGateway(context, dpm, admin) : null;
        // The single containment step runs before any early return. Later
        // package releases wait for network verification, except for the VPN
        // itself, which must be available for verification to succeed.
        ExemptionPassStart.Start start = ExemptionPassStart.begin(new ExemptionPassStart.Steps() {
            @Override
            public boolean deviceOwner() {
                return deviceOwner;
            }

            @Override
            public boolean homeFilterReadable() {
                return filterReadable;
            }

            @Override
            public BuiltInBlockExemptions.PassFilter settleFilter() {
                return strictRemote ? new BuiltInBlockExemptions.PassFilter(homeFilter, homeFilter, null)
                        : HomeFilterController.settledFilter(context, homeFilter);
            }

            @Override
            public ChromeFilterExemption.Decision unavailableDecision() {
                return chromeUnavailable;
            }

            @Override
            public void containSocial(List<String> containErrors) {
                containUnexemptedSocial(context, dpm, admin, social, containErrors);
            }

            @Override
            public void containWebViewProvider(List<String> containErrors) {
                suspendBrowserBackedWebViewIfNeeded(context, dpm, admin, containErrors);
            }

            @Override
            public void recordEarlyReadback(List<String> readbackErrors) {
                if (!strictRemote) {
                    recordExemptionReadback(context, dpm, admin, exemptions,
                            chromeInScope ? ChromeFilterExemption.Decision.FILTER_DISABLED : chromeUnavailable,
                            readbackErrors);
                }
            }

            @Override
            public boolean continuesVerifiedPass() {
                return filterReadable && BuiltInBlockExemptionsStore.continuesVerifiedPass(context, homeFilter);
            }

            @Override
            public ChromeFilterExemption.Containment containChrome(
                    List<String> containErrors, boolean mayKeepAllowed) {
                // setup.deferHides: Chrome is not hidden during setup either.
                return chromeGateway == null || deferringHides(context) ? null : ChromeFilterExemption.contain(
                        exemptions.chrome(), filterEnabled, pacUrl, mayKeepAllowed, chromeGateway, containErrors);
            }

            @Override
            public void markApplyStarted() {
                if (local) {
                    AllowedAppsStore.markApplyStarted(context);
                }
            }

            @Override
            public boolean protectionActive() {
                return !local || AllowedAppsStore.isProtectionEnabled(context);
            }

            @Override
            public ChromeFilterExemption.Decision decideChrome(
                    ChromeFilterExemption.Containment containment,
                    boolean protectionActive,
                    List<String> decideErrors) {
                return ChromeFilterExemption.decide(containment, exemptions.chrome(), protectionActive,
                        filterEnabled, pacUrl, chromeGateway, decideErrors);
            }
        }, errors);
        if (start.stop() == ExemptionPassStart.Stop.CORRUPT_HOME_FILTER) {
            errors.add(0, HomeFilterController.CORRUPT_CONFIGURATION);
            if (deviceOwner && strictRemote) {
                // The kiosk does not wait on the filter: kiosk-off releases it here too,
                // so HOME never stays on a host that finishes itself.
                KioskController.enterRemote(context, dpm, admin, errors);
            }
            if (deviceOwner) {
                // Preserve the live VPN, proxy and CA. Active windows still
                // suspend their targets and ended windows keep their suspensions.
                reconcileScheduleWithoutFilter(context, dpm, admin, social, chromeInScope, errors);
            }
            return new PolicyResult(deviceOwner, false, 0, 0, errors);
        }
        if (start.stop() == ExemptionPassStart.Stop.NOT_DEVICE_OWNER) {
            String error = "device-owner-required";
            if (local) {
                AllowedAppsStore.markApplyFailed(context, error);
            }
            return new PolicyResult(false, false, 0, 0, List.of(error));
        }
        ChromeFilterExemption.Decision chrome = start.chrome();
        // The home filter settings this pass enforces, settled once: a held
        // teardown is "enabled" to system policy, packages and reconciliation.
        BuiltInBlockExemptions.PassFilter passFilter = start.filter();
        HomeFilterPolicy.Settings enforcedFilter = passFilter.effective();
        SystemPolicyPass systemPolicy = applySystemPolicy(
                context, dpm, admin, enforcedFilter.enabled(), strictRemote, allowKioskWifiConfiguration, errors);
        if (strictRemote) verifyRemoteControls(systemPolicy.report(),
                SystemPolicyStore.explicitChoices(context).keySet(), Build.VERSION.SDK_INT, errors);
        reconcileOwnerDeviceSettings(context, dpm, admin, strictRemote, enforcedFilter.enabled(), errors);
        // Resolved from this pass's read-back evidence, never from the stored
        // switch: a compatibility mode whose install lock the device did not
        // confirm leaves the Store hidden and the pass unverified.
        PlayStoreCompatibility.State playCompatibility = PlayStoreCompatibility.evaluate(
                PlayStoreCompatibilityStore.isEnabled(context),
                systemPolicy.relaxedByMaintenance(),
                systemPolicy.report());
        if (playCompatibility.faultsProtection()) {
            errors.add(PlayStoreCompatibility.INSTALL_LOCK_UNVERIFIED_ERROR);
        }
        Set<String> trustedManagement = resolveTrustedManagementPackages(context, errors);
        // Night and work hours are evaluated once per pass from the clock; no
        // stored "in window" flag is trusted.
        ScheduleSettings schedule = strictRemote ? ScheduleSettings.OFF : ScheduleStore.read(context);
        Instant scheduleNow = Instant.now();
        // Kiosk reconciles before the link handlers: turning kiosk off clears
        // every persistent preferred activity of this package, and
        // routeLinks below re-registers the managed-filtering ones.
        // A remote pass enters a committed kiosk here as well, so containment never
        // waits on the network read-back; it reads the kiosk back at the end.
        if (!strictRemote) KioskController.reconcile(context, dpm, admin, errors);
        else KioskController.enterRemote(context, dpm, admin, errors);
        // Settled once, after kiosk (whose target stays available) and before
        // every package step: while a window is active, no step lifts a
        // suspension on a window target, whatever the ownership record says.
        ScheduleDeviceGateway scheduleGateway = new ScheduleDeviceGateway(context, dpm, admin);
        ScheduleSuspension.Hold scheduleHold = scheduleHold(context, dpm, schedule, scheduleNow,
                schedulePassCore(context, trustedManagement, enforcedFilter, playCompatibility),
                social, scheduleGateway);
        LinkHandlerSweep.Keep linkKeep = linkHandlerKeep(context, dpm, admin, chromeInScope, social, enforcedFilter);
        if (!chrome.shown()) {
            routeLinks(context, dpm, admin, false, linkKeep, errors);
        }
        protectManagementApps(context, dpm, admin, trustedManagement, errors);
        // The credentials lock first, so the CA check that follows cannot be
        // undone from Android Settings before Chrome is released on it.
        boolean lockConfirmed = strictRemote || reconcileCredentialsLock(context, dpm, admin, errors);
        if (strictRemote && KioskConfigStore.requiresContainment(context) && !deferringHides(context)
                && !KioskConfigStore.wasEscapeSurfaceHidingApplied(context)
                && !KioskController.recordEscapeSurfaceState(context, true)) {
            errors.add("journal-write-failed");
            return new PolicyResult(true, false, 0, 0, errors);
        }
        RemoteSweep remoteSweep = strictRemote
                ? new RemoteSweep(HomeFilterController.liveFilterVpnPackages(context, dpm, admin)) : null;
        int[] packageCounts = strictRemote
                ? applyPackagePolicy(context, dpm, admin, trustedManagement, playCompatibility, enforcedFilter,
                        social, chromeInScope, scheduleHold, false, true, remoteSweep, linkKeep, errors)
                : null;
        boolean networkVerified = false;
        try {
            networkVerified = strictRemote
                    ? HomeFilterController.reconcileRemote(context, dpm, admin, enforcedFilter, recordReleases, errors)
                    : HomeFilterController.reconcile(context, dpm, admin, errors, passFilter);
        } catch (RuntimeException exception) {
            errors.add("home-filter:reconcile:" + exception.getClass().getSimpleName());
        }
        // Leaving a kiosk does not wait on the network either: kiosk-off is the local
        // way out and has to work while the filter cannot be verified. The escape
        // surfaces stay hidden until a verified pass releases them.
        if (strictRemote && stillCurrent.getAsBoolean()
                && ((networkVerified && errors.isEmpty()) || KioskController.holdsKioskToRelease(context))) {
            try {
                if (KioskController.reconcileRemote(context, dpm, admin, errors)) {
                    // Leaving kiosk cleared this package's link handlers, which were
                    // registered above. A verified pass must end with them in place.
                    routeLinks(context, dpm, admin, false, linkKeep, errors);
                }
            } catch (RuntimeException refused) {
                errors.add("kiosk-readback-unavailable");
            }
        }
        if (strictRemote) {
            finishRemoteVisibility(context, dpm, admin, remoteSweep, packageCounts,
                    networkVerified, stillCurrent, recordReleases, errors);
        } else {
            packageCounts = applyPackagePolicy(context, dpm, admin, trustedManagement, playCompatibility,
                    enforcedFilter, social, chromeInScope, scheduleHold, networkVerified, !local, null, linkKeep,
                    errors);
            // Under the package step's own rule for showing a package: only once
            // the network is verified. The strict remote pass releases nothing
            // outside its journal, so a sweep suspension stays there (fail closed).
            if (networkVerified) {
                releaseLinkHandlerSuspensions(context, dpm, admin, linkKeep, chromeInScope, scheduleHold, errors);
            }
        }
        suspendBrowserBackedWebViewIfNeeded(context, dpm, admin, errors);
        if (chromeInScope) {
            // Chrome is released only now, on evidence taken after the lock:
            // the home filter's own reconciliation reported no error. Links
            // follow the final, verified result rather than the earlier decision.
            boolean filterConfirmed = homeFilter.enabled()
                    && !passFilter.held() && networkVerified && lockConfirmed;
            boolean routedAway = !chrome.shown();
            BuiltInBlockExemptions.Observed beforeRelease = ChromeFilterExemption.observe(chromeGateway);
            // Inside a window that targets Chrome, the release suspends it
            // before showing it and never lifts that suspension: the schedule
            // step below may fail, and must not find Chrome launchable.
            chrome = ChromeFilterExemption.release(chrome, filterConfirmed,
                    scheduleHold.targets(BuiltInBlockExemptions.CHROME), chromeGateway, errors);
            if (ChromeFilterExemption.unhidByRelease(beforeRelease, chrome)) {
                // This pass changed Chrome from hidden to visible on confirmed
                // evidence; the package event Android sends for that may
                // continue this pass. An already-visible Chrome sends none.
                BuiltInBlockExemptionsStore.recordChromeRelease(context, homeFilter);
            }
            if (chrome.shown()) {
                // Link routing is not a release condition: a routing failure
                // is reported, falls back to the blocked page, and neither
                // fails the pass nor hides Chrome again.
                ArrayList<String> routingWarnings = new ArrayList<>();
                routeLinks(context, dpm, admin, true, linkKeep, routingWarnings);
                String summary = summarizeErrors(routingWarnings);
                if (!routingWarnings.isEmpty()) {
                    Log.w(TAG, "Chrome link routing unverified: " + summary);
                }
                // Audited only on a change: the first failure and the recovery.
                boolean routingFailed = !routingWarnings.isEmpty();
                String auditLine = BuiltInBlockExemptionsStore.routingOutcome(context, routingFailed, summary);
                if (auditLine != null) {
                    AuditLog.append(context, routingFailed
                            ? AuditEvent.EXEMPTION_ROUTING_UNVERIFIED
                            : AuditEvent.EXEMPTION_ROUTING_RECOVERED, auditLine);
                }
            } else if (!routedAway) {
                routeLinks(context, dpm, admin, false, linkKeep, errors);
            }
        }
        // Last of the package steps, so a package an earlier step made visible
        // in this pass (Chrome's release included) is covered by an active window.
        if (!strictRemote) {
            reconcileSchedule(context, dpm, admin, schedule, scheduleNow, scheduleHold, scheduleGateway,
                    chromeInScope, chrome, social, networkVerified, errors);
        }
        if (!strictRemote) recordExemptionReadback(context, dpm, admin, exemptions, chrome, errors);
        // After every step that changes visibility: no step above may have
        // re-exposed a browser or moved the links away from their target.
        // While setup.deferHides holds hides back, a visible browser may still own
        // the links; the pass at user_setup_complete contains it and verifies them.
        if (!deferringHides(context)) {
            verifyLinksAtPassEnd(context, dpm, admin, linkKeep, chrome.shown(), errors);
        }
        // The package steps may lift a suspension (a shown social app, a
        // released link handler); a kiosk with app tiles re-asserts its own.
        if (!strictRemote) {
            KioskController.reconcileTileContainment(context, dpm, admin, KioskConfigStore.read(context), errors);
        }
        if (strictRemote && !stillCurrent.getAsBoolean()) errors.add("remote-policy-target-changed");
        boolean verified = errors.isEmpty();
        if (!strictRemote) recordScheduleOutcome(context, schedule, scheduleNow, verified);
        if (verified) {
            if (enforcedFilter.enabled() && conflictsWithHomeFilter(context, liveMaintenanceWindow(context))) {
                clearMaintenanceWindow(context, "home-filter");
            }
            if (local) {
                markLocalPassClean(context);
            }
            // The next pass may keep an allowed Chrome as it is only while it
            // continues this one: same boot, same home filter settings.
            if (!strictRemote) BuiltInBlockExemptionsStore.recordVerifiedPass(context, homeFilter);
            Log.i(TAG, "Policy apply verified; blocked=" + packageCounts[0]
                    + ", allowed=" + packageCounts[1]);
        } else {
            String summary = summarizeErrors(errors);
            if (local) {
                AllowedAppsStore.markApplyFailed(context, summary);
            }
            AuditLog.append(context, AuditEvent.POLICY_APPLY_FAILED, "Policy apply failed: " + summary);
            Log.e(TAG, "Policy apply failed verification: " + summary);
        }
        return new PolicyResult(true, verified, packageCounts[0], packageCounts[1], errors);
    }

    public static synchronized PolicyResult pause(Context context) {
        if (!ManagementModeStore.read(context).usesLocalPolicy()) {
            return RemotePolicyApplier.refusedLegacyPass();
        }
        // A pause hides nothing, so nothing is held back for setup either.
        beginPassDeferralRecord();
        endPassDeferralRecord(context);
        HomeFilterPolicy.Settings homeFilter = HomeFilterController.readStored(context);
        if (homeFilter == null) return corruptHomeFilter();
        // Before anything changes: remove the continuation evidence, durably,
        // or refuse the pause.
        boolean started = PauseStart.begin(new PauseStart.Steps() {
            @Override
            public boolean invalidateContinuation() {
                return BuiltInBlockExemptionsStore.invalidateContinuation(context);
            }

            @Override
            public void markPauseStarted() {
                AllowedAppsStore.markPauseStarted(context);
            }
        });
        if (!started) {
            return new PolicyResult(true, false, 0, 0, List.of(PauseStart.REFUSED_ERROR));
        }
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            String error = "device-owner-required";
            AllowedAppsStore.markPauseFailed(context, error);
            return new PolicyResult(false, false, 0, 0, List.of(error));
        }

        ArrayList<String> errors = new ArrayList<>();
        // Maintenance is an exception to an enforced policy, so pausing ends it.
        // The record is dropped before the restrictions are released rather than
        // after: if this pass dies midway, the next maintenance refresh must not
        // find a window and "restore" the base policy onto a device an
        // administrator has just paused.
        clearMaintenanceWindow(context, "pause");
        releaseSystemPolicy(context, dpm, admin, errors);
        int visibleCount = releasePackageHiding(context, dpm, admin, homeFilter, Set.of(), errors);
        protectManagementApps(context, dpm, admin, resolveTrustedManagementPackages(context, errors), errors);
        // Pausing managed filtering is not a way out of kiosk: an active kiosk
        // keeps its lock task allowlist and re-registers the HOME preference that
        // clearPackagePersistentPreferredActivities() above removed.
        KioskController.reconcile(context, dpm, admin, errors);
        HomeFilterController.reconcile(context, dpm, admin, errors);
        BuiltInBlockExemptions.Settings exemptions = BuiltInBlockExemptionsStore.read(context);
        reconcileCredentialsLock(context, dpm, admin, errors);
        recordExemptionReadback(context, dpm, admin, exemptions,
                ChromeFilterExemption.Decision.PROTECTION_PAUSED, errors);
        boolean verified = errors.isEmpty();
        if (verified) {
            AllowedAppsStore.markPauseSucceeded(context);
            Log.i(TAG, "Policy pause verified; visible=" + visibleCount);
        } else {
            String summary = summarizeErrors(errors);
            AllowedAppsStore.markPauseFailed(context, summary);
            AuditLog.append(context, AuditEvent.POLICY_PAUSE_FAILED, "Policy pause failed: " + summary);
            Log.e(TAG, "Policy pause failed verification: " + summary);
        }
        return new PolicyResult(true, verified, 0, visibleCount, errors);
    }

    /**
     * Makes every application this DPC may have hidden visible again, and releases
     * link routing, Chrome routing, contained-browser suspensions and night-hours
     * suspensions. Shared by pause and the LIGHT profile.
     *
     * @param keepHidden packages to leave as they are (LIGHT's explicit selection)
     * @return how many packages were verified visible
     */
    private static int releasePackageHiding(Context context, DevicePolicyManager dpm, ComponentName admin,
                                            HomeFilterPolicy.Settings homeFilter, Set<String> keepHidden,
                                            List<String> errors) {
        try {
            dpm.clearPackagePersistentPreferredActivities(admin, context.getPackageName());
        } catch (RuntimeException exception) {
            errors.add("link-block-clear:" + exception.getClass().getSimpleName());
        }
        // Chrome's exemption routing is released with everything else.
        clearChromeRouting(dpm, admin, errors);
        setBlockedBrowserComponentEnabled(context, false, errors);

        Set<String> packagesToShow = new LinkedHashSet<>();
        for (ApplicationInfo info : getInstalledApplications(context.getPackageManager())) {
            packagesToShow.add(info.packageName);
        }
        // PackageManager may omit applications that the DPC itself hid. Add every
        // package we may have managed explicitly so pause always restores it.
        packagesToShow.addAll(LockdownPackages.ALWAYS_BLOCKED);
        packagesToShow.addAll(LockdownPackages.KNOWN_BROWSER_AND_SOCIAL);
        packagesToShow.addAll(AllowedAppsStore.getManagedPackages(context));
        // Catch-all link handlers the link routing hid, which no catalogue names.
        Set<String> linkHandlers = LinkHandlerSweep.recorded(context);
        packagesToShow.addAll(linkHandlers);
        if (homeFilter.enabled()) packagesToShow.add(homeFilter.config().vpnPackage());
        // A device that never enabled kiosk skips this entirely; one that did must
        // get its escape surfaces back even though they are hidden from bulk
        // queries. An active kiosk keeps them hidden: pausing managed filtering is
        // not a way to widen kiosk.
        boolean kioskActive = KioskConfigStore.requiresContainment(context);
        if (!kioskActive && KioskConfigStore.wasEscapeSurfaceHidingApplied(context)) {
            packagesToShow.addAll(LockdownPackages.KIOSK_ESCAPE_SURFACES);
        }
        if (!isUserSetupComplete(context)) {
            packagesToShow.remove(LockdownPackages.SETUP_WIZARD);
        }

        packagesToShow.removeAll(keepHidden);
        int visibleCount = 0;
        for (String packageName : packagesToShow) {
            if (packageName.equals(context.getPackageName())) {
                continue;
            }
            // The static browser/store catalog contains packages from many OEMs.
            // DevicePolicyManager may return false (instead of throwing) when
            // asked to update a package that is not present, which would turn a
            // successful pause into a false failure. Hidden apps still report
            // FLAG_INSTALLED, so this does not skip packages managed by this DPC.
            if (!isInstalled(context.getPackageManager(), packageName)) {
                continue;
            }
            try {
                boolean wasHidden = dpm.isApplicationHidden(admin, packageName);
                boolean updated = dpm.setApplicationHidden(admin, packageName, false);
                boolean hidden = dpm.isApplicationHidden(admin, packageName);
                if (hidden || (!updated && wasHidden)) {
                    errors.add("package-release-unverified:" + packageName);
                } else if ((!BuiltInBlockExemptions.isExemptableSocial(packageName)
                            && !linkHandlers.contains(packageName))
                        || releaseSuspension(dpm, admin, packageName, errors)) {
                    // A catalogue social app or a contained browser may also carry
                    // a containment-fallback suspension; it is visible only once
                    // that is lifted too, and the sweep forgets having applied it.
                    if (linkHandlers.contains(packageName)
                            && !LinkHandlerSweep.dropSuspendedRecord(context, packageName)) {
                        errors.add(LinkHandlerSweep.RELEASE_UNVERIFIED + ":" + packageName);
                    }
                    visibleCount++;
                }
            } catch (IllegalArgumentException ignored) {
                // Known package is not installed on this device.
            } catch (RuntimeException exception) {
                errors.add("package-release:" + packageName + ":" + exception.getClass().getSimpleName());
            }
        }
        unsuspendBrowserProviders(dpm, admin, errors);
        // Night and work hours are released like every other protection, and the
        // boundary alarm is cancelled until the standard profile applies again.
        ScheduleSuspension.releaseAll(new ScheduleDeviceGateway(context, dpm, admin), errors);
        return visibleCount;
    }

    private static PolicyResult corruptHomeFilter() {
        return new PolicyResult(false, false, 0, 0,
                List.of(HomeFilterController.CORRUPT_CONFIGURATION));
    }

    /**
     * Applies the administrator's system policy controls and verifies each one.
     *
     * <p>This replaces the fixed restriction list 0.5.1 sent unconditionally.
     * The set is not narrower: {@link SystemPolicyControl} defaults reproduce that
     * list exactly for a device with no stored choices, so an upgraded pilot
     * enforces what it enforced before — including keeping developer options and
     * ADB available, which the pilot still uses as its recovery path.
     *
     * <p>Only a <em>critical</em> control the administrator actually asked for can
     * add an error here, and an error is what makes {@code apply} report the
     * policy as unverified and drives the console's fault state. An advisory
     * refusal and a restriction this Android release does not implement are
     * recorded and shown, but neither is allowed to brick a working device.
     */
    private static SystemPolicyPass applySystemPolicy(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            boolean homeFilterEnabled,
            boolean strictRemote,
            boolean allowKioskWifiConfiguration,
            List<String> errors
    ) {
        SystemPolicyProfile profile = SystemPolicyStore.effectiveProfile(context);
        MaintenancePlan plan = maintenancePlanFor(context, profile, homeFilterEnabled);
        Map<SystemPolicyControl, Boolean> choices = plan == null
                ? SystemPolicyStore.baseChoices(context, homeFilterEnabled, allowKioskWifiConfiguration)
                : plan.effectiveChoices();
        SystemPolicyReport report = SystemPolicyEnforcer.enforce(
                Build.VERSION.SDK_INT,
                profile,
                choices,
                new SystemPolicyDeviceGateway(dpm, admin)
        );
        if (!recordSystemPolicy(context, report, strictRemote)) errors.add("journal-write-failed");
        for (SystemPolicyControlStatus fault : report.faults()) {
            errors.add("system-policy:" + fault.summary());
        }
        return new SystemPolicyPass(report, plan == null ? Set.of() : plan.relaxed());
    }

    /**
     * Device-wide owner settings that are local only. v1 fleet policies do not
     * carry them, so a remote pass leaves them alone, and a device moved to remote
     * management keeps whatever FRP it had. A failure here makes the pass unverified.
     */
    static void reconcileOwnerDeviceSettings(Context context, DevicePolicyManager dpm, ComponentName admin,
                                             boolean strictRemote, List<String> errors) {
        reconcileOwnerDeviceSettings(context, dpm, admin, strictRemote,
                HomeFilterController.isEnabled(context), errors);
    }

    static void reconcileOwnerDeviceSettings(Context context, DevicePolicyManager dpm, ComponentName admin,
                                             boolean strictRemote, boolean homeFilterOn, List<String> errors) {
        // The device owner's saved Wi-Fi networks, read back by SSID on every pass and
        // reported in health. Advisory: a kiosk without Wi-Fi is still contained, so a
        // missing network never makes the pass unverified.
        try {
            for (String note : com.example.lockdowndpc.wifi.WifiNetworks.reconcile(context)) {
                Log.w(TAG, note);
            }
        } catch (RuntimeException unreadable) {
            Log.w(TAG, "wifi-readback-failed:" + unreadable.getClass().getSimpleName());
        }
        if (strictRemote) {
            // A fleet policy carries the family filter (filter.familyDns), which the
            // remote projection stored: reconcile it and read Private DNS back. FRP and
            // the update window stay local.
            reconcileFamilyFilter(context, dpm, admin, homeFilterOn, errors);
            return;
        }
        FactoryResetProtection.Result frp = FactoryResetProtectionStore.reconcile(context, dpm, admin);
        if (frp.faultsProtection()) errors.add("frp:" + frp.detail());
        // OS updates install only inside the daily window (default 02:00-04:00).
        SystemUpdateWindow.Result window = SystemUpdateWindowStore.reconcile(context, dpm, admin);
        if (window.faultsProtection()) errors.add("system-update-window:" + window.detail());
        reconcileFamilyFilter(context, dpm, admin, homeFilterOn, errors);
    }

    /** Light family filter: Private DNS pinned to a filtering resolver, Chrome DoH off, each read back. */
    private static void reconcileFamilyFilter(Context context, DevicePolicyManager dpm, ComponentName admin,
                                              boolean homeFilterOn, List<String> errors) {
        FamilyFilter.HomeFilterMode homeFilterMode = !homeFilterOn ? FamilyFilter.HomeFilterMode.OFF
                : HomeFilterController.isDnsOnly(context) ? FamilyFilter.HomeFilterMode.DNS_ONLY
                : FamilyFilter.HomeFilterMode.FULL;
        FamilyFilter.Result family = FamilyFilterStore.reconcile(context, dpm, admin, homeFilterMode);
        if (family.fault()) errors.add("family-filter:" + family.detail());
        try {
            MacDnsWatch.schedule(context);
        } catch (RuntimeException scheduling) {
            // The watchdog is best effort; the next pass arms it again.
        }
    }

    static void verifyRemoteControls(SystemPolicyReport report, Set<SystemPolicyControl> explicit,
                                     int sdk, List<String> errors) {
        for (SystemPolicyControlStatus status : report.statuses()) {
            // A value the device already satisfies by not restricting is enforced.
            // A control that is on must be in force, in full when the fleet named it.
            if (status.failed()
                    || (status.requested() && status.outcome() != SystemPolicyOutcome.APPLIED)
                    || (status.requested() && explicit.contains(status.control())
                        && !status.control().unsupportedRestrictions(sdk).isEmpty())) {
                errors.add("remote-system-policy:" + status.summary());
            }
        }
        for (SystemPolicyControl control : explicit) {
            if (report.statusOf(control) == null) errors.add("remote-system-policy:" + control.storageKey());
        }
    }

    /**
     * What one system policy pass asked for, and what a live window relaxed.
     *
     * <p>The two are kept apart because they mean opposite things to the Google
     * Play compatibility gate: a control the device refused to enforce is a
     * failure that must hide the Store again, while a control an authenticated,
     * bounded, audited window deliberately opened is not.
     *
     * @param report               the read-back evidence of the pass
     * @param relaxedByMaintenance controls a live window legitimately turned off
     */
    private record SystemPolicyPass(
            SystemPolicyReport report,
            Set<SystemPolicyControl> relaxedByMaintenance
    ) {}

    /**
     * The maintenance plan this pass must apply, or {@code null} when no window
     * is live and the base policy stands on its own.
     *
     * <p>An apply is not the only thing that reaches this code: a reboot, a
     * package install and a periodic sweep all reconcile the policy. Without this,
     * any of them landing during an open maintenance window would silently
     * re-assert the restrictions the window had cleared — the technician would be
     * looking at a console that says a capability is open while the device had
     * already taken it away again. So the window, when one is live, is part of
     * what the base policy means.
     *
     * <p>A window that has lapsed is deliberately ignored here rather than
     * closed: closing is {@code MaintenanceGuard}'s job, it has to be read back,
     * and this pass re-applies the base policy anyway, which is the same device
     * state a restore would produce.
     */
    private static MaintenancePlan maintenancePlanFor(
            Context context,
            SystemPolicyProfile profile,
            boolean homeFilterEnabled
    ) {
        MaintenanceWindow window = liveMaintenanceWindow(context);
        if (window == null) {
            return null;
        }
        if (homeFilterEnabled && conflictsWithHomeFilter(context, window)) {
            return null;
        }
        // The full liveness evaluation, not a bare expiry check. An expiry-only
        // test reads a pre-reboot window as live — after a restart the monotonic
        // clock is near zero, comfortably below the old deadline — so a boot-time
        // reconcile would re-apply the window's relaxations and record the pass
        // as verified. The state machine's reboot and clock checks are the same
        // ones MaintenanceGuard closes the window with; this pass merely ignores
        // a window the guard would not honour, and leaves the closing (which
        // must be read back and audited) to the guard.
        //
        // The base handed in is SystemPolicyStore.baseChoices, so a window is an
        // exception to the policy this device is actually configured for — the
        // Google Play compatibility floor included — rather than to the raw
        // switches, which would silently drop the floor for the window's duration.
        return MaintenancePlan.forWindow(profile, SystemPolicyStore.baseChoices(context, homeFilterEnabled), window);
    }

    /** The stored window only when the state machine would still honour it. */
    private static MaintenanceWindow liveMaintenanceWindow(Context context) {
        return MaintenanceStore.liveWindow(context);
    }

    private static boolean conflictsWithHomeFilter(Context context, MaintenanceWindow window) {
        return window != null && !HomeFilterPolicy.permitsRelaxing(
                window.relaxableControls(), HomeFilterController.isDnsOnly(context));
    }

    /** Clears a maintenance record whose policy is handled by the enclosing pass. */
    private static void clearMaintenanceWindow(Context context, String reason) {
        try {
            boolean hadWindow = MaintenanceStore.readWindow(context) != null
                    || MaintenanceStore.restorePending(context);
            MaintenanceStore.clearWindow(context);
            MaintenanceStore.clearRestorePending(context);
            MaintenanceGuard.arm(context, null);
            if (hadWindow) {
                AuditLog.append(context, AuditEvent.MAINTENANCE_CLOSED, "maintenance:closed-by-" + reason);
            }
        } catch (RuntimeException exception) {
            // The enclosing policy pass still enforces its own restrictions.
            Log.e(TAG, "Could not clear the maintenance record", exception);
        }
    }

    /**
     * Withdraws every system policy control for {@code pause}.
     *
     * <p>Pause keeps the stricter rule 0.5.1 used: any restriction that will not
     * come off is a pause failure, advisory or not. A paused device that is still
     * enforcing something is exactly the state an administrator is trying to
     * leave, so it may not be reported as a clean pause.
     */
    private static void releaseSystemPolicy(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        SystemPolicyReport report = SystemPolicyEnforcer.release(
                Build.VERSION.SDK_INT,
                new SystemPolicyDeviceGateway(dpm, admin),
                HomeFilterController.enforcedEnabled(context)
                        ? HomeFilterPolicy.requiredControls(HomeFilterController.isDnsOnly(context)) : Set.of()
        );
        recordSystemPolicy(context, report, false);
        for (SystemPolicyControlStatus failure : report.failures()) {
            errors.add("system-policy-release:" + failure.summary());
        }
    }

    /**
     * Audits what changed, then stores the pass as the console's evidence.
     *
     * <p>Only problems are audited, and only when the outcome differs from the
     * one already on file. Reconciliation runs on every boot and every package
     * change; appending a line per control per pass would evict the
     * administrator actions the 50-entry log exists to keep.
     */
    private static boolean recordSystemPolicy(Context context, SystemPolicyReport report, boolean strictRemote) {
        for (SystemPolicyControlStatus status : report.statuses()) {
            boolean problem = status.failed()
                    || (status.requested()
                        && status.outcome() == SystemPolicyOutcome.UNSUPPORTED);
            if (!problem
                    || SystemPolicyStore.lastOutcome(context, status.control())
                        == status.outcome()) {
                continue;
            }
            AuditLog.append(
                    context,
                    AuditEvent.SYSTEM_POLICY_UNVERIFIED,
                    context.getString(R.string.audit_system_policy_unverified, status.summary())
            );
        }
        if (strictRemote) {
            return SystemPolicyStore.saveReportDurably(context, report);
        }
        SystemPolicyStore.saveReport(context, report);
        return true;
    }

    /**
     * Routes {@code http} and {@code https} links and reads the routing back.
     *
     * <p>Without the Chrome exemption, links go to {@link BlockedBrowserActivity},
     * as they always have. With it, they go to Chrome's view activity and the
     * blocked-browser component is disabled, so Android's persistent preference
     * resolves to Chrome deterministically. Custom Tabs and Trusted Web
     * Activities that open in Chrome run inside the Chrome package and are
     * governed by its managed configuration.
     *
     * @return whether links were verified to reach Chrome; always {@code false}
     *         when routing to the blocked-browser screen
     */
    private static boolean routeLinks(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            boolean toChrome,
            LinkHandlerSweep.Keep keep,
            List<String> errors
    ) {
        // The default-browser role holder hides every other catch-all browser
        // from resolution, the target included; it goes first (LinkHandlerSweep).
        LinkHandlerSweep.Gateway handlers = new LinkHandlerSweep.AndroidGateway(context, dpm, admin);
        if (!deferringHides(context)) {
            LinkHandlerSweep.sweep(handlers, keep, LinkHandlerSweep.owned(LinkHandlerSweep.recorded(context), keep));
        }
        if (toChrome) {
            ComponentName target = resolveBrowserViewActivity(
                    context.getPackageManager(), BuiltInBlockExemptions.CHROME);
            ArrayList<String> routeErrors = new ArrayList<>();
            if (target != null) {
                setBlockedBrowserComponentEnabled(context, false, routeErrors);
                configureLinkHandler(context, dpm, admin, target, handlers, keep, routeErrors);
                if (routeErrors.isEmpty()) {
                    return true;
                }
            }
            errors.addAll(routeErrors);
            errors.add("browser-route-unresolved");
        }
        clearChromeRouting(dpm, admin, errors);
        setBlockedBrowserComponentEnabled(context, true, errors);
        configureLinkHandler(context, dpm, admin,
                new ComponentName(admin.getPackageName(), BlockedBrowserActivity.class.getName()),
                handlers, keep, errors);
        return false;
    }

    /**
     * What the browser sweep never contains in this pass (LinkHandlerSweep.Keep).
     * Each package is kept visible, or owned, by another step of the pass. An
     * unreadable inventory marks the set incomplete: nothing new outside the
     * catalogues is contained, nothing owned is released, and the pass fails.
     */
    private static LinkHandlerSweep.Keep linkHandlerKeep(
            Context context, DevicePolicyManager dpm, ComponentName admin,
            boolean chromeInScope, SocialPass social, HomeFilterPolicy.Settings filter
    ) {
        PackageManager pm = context.getPackageManager();
        Set<String> keep = new LinkedHashSet<>();
        Set<String> browserExempt = new LinkedHashSet<>();
        boolean complete = true;
        try {
            // The always-available core (launcher, dialer, SMS, clock, input
            // method, WebView), every HOME handler and every Settings handler.
            keep.addAll(ScheduleDeviceGateway.roleApps(context));
            keep.addAll(LinkHandlerSweep.homeHandlers(pm));
            keep.addAll(LinkHandlerSweep.settingsHandlers(pm));
        } catch (RuntimeException unreadable) {
            complete = false;
            Log.w(TAG, "Protection inventory unreadable; browser sweep limited to the catalogues");
        }
        // Every VPN that may still be live (the always-on one, the configured
        // and the retired filters): hiding one before its replacement is
        // verified would leave a locked-down device without network.
        keep.addAll(HomeFilterController.liveFilterVpnPackages(context, dpm, admin));
        try {
            String alwaysOn = dpm.getAlwaysOnVpnPackage(admin);
            if (alwaysOn != null) keep.add(alwaysOn);
        } catch (RuntimeException unreadable) {
            complete = false;
        }
        if (filter.enabled() && filter.configured() && filter.keepsVpnVisible(filter.config().vpnPackage())) {
            keep.add(filter.config().vpnPackage());
        }
        keep.add(context.getPackageName());
        browserExempt.add(context.getPackageName());
        String webViewProvider = resolveWebViewProvider(pm);
        if (webViewProvider != null) {
            keep.add(webViewProvider);
        }
        if (chromeInScope) {
            // The exemption owns Chrome: shown and filtered, or hidden by it.
            keep.add(BuiltInBlockExemptions.CHROME);
            browserExempt.add(BuiltInBlockExemptions.CHROME);
        }
        // The device is locked to them; an administrator chose them. Never a
        // browser exemption: a target with browser evidence fails closed.
        keep.addAll(kioskTargets(context, KioskConfigStore.read(context), social));
        keep.addAll(AllowedAppsStore.getAdminSelectedSystemPackages(context));
        // A user-installed browser stays visible only when the administrator
        // selected it in allow-selected mode; any other one is contained.
        Set<String> allowed = AllowedAppsStore.isAllowlistConfigured(context)
                && AllowedAppsStore.getProtectionMode(context) == AllowedAppsStore.ProtectionMode.ALLOW_SELECTED
                ? AllowedAppsStore.getAllowedPackages(context) : Set.of();
        // Application stores belong to the package step (maintenance windows,
        // Play compatibility); every store in the inventory is kept.
        keep.addAll(SystemAppClassifier.STORE_PACKAGES);
        keep.addAll(MaintenanceAppPolicy.managedStorePackages());
        return new LinkHandlerSweep.Keep(keep, browserExempt, allowed, complete);
    }

    /**
     * Lifts the suspension the browser sweep applied from a package it no longer
     * owns (LinkHandlerSweep.releaseSuspensions), after the package step showed it.
     * A suspension another step holds in this pass stays: an active schedule
     * window, Chrome while its exemption owns it, a browser-backed WebView.
     */
    private static void releaseLinkHandlerSuspensions(
            Context context, DevicePolicyManager dpm, ComponentName admin, LinkHandlerSweep.Keep keep,
            boolean chromeInScope, ScheduleSuspension.Hold scheduleHold, List<String> errors
    ) {
        String webViewProvider = resolveWebViewProvider(context.getPackageManager());
        LinkHandlerSweep.releaseSuspensions(new LinkHandlerSweep.AndroidGateway(context, dpm, admin), keep,
                packageName -> scheduleHold.targets(packageName)
                        || (chromeInScope && BuiltInBlockExemptions.CHROME.equals(packageName))
                        || (packageName.equals(webViewProvider)
                            && LockdownPackages.ALWAYS_BLOCKED.contains(packageName)),
                errors);
    }

    /**
     * The end-of-pass link check, after every step that changes visibility.
     * Every browser the sweep may contain must be hidden or suspended, no kept
     * package may be an uncontained browser, and both schemes must resolve to
     * the same accepted target: the blocked-link page, or Chrome while its
     * exemption shows it. Earlier route failures of this pass stay failures.
     */
    private static void verifyLinksAtPassEnd(
            Context context, DevicePolicyManager dpm, ComponentName admin,
            LinkHandlerSweep.Keep keep, boolean chromeShown, List<String> errors
    ) {
        PackageManager pm = context.getPackageManager();
        LinkHandlerSweep.Gateway handlers = new LinkHandlerSweep.AndroidGateway(context, dpm, admin);
        LinkHandlerSweep.verifyContained(handlers, keep,
                LinkHandlerSweep.owned(LinkHandlerSweep.recorded(context), keep), errors);
        ComponentName blocked = new ComponentName(admin.getPackageName(), BlockedBrowserActivity.class.getName());
        ComponentName chromeTarget = chromeShown
                ? resolveBrowserViewActivity(pm, BuiltInBlockExemptions.CHROME) : null;
        Intent http = LinkHandlerSweep.AndroidGateway.probe("http");
        Intent https = LinkHandlerSweep.AndroidGateway.probe("https");
        try {
            BoundedVerificationRetry.verify(
                    LINK_HANDLER_VERIFY_ATTEMPTS,
                    () -> LinkHandlerSweep.settleRoutes(resolveActivity(pm, http), resolveActivity(pm, https),
                            blocked, chromeTarget, new ArrayList<>()),
                    () -> SystemClock.sleep(LINK_HANDLER_VERIFY_RETRY_DELAY_MS));
            LinkHandlerSweep.settleRoutes(resolveActivity(pm, http), resolveActivity(pm, https),
                    blocked, chromeTarget, errors);
        } catch (RuntimeException exception) {
            errors.add("link-filter:final:" + exception.getClass().getSimpleName());
        }
    }

    /** Removes link routing that targets Chrome. */
    private static void clearChromeRouting(
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        try {
            dpm.clearPackagePersistentPreferredActivities(admin, BuiltInBlockExemptions.CHROME);
        } catch (RuntimeException exception) {
            errors.add("browser-route-clear:" + exception.getClass().getSimpleName());
        }
    }

    /** The browser's own activity for an https link, or {@code null}. */
    private static ComponentName resolveBrowserViewActivity(PackageManager pm, String browser) {
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse("https://policy-check.invalid"));
        intent.addCategory(Intent.CATEGORY_BROWSABLE);
        intent.setPackage(browser);
        List<android.content.pm.ResolveInfo> matches;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                matches = pm.queryIntentActivities(
                        intent,
                        PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
            } else {
                //noinspection deprecation
                matches = pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY);
            }
        } catch (RuntimeException exception) {
            return null;
        }
        for (android.content.pm.ResolveInfo match : matches) {
            if (match.activityInfo != null && browser.equals(match.activityInfo.packageName)) {
                return new ComponentName(match.activityInfo.packageName, match.activityInfo.name);
            }
        }
        return null;
    }

    private static void configureLinkHandler(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            ComponentName target,
            LinkHandlerSweep.Gateway handlers,
            LinkHandlerSweep.Keep keep,
            List<String> errors
    ) {
        // Android can apply this policy asynchronously. Register both filters
        // first, then verify their effective resolution with a short bounded
        // retry. A physical Android 13 OEM build also delayed resolver state
        // after enabling this component, so the retry applies to every supported
        // release rather than relying on the platform version. The first probe
        // still returns immediately on the normal path. PolicyUpdateAuditReceiver
        // remains the authoritative backstop for a later conflicting-admin result.
        for (String scheme : new String[]{"http", "https"}) {
            try {
                IntentFilter filter = new IntentFilter(Intent.ACTION_VIEW);
                filter.addCategory(Intent.CATEGORY_DEFAULT);
                filter.addCategory(Intent.CATEGORY_BROWSABLE);
                filter.addDataScheme(scheme);
                dpm.addPersistentPreferredActivity(admin, filter, target);
            } catch (RuntimeException exception) {
                errors.add("link-filter:" + scheme + ":" + exception.getClass().getSimpleName());
            }
        }
        for (String scheme : new String[]{"http", "https"}) {
            try {
                Intent probe = LinkHandlerSweep.AndroidGateway.probe(scheme);
                // A failure names the package that still wins, after hiding
                // any winner the sweep may hide (a role handed on by Android).
                LinkHandlerSweep.verifyUnlessDeferred(handlers, keep, scheme,
                        () -> eventuallyResolvesTo(context.getPackageManager(), probe, target),
                        deferringHides(context), errors);
            } catch (RuntimeException exception) {
                errors.add("link-filter:" + scheme + ":" + exception.getClass().getSimpleName());
            }
        }
    }

    private static boolean eventuallyResolvesTo(
            PackageManager pm,
            Intent intent,
            ComponentName expected
    ) {
        return BoundedVerificationRetry.verify(
                LINK_HANDLER_VERIFY_ATTEMPTS,
                () -> expected.equals(resolveActivity(pm, intent)),
                () -> SystemClock.sleep(LINK_HANDLER_VERIFY_RETRY_DELAY_MS)
        );
    }

    private static void setBlockedBrowserComponentEnabled(
            Context context,
            boolean enabled,
            List<String> errors
    ) {
        ComponentName component = new ComponentName(context, BlockedBrowserActivity.class);
        int state = enabled
                ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
        try {
            context.getPackageManager().setComponentEnabledSetting(
                    component,
                    state,
                    PackageManager.DONT_KILL_APP
            );
            if (context.getPackageManager().getComponentEnabledSetting(component) != state) {
                errors.add("link-filter-update-unverified");
            }
        } catch (RuntimeException exception) {
            errors.add("link-filter-update:" + exception.getClass().getSimpleName());
        }
    }

    /**
     * Resolves which configured management packages may actually be treated as
     * management on this device.
     *
     * <p>Management identity is a configuration record ({@link
     * LockdownPackages.ManagementPackage}), not a package-name literal. When a
     * record carries an approved certificate digest, verification fails closed:
     * an unmatched or unreadable signer means the package gets no management
     * privilege and the apply is reported as unverified. When no digest is
     * configured — the default for the Tailscale pilot record — trust rests on
     * the package name alone, which is an explicit and documented proof gap.
     */
    private static Set<String> resolveTrustedManagementPackages(
            Context context,
            List<String> errors
    ) {
        LinkedHashSet<String> trusted = new LinkedHashSet<>();
        for (LockdownPackages.ManagementPackage record : LockdownPackages.managementPackages(
                AllowedAppsStore.getManagementCertificatePins(context))) {
            if (!isInstalled(context.getPackageManager(), record.packageName())) {
                continue;
            }
            LockdownPackages.SignerVerdict verdict = managementSignerVerdict(context, record);
            if (LockdownPackages.grantsManagementTrust(verdict)) {
                trusted.add(record.packageName());
            } else {
                errors.add("management-signer-unverified:" + record.packageName()
                        + ":" + verdict.name());
                Log.e(TAG, "Management signer rejected for " + record.packageName() + ": " + verdict);
            }
        }
        return trusted;
    }

    static LockdownPackages.SignerVerdict managementSignerVerdict(
            Context context, LockdownPackages.ManagementPackage record) {
        return managementSignerVerdict(context, record, 0);
    }

    static LockdownPackages.SignerVerdict managementSignerVerdict(
            Context context, LockdownPackages.ManagementPackage record, int matchFlags) {
        return LockdownPackages.verifySigner(
                record, signingCertificateDigests(context, record.packageName(), matchFlags));
    }

    private static Set<String> signingCertificateDigests(
            Context context, String packageName, int matchFlags) {
        LinkedHashSet<String> digests = new LinkedHashSet<>();
        PackageManager pm = context.getPackageManager();
        try {
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo info = getPackageInfo(pm, packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES | matchFlags);
                SigningInfo signingInfo = info.signingInfo;
                if (signingInfo == null) {
                    return digests;
                }
                signatures = signingInfo.hasMultipleSigners()
                        ? signingInfo.getApkContentsSigners()
                        : signingInfo.getSigningCertificateHistory();
            } else {
                //noinspection deprecation
                PackageInfo info = getPackageInfo(pm, packageName, PackageManager.GET_SIGNATURES | matchFlags);
                //noinspection deprecation
                signatures = info.signatures;
            }
            if (signatures == null) {
                return digests;
            }
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            for (Signature signature : signatures) {
                digests.add(toHex(sha256.digest(signature.toByteArray())));
            }
        } catch (PackageManager.NameNotFoundException | NoSuchAlgorithmException ignored) {
            // An unreadable signer is reported as "no digest observed", which a
            // pinned record treats as UNKNOWN_SIGNER rather than as a pass.
        }
        return digests;
    }

    private static PackageInfo getPackageInfo(PackageManager pm, String packageName, int flags)
            throws PackageManager.NameNotFoundException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags));
        }
        //noinspection deprecation
        return pm.getPackageInfo(packageName, flags);
    }

    private static String toHex(byte[] value) {
        StringBuilder hex = new StringBuilder(value.length * 2);
        for (byte b : value) {
            hex.append(String.format(Locale.ROOT, "%02x", b));
        }
        return hex.toString();
    }

    private static void protectManagementApps(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            Set<String> trustedManagement,
            List<String> errors
    ) {
        LinkedHashSet<String> protectedPackages = new LinkedHashSet<>();
        protectedPackages.add(context.getPackageName());
        protectedPackages.addAll(trustedManagement);
        for (String packageName : protectedPackages) {
            if (!isInstalled(context.getPackageManager(), packageName)) {
                continue;
            }
            try {
                dpm.setUninstallBlocked(admin, packageName, true);
                if (!dpm.isUninstallBlocked(admin, packageName)) {
                    errors.add("uninstall-protection-unverified:" + packageName);
                }
            } catch (RuntimeException exception) {
                errors.add("uninstall-protection:" + packageName + ":"
                        + exception.getClass().getSimpleName());
            }
        }
    }

    /**
     * The opted-in system packages whose recorded risk acceptance still describes
     * the binary that is installed.
     *
     * <p>A package whose signer or version has drifted is dropped from management
     * rather than faulted: an OEM update is a normal event, and faulting
     * protection on every firmware update would strand a fleet for something an
     * administrator resolves in the console. The drop is audited so it is visible.
     */
    private static Set<String> revalidatedSystemSelection(Context context, PackageManager pm,
                                                           boolean strictRemote, List<String> errors) {
        Set<String> selected = AllowedAppsStore.getAdminSelectedSystemPackages(context);
        if (selected.isEmpty()) {
            return selected;
        }
        java.util.LinkedHashMap<String, SystemAppRiskAcceptance> acceptances =
                new java.util.LinkedHashMap<>();
        java.util.LinkedHashMap<String, SystemAppSelection.InstalledIdentity> installed =
                new java.util.LinkedHashMap<>();
        for (String packageName : selected) {
            SystemAppRiskAcceptance acceptance =
                    AllowedAppsStore.getSystemRiskAcceptance(context, packageName);
            if (acceptance != null) {
                acceptances.put(packageName, acceptance);
            }
            installed.put(packageName, observedIdentity(context, pm, packageName, strictRemote));
        }
        SystemAppSelection.Revalidation revalidation =
                SystemAppSelection.revalidate(selected, acceptances, installed);
        if (revalidation.anyRevoked()) {
            if (strictRemote) errors.add("remote-system-selection-unverified");
            Log.e(TAG, "System selections no longer match their acceptance: "
                    + revalidation.revokedSummary());
            AuditLog.append(
                    context,
                    AuditEvent.SYSTEM_SELECTION_REVOKED,
                    "system-selection-revoked:" + revalidation.revokedSummary());
        }
        return revalidation.managed();
    }

    /** The signer digest and version of an installed package, as observed now. */
    private static SystemAppSelection.InstalledIdentity observedIdentity(
            Context context,
            PackageManager pm,
            String packageName,
            boolean strictRemote
    ) {
        try {
            if (!isInstalled(pm, packageName)) {
                return SystemAppSelection.InstalledIdentity.unreadable();
            }
            // Both readings come from PackageIdentity, the same definition the
            // console records the acceptance with. Computing either here in a
            // second format is how every acceptance once became unsatisfiable
            // and every opted-in package was silently revoked on each pass.
            if (strictRemote) {
                // A package this owner hid is still installed. Without the
                // hidden-aware flag its signer and version read as missing, and a
                // fleet could never hide an accepted system package and verify.
                return new SystemAppSelection.InstalledIdentity(
                        PackageIdentity.currentSignerSha256IncludingHidden(pm, packageName),
                        Long.toString(PackageIdentity.versionCode(
                                getPackageInfo(pm, packageName, PackageManager.MATCH_UNINSTALLED_PACKAGES))));
            }
            return new SystemAppSelection.InstalledIdentity(
                    PackageIdentity.currentSignerSha256(pm, packageName),
                    PackageIdentity.versionText(getPackageInfo(pm, packageName, 0)));
        } catch (RuntimeException | PackageManager.NameNotFoundException exception) {
            return SystemAppSelection.InstalledIdentity.unreadable();
        }
    }

    private static int[] applyPackagePolicy(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            Set<String> trustedManagement,
            PlayStoreCompatibility.State playCompatibility,
            HomeFilterPolicy.Settings homeFilter,
            SocialPass social,
            boolean chromeInScope,
            ScheduleSuspension.Hold scheduleHold,
            boolean networkVerified,
            boolean containWithoutSelection,
            RemoteSweep remoteSweep,
            LinkHandlerSweep.Keep linkKeep,
            List<String> errors
    ) {
        Set<String> remoteReleases = remoteSweep == null ? null : remoteSweep.releases;
        // Browsers the link routing contained: it owns their visibility.
        Set<String> linkOwned = LinkHandlerSweep.owned(LinkHandlerSweep.recorded(context), linkKeep);
        PackageManager pm = context.getPackageManager();
        Set<String> allowed = AllowedAppsStore.getAllowedPackages(context);
        Set<String> managed = AllowedAppsStore.getManagedPackages(context);
        // Re-checked against what is installed right now, never taken on trust
        // from storage: an OEM update can replace the binary behind an accepted
        // package name, and acting on the old acceptance would hide a component
        // nobody reviewed during an automatic reconciliation pass.
        Set<String> adminSelectedSystem = revalidatedSystemSelection(context, pm, remoteReleases != null, errors);
        MaintenanceWindow window = liveMaintenanceWindow(context);
        boolean appStoreMaintenanceOpen = MaintenanceAppPolicy.opensApplicationStores(window)
                && !(homeFilter.enabled() && conflictsWithHomeFilter(context, window));
        boolean playStoreAvailable = playCompatibility.keepsPlayStoreAvailable();
        boolean allowlistConfigured = AllowedAppsStore.isAllowlistConfigured(context);
        AllowedAppsStore.ProtectionMode mode = AllowedAppsStore.getProtectionMode(context);
        String webViewProvider = resolveWebViewProvider(pm);
        KioskConfigStore.Settings kiosk = KioskConfigStore.read(context);
        boolean kioskActive = KioskConfigStore.isContainmentState(kiosk.state());
        Set<String> kioskTargets = kioskTargets(context, kiosk, social);
        int blockedCount = 0;
        int allowedCount = 0;
        AdminAuthority.PolicyPass authority = AdminAuthority.PolicyPass.forDeviceOwner(context);

        Set<String> packageNames = new LinkedHashSet<>();
        for (ApplicationInfo info : getInstalledApplications(pm)) {
            packageNames.add(info.packageName);
            boolean system = (info.flags
                    & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (!system
                    && !info.packageName.equals(context.getPackageName())
                    && !LockdownPackages.isManagementPackage(info.packageName)) {
                managed.add(info.packageName);
                if (!AuthorizedPolicyWriter.rememberManagedPackage(
                        context, authority, info.packageName, info.loadLabel(pm).toString())) {
                    errors.add("managed-package-save-failed:" + info.packageName);
                }
            }
        }
        // PackageManager omits packages hidden by this DPC from bulk queries.
        // Reconcile every package that may already be hidden explicitly.
        packageNames.addAll(LockdownPackages.ALWAYS_BLOCKED);
        if (appStoreMaintenanceOpen) {
            // Hidden applications are omitted from bulk PackageManager queries.
            // Name every reversible store explicitly so a live maintenance
            // window can restore it even when no earlier inventory saw it.
            packageNames.addAll(MaintenanceAppPolicy.managedStorePackages());
        }
        packageNames.addAll(LockdownPackages.KNOWN_BROWSER_AND_SOCIAL);
        packageNames.addAll(managed);
        packageNames.addAll(allowed);
        if (remoteReleases != null) packageNames.addAll(adminSelectedSystem);
        packageNames.addAll(LockdownPackages.managementPackageNames());
        // Escape surfaces are touched only once kiosk has actually been used, so a
        // device that never enables kiosk behaves exactly as it did in 0.4. The
        // stored flag keeps them in the reconcile set for the one pass that has to
        // restore them after kiosk is switched off.
        boolean reconcileEscapeSurfaces =
                kioskActive || KioskConfigStore.wasEscapeSurfaceHidingApplied(context);
        if (reconcileEscapeSurfaces) {
            packageNames.addAll(LockdownPackages.KIOSK_ESCAPE_SURFACES);
        }
        packageNames.addAll(kioskTargets);
        if (webViewProvider != null) {
            packageNames.add(webViewProvider);
        }
        if (homeFilter.enabled()) {
            packageNames.add(homeFilter.config().vpnPackage());
        }
        packageNames.addAll(social.approved());
        packageNames.addAll(linkOwned);
        boolean userSetupComplete = isUserSetupComplete(context);
        if (!userSetupComplete) {
            // Hide the wizard in the first pass after setup ends, not at the next reboot.
            SetupCompleteJobService.schedule(context);
        }
        // setup.deferHides: nothing in the hide set changes until setup completes or
        // the deferral reaches its cap (SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS).
        boolean deferHides = deferringHides(context);
        // Read at most once per pass, and only when a setup or provisioning package
        // is about to be hidden: whether that could delete a saved Wi-Fi network.
        java.util.function.BooleanSupplier setupMayOwnNetwork = setupNetworkGuard(context);
        boolean keptForNetwork = false;

        for (String packageName : packageNames) {
            // While the Chrome exemption is in scope, ChromeFilterExemption owns
            // Chrome's visibility; otherwise Chrome is handled here, as always.
            if (packageName.equals(context.getPackageName())
                    || (chromeInScope && packageName.equals(BuiltInBlockExemptions.CHROME))) {
                continue;
            }
            // The setup wizard is not touched until setup has completed, in either
            // direction (LockdownPackages.leftAloneDuringSetup); with setup.deferHides
            // nothing else is either.
            if (deferHides || LockdownPackages.leftAloneDuringSetup(packageName, userSetupComplete)) {
                continue;
            }
            // A browser the link routing contained (LinkHandlerSweep) is its
            // alone: no rule here may show it again, and its hide-refused
            // suspension fallback is not reported as a failed hide.
            if (linkOwned.contains(packageName)) {
                if (isInstalled(pm, packageName)) {
                    blockedCount++;
                }
                continue;
            }

            LockdownPackages.PackageClass packageClass =
                    LockdownPackages.classify(packageName, adminSelectedSystem);

            boolean shouldBlock = LockdownPackages.ALWAYS_BLOCKED.contains(packageName)
                    || LockdownPackages.KNOWN_BROWSER_AND_SOCIAL.contains(packageName);

            if (!allowlistConfigured && containWithoutSelection && managed.contains(packageName)) {
                shouldBlock = true;
            } else if (!shouldBlock && allowlistConfigured
                    && (managed.contains(packageName)
                        || packageClass == LockdownPackages.PackageClass.ADMIN_SELECTED_SYSTEM)) {
                shouldBlock = mode == AllowedAppsStore.ProtectionMode.ALLOW_SELECTED
                        ? !allowed.contains(packageName)
                        : allowed.contains(packageName);
            }

            // Store access is an explicit, timed exception to the built-in store
            // catalogue. It does not open browsers or social applications, and
            // the kiosk escape-surface rule below still wins while containment
            // is active.
            if (MaintenanceAppPolicy.keepsVisible(packageName, appStoreMaintenanceOpen)) {
                shouldBlock = false;
            }

            // The Google Play compatibility exception: one package, only after an
            // authenticated administrator asked for it, and only once this pass
            // read the installation lock back as in force. Every other store in
            // the built-in catalogue is untouched by it. Containment is unaffected
            // either way: what a kiosk user can reach is the lock-task allowlist
            // and the pinned target, and KioskAppCatalog refuses this package as
            // both, so an available Store is available to dependent applications
            // rather than added to a contained device's surface.
            if (PlayStoreCompatibility.keepsAvailable(packageName, playStoreAvailable)) {
                shouldBlock = false;
            }

            // Administrator exemptions from the built-in catalogues: Chrome,
            // only when this pass granted it, and approved social or messaging
            // applications whose current signer is the one pinned at approval.
            // Never an application store. Kiosk containment below and the
            // lock-task allowlist are unaffected.
            boolean exempted = social.visible(packageName);
            if (exempted) {
                shouldBlock = false;
            } else if (BuiltInBlockExemptions.isExemptableSocial(packageName)) {
                // The containment step owns these on every pass, with its
                // suspension fallback for a refused hide; it already ran.
                if (isInstalled(pm, packageName)) {
                    blockedCount++;
                }
                continue;
            }

            // Kiosk hides the known escape surfaces even though Lock Task already
            // blocks navigation to most of them; a share sheet or OEM shortcut is
            // a real exit. Outside kiosk they are deliberately left alone.
            if (reconcileEscapeSurfaces
                    && packageClass == LockdownPackages.PackageClass.KIOSK_ESCAPE_SURFACE) {
                shouldBlock = kioskActive;
            }

            // Management connectivity must survive policy changes. This is also
            // useful while an administrator is still configuring the device. A
            // configured record whose signer did not verify is absent from
            // trustedManagement and therefore gets no exemption here.
            if (trustedManagement.contains(packageName)) {
                shouldBlock = false;
            } else if (LockdownPackages.isManagementPackage(packageName)) {
                // A configured record whose signer did not verify is not the
                // management application. Fail closed: hide it rather than let an
                // impostor keep the exemption its package name would have bought.
                shouldBlock = true;
            }
            // On some Android releases Chrome is also the system WebView engine.
            // Hiding that package breaks otherwise allowed apps that render HTML.
            if (packageName.equals(webViewProvider)) {
                shouldBlock = false;
            }
            // Hiding these bricks OEM devices in ways the console cannot repair.
            if (packageClass == LockdownPackages.PackageClass.ESSENTIAL_SYSTEM_PACKAGE) {
                shouldBlock = false;
            }
            // The kiosk target (or app tile) is the whole point of the profile.
            if (kioskTargets.contains(packageName)) {
                shouldBlock = false;
            }
            boolean homeFilterVpn = homeFilter.keepsVpnVisible(packageName);
            shouldBlock = homeFilter.packageShouldBeHidden(packageName, shouldBlock);
            // Android deletes every Wi-Fi network an app saved when the app is hidden
            // or disabled. The setup wizard (or managed provisioning) saved the network
            // the tablet joined during setup, and this app never takes another app's
            // configuration over, so such a package stays visible while a saved network
            // it may own exists (WifiNetworks.setupMayOwnNetwork). Containment gives
            // way to connectivity here; the pass reports apps:kept-network-owner.
            if (shouldBlock && LockdownPackages.SETUP_AND_PROVISIONING.contains(packageName)
                    && isInstalled(pm, packageName) && keepsSetupPackage(packageName, setupMayOwnNetwork)) {
                shouldBlock = false;
                keptForNetwork = true;
            }

            boolean criticalPackage = shouldBlock
                    || homeFilterVpn
                    || managed.contains(packageName)
                    || (remoteReleases != null && adminSelectedSystem.contains(packageName))
                    || allowed.contains(packageName)
                    || kioskTargets.contains(packageName)
                    || (reconcileEscapeSurfaces
                        && packageClass == LockdownPackages.PackageClass.KIOSK_ESCAPE_SURFACE)
                    || LockdownPackages.isManagementPackage(packageName)
                    || packageName.equals(webViewProvider);
            criticalPackage = criticalPackage
                    || MaintenanceAppPolicy.keepsVisible(packageName, appStoreMaintenanceOpen)
                    // Without this the exception would be inert: a package whose
                    // only reason to be touched is that it must be *unhidden*
                    // fails every other criticality test and is skipped.
                    || PlayStoreCompatibility.keepsAvailable(packageName, playStoreAvailable)
                    || exempted;
            if (!criticalPackage || !isInstalled(pm, packageName)) {
                continue;
            }

            if (remoteReleases != null && !shouldBlock) {
                remoteReleases.add(packageName);
                continue;
            }
            if (remoteSweep != null && remoteSweep.liveFilterVpn.contains(packageName)) {
                // Hiding the application behind the live VPN lockdown would take the
                // filter down before this pass has proven what replaces it.
                remoteSweep.deferredHides.add(packageName);
                continue;
            }
            try {
                boolean hidden = reconcilePackageVisibility(packageName, shouldBlock, networkVerified,
                        () -> dpm.isApplicationHidden(admin, packageName),
                        hide -> dpm.setApplicationHidden(admin, packageName, hide), errors);
                if (hidden) {
                    blockedCount++;
                } else {
                    allowedCount++;
                }
            } catch (IllegalArgumentException ignored) {
                // Local inventory tolerates packages disappearing during a pass.
                if (remoteReleases != null) errors.add("package-policy-unreadable:" + packageName);
            } catch (RuntimeException exception) {
                errors.add("package-policy:" + packageName + ":"
                        + exception.getClass().getSimpleName());
            }
            if (networkVerified && exempted && !scheduleHold.targets(packageName)) {
                // An approved package may have been suspended by an earlier
                // containment fallback; an approval releases that too. Inside
                // a window that targets it, the suspension stays: the schedule
                // holds it, and releases it when the window ends.
                releaseSuspension(dpm, admin, packageName, errors);
            }
        }
        if (!deferHides) {
            com.example.lockdowndpc.wifi.WifiNetworks.recordSetupKept(context, keptForNetwork);
        }
        // Local reconciliation updates its escape-surface cleanup debt in this pass.
        if (!deferHides && remoteReleases == null && reconcileEscapeSurfaces && (kioskActive || errors.isEmpty())
                && !KioskController.recordEscapeSurfaceState(context, kioskActive)) {
            errors.add("kiosk-escape-surface-state-save-failed");
        }
        return new int[]{blockedCount, allowedCount};
    }

    private static void finishRemoteVisibility(Context context, DevicePolicyManager dpm, ComponentName admin,
                                              RemoteSweep sweep, int[] counts, boolean protectionsVerified,
                                              BooleanSupplier stillCurrent, Predicate<Set<String>> recordReleases,
                                              List<String> errors) {
        boolean verified = protectionsVerified && errors.isEmpty() && stillCurrent.getAsBoolean();
        for (String packageName : sweep.deferredHides) {
            // The old filter application goes only now that the new state is proven.
            try {
                boolean hidden = verified
                        ? reconcilePackageVisibility(packageName, true, true,
                                () -> dpm.isApplicationHidden(admin, packageName),
                                hide -> dpm.setApplicationHidden(admin, packageName, hide), errors)
                        : dpm.isApplicationHidden(admin, packageName);
                counts[hidden ? 0 : 1]++;
            } catch (RuntimeException exception) {
                errors.add("package-policy-unreadable:" + packageName);
            }
        }
        // The journal learns what is about to become visible before any of it does,
        // so a refusal, a crash or a failed final write can be undone by the next pass.
        Set<String> hiddenNow = new LinkedHashSet<>();
        for (String packageName : sweep.releases) {
            try {
                if (dpm.isApplicationHidden(admin, packageName)) {
                    hiddenNow.add(packageName);
                }
            } catch (RuntimeException exception) {
                errors.add("package-policy-unreadable:" + packageName);
            }
        }
        if (verified && errors.isEmpty() && !hiddenNow.isEmpty() && !recordReleases.test(hiddenNow)) {
            errors.add("journal-write-failed");
        }
        for (String packageName : sweep.releases) {
            try {
                boolean mayRelease = protectionsVerified && errors.isEmpty() && stillCurrent.getAsBoolean();
                boolean hidden = reconcilePackageVisibility(packageName, false, mayRelease,
                        () -> dpm.isApplicationHidden(admin, packageName),
                        hide -> dpm.setApplicationHidden(admin, packageName, hide), errors);
                counts[hidden ? 0 : 1]++;
            } catch (RuntimeException exception) {
                errors.add("package-policy-unreadable:" + packageName);
            }
        }
        boolean kioskActive = KioskConfigStore.requiresContainment(context);
        if (!kioskActive && KioskConfigStore.wasEscapeSurfaceHidingApplied(context)
                && stillCurrent.getAsBoolean() && errors.isEmpty()
                && !KioskController.recordEscapeSurfaceState(context, false)) {
            errors.add("kiosk-escape-surface-state-save-failed");
        }
    }

    /**
     * {@code Settings.Secure.USER_SETUP_COMPLETE}, which the SDK does not expose. An
     * unreadable value counts as incomplete, which only ever leaves the setup wizard alone.
     */
    static boolean isUserSetupComplete(Context context) {
        try {
            return android.provider.Settings.Secure.getInt(
                    context.getContentResolver(), "user_setup_complete", 0) == 1;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * What {@code user_setup_complete} says for the setup deferral. Absent (Android
     * writes it only when setup ends) or an integer other than 1 is incomplete, as
     * before. A value that cannot be read or is not an integer counts as complete
     * here, so it never holds hides back; {@link #isUserSetupComplete} keeps the
     * opposite default for leaving the setup wizard alone.
     */
    static boolean setupReportedIncomplete(Context context) {
        try {
            String raw = android.provider.Settings.Secure.getString(
                    context.getContentResolver(), "user_setup_complete");
            if (raw == null) {
                return true;
            }
            return Integer.parseInt(raw.trim()) != 1;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * Whether this pass must hide nothing: Android reports setup incomplete, the
     * owner's {@code setup.deferHides} switch is on (the default) and the deferral
     * has not ended ({@link SetupPolicyStore#advance}: the saved count reaching
     * {@link SetupPolicyStore#SETUP_DEFERRAL_CAP_MILLIS}, a reboot, or the permanent
     * marker). Counts the deferral from saved values, notes it for the pass being run
     * and arms the end-of-setup job, the next checkpoint and the cap alarm (two
     * independent triggers at the cap); only when neither the checkpoint nor the
     * alarm can be armed does the deferral end at once. Once the deferral no longer
     * holds, the cap alarm is cancelled: at once outside a pass, and inside a pass
     * only after it (and any follow-up for hides it held back) has run.
     */
    static boolean deferringHides(Context context) {
        return deferringHides(context, System.currentTimeMillis(),
                elapsedRealtime.getAsLong(), bootCount(context));
    }

    /** The monotonic clock the deferral is counted on. Package-private so a test can move it mid-pass. */
    static java.util.function.LongSupplier elapsedRealtime = android.os.SystemClock::elapsedRealtime;

    static boolean deferringHides(Context context, long nowWall, long nowRealtime, long boot) {
        boolean deferring = deferralHolds(context, nowWall, nowRealtime, boot);
        if (!deferring) {
            if (passActive) {
                // Inside a pass the alarm stays set until the pass, and any follow-up
                // pass for hides held back earlier in it, has run (runRecordedPass).
                passDeferralEnded = true;
            } else {
                SetupCompleteJobService.cancelCapAlarm(context);
            }
        }
        return deferring;
    }

    private static boolean deferralHolds(Context context, long nowWall, long nowRealtime, long boot) {
        if (!setupReportedIncomplete(context) || !ownerDefersHides(context)) {
            return false;
        }
        if (SetupPolicyStore.deferralCapReached(context)) {
            return false;
        }
        SetupPolicyStore.Deferral deferral = SetupPolicyStore.countDeferral(context, nowWall, nowRealtime, boot);
        if (!deferral.holds()) {
            // Past the cap, a reboot, an unreadable boot count, a clock set back, or
            // a count that could not be saved: hide as if setup were complete rather
            // than defer without a bound.
            return false;
        }
        SetupCompleteJobService.schedule(context);
        // Two independent triggers at the cap: the checkpoint job (which Android may
        // run late) and an alarm for the time the cap falls due. Both are attempted.
        // With neither armed nothing would count the deferral on an idle device: end
        // it now (fail closed) rather than defer without a bound.
        boolean checkpoint = SetupCompleteJobService.scheduleCap(context,
                Math.min(deferral.remainingMillis(), SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS), false);
        boolean alarm = SetupCompleteJobService.scheduleCapAlarm(context,
                Math.max(0L, nowRealtime) + deferral.remainingMillis());
        if (!checkpoint && !alarm) {
            SetupPolicyStore.markCapReached(context, SetupPolicyStore.END_NOT_SCHEDULED);
            return false;
        }
        passDeferredHides = true;
        Log.w(TAG, SetupPolicyStore.HIDES_DEFERRED_FLAG);
        return true;
    }

    /** The owner's {@code setup.deferHides}; a switch that cannot be read does not defer. */
    private static boolean ownerDefersHides(Context context) {
        try {
            return SetupPolicyStore.readDeferHides(context);
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * A deferral checkpoint outside a pass ({@link SetupCompleteJobService}): counts
     * the deferral and says whether it still holds. Holds the class lock so it never
     * runs inside a pass, and leaves the pass record alone.
     */
    static synchronized boolean checkpointSetupDeferral(Context context) {
        boolean saved = passDeferredHides;
        boolean savedActive = passActive;
        boolean savedEnded = passDeferralEnded;
        passActive = false;
        try {
            return deferringHides(context);
        } finally {
            passDeferredHides = saved;
            passActive = savedActive;
            passDeferralEnded = savedEnded;
        }
    }

    /** Whether any deferral check in the pass being run held hides back. Guarded by the class lock. */
    private static boolean passDeferredHides;
    /** Whether a pass is being run. Guarded by the class lock. */
    private static boolean passActive;
    /** Whether a deferral check in the pass being run found the deferral over. Guarded by the class lock. */
    private static boolean passDeferralEnded;

    private static void beginPassDeferralRecord() {
        passDeferredHides = false;
        passDeferralEnded = false;
        passActive = true;
    }

    /**
     * Runs one pass and records whether it deferred hides. When the deferral ends
     * part-way through the pass (the cap falls due, or setup completes) after earlier
     * steps already held hides back, including after the pass's last deferral check
     * (a pass that deferred anything checks once more before it returns), the pass
     * is run again at once, in this process,
     * so those hides apply now rather than depending on a job or alarm being
     * delivered. The cap alarm is cancelled only after a pass has run to the end
     * without deferring anything.
     */
    private static PolicyResult runRecordedPass(Context context, java.util.function.Supplier<PolicyResult> pass) {
        beginPassDeferralRecord();
        boolean completed = false;
        try {
            PolicyResult result = pass.get();
            if (passDeferredHides && !passDeferralEnded) {
                // The cap may have fallen due (or setup completed) after the pass's last
                // deferral check, in either profile: check once more at the end, so a
                // deferral that is already over never returns with hides held back.
                deferringHides(context);
            }
            if (passDeferredHides && passDeferralEnded) {
                Log.w(TAG, "setup-deferral-ended-mid-pass: applying the held-back hides now");
                beginPassDeferralRecord();
                result = pass.get();
            }
            if (passDeferralEnded && !passDeferredHides) {
                SetupCompleteJobService.cancelCapAlarm(context);
            }
            completed = true;
            return result.withHidesDeferred(passDeferredHides);
        } finally {
            // A pass that threw after the deferral ended may have left hides undone:
            // the alarm stays set, and a follow-up pass is asked for as well.
            endPassDeferralRecord(context, !completed && passDeferralEnded);
        }
    }

    /**
     * Saves whether this pass deferred, for health. A pass that still deferred
     * while the deferral has since ended, or one that threw after the deferral
     * ended ({@code followUp}), asks for another pass now as a backstop; the normal
     * case is handled in process by {@link #runRecordedPass}.
     */
    private static void endPassDeferralRecord(Context context) {
        endPassDeferralRecord(context, false);
    }

    private static void endPassDeferralRecord(Context context, boolean followUp) {
        passActive = false;
        try {
            SetupPolicyStore.recordPassDeferredHides(context, passDeferredHides);
        } catch (RuntimeException unsaved) {
            Log.w(TAG, "setup-deferral-record-not-saved:" + unsaved.getClass().getSimpleName());
        }
        boolean again = followUp || (passDeferredHides
                && (passDeferralEnded || SetupPolicyStore.deferralCapReached(context)));
        if (again && !SetupCompleteJobService.scheduleCap(context, 0L, true)) {
            // No job to run the follow-up pass: queue it behind this one instead.
            PolicyReconciliationCoordinator.reconcileAsync(context, "setup-deferral-cap", null);
        }
    }

    private static long bootCount(Context context) {
        try {
            return android.provider.Settings.Global.getInt(
                    context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, -1);
        } catch (RuntimeException unreadable) {
            return -1L;
        }
    }

    /** Stores a local pass that read back clean: verified, or pending while hides are deferred. */
    private static void markLocalPassClean(Context context) {
        if (passDeferredHides) {
            AllowedAppsStore.markApplyDeferred(context, SetupPolicyStore.HIDES_DEFERRED_FLAG);
        } else {
            AllowedAppsStore.markApplySucceeded(context);
        }
    }

    static boolean reconcilePackageVisibility(
            String packageName, boolean shouldBlock, boolean networkVerified,
            BooleanSupplier isHidden, Predicate<Boolean> setHidden, List<String> errors
    ) {
        boolean wasHidden = isHidden.getAsBoolean();
        if (!shouldBlock && !networkVerified) {
            return wasHidden;
        }
        boolean updated = setHidden.test(shouldBlock);
        boolean hidden = isHidden.getAsBoolean();
        if (!updated && wasHidden != shouldBlock) {
            errors.add("package-policy-update-rejected:" + packageName);
        } else if (hidden != shouldBlock) {
            errors.add("package-policy-state-mismatch:" + packageName);
        }
        return hidden;
    }

    /**
     * The single-app kiosk target, or the app tiles of a multi-site kiosk, while
     * kiosk contains the device; else empty. A refused package
     * (KioskController.isRefusedTarget: a browser included) is no target, so
     * nothing keeps it visible.
     */
    private static Set<String> kioskTargets(Context context, KioskConfigStore.Settings kiosk, SocialPass social) {
        return new LinkedHashSet<>(KioskController.containedApps(context, kiosk, social.verified()));
    }

    /**
     * Who an active night or work window targets in this pass, settled before
     * any package step runs so every step follows the same rule: none lifts a
     * suspension on a window target. Outside a window nothing is computed.
     *
     * <p>The always-available core: this app, {@code passCore} (what this pass's
     * other settings keep available), essential system packages, the default
     * dialer, SMS, clock and launcher, the active input method, active device
     * administrators, the WebView provider and the kiosk target. When the role apps
     * cannot be read, the core is partial: more packages count as targets,
     * which only ever keeps a suspension in place, and {@code gateway} is told
     * so the schedule suspends nothing new against a partial core.
     */
    private static ScheduleSuspension.Hold scheduleHold(
            Context context,
            DevicePolicyManager dpm,
            ScheduleSettings schedule,
            Instant now,
            Set<String> passCore,
            SocialPass social,
            ScheduleDeviceGateway gateway
    ) {
        if (ScheduleSuspension.activeWindows(schedule, now).isEmpty()) {
            return ScheduleSuspension.Hold.NONE;
        }
        LinkedHashSet<String> core = new LinkedHashSet<>();
        core.add(context.getPackageName());
        core.addAll(passCore);
        core.addAll(LockdownPackages.ESSENTIAL_SYSTEM);
        try {
            core.addAll(ScheduleDeviceGateway.roleApps(context));
        } catch (RuntimeException exception) {
            // Suspending against a partial core could strand the dialer or the
            // home screen: treated as a failed inventory. Nothing new is
            // suspended, nothing held is released, and the pass reports it.
            gateway.inventoryFailed(exception);
        }
        // Android refuses to suspend an active device administrator; asking on
        // every pass would only fail every pass.
        Set<String> activeAdmins = activeAdminPackages(dpm);
        if (activeAdmins != null) {
            core.addAll(activeAdmins);
        }
        String webViewProvider = resolveWebViewProvider(context.getPackageManager());
        if (webViewProvider != null) {
            core.add(webViewProvider);
        }
        // Suspending the pinned app or an app tile would break lock task mid-session.
        core.addAll(kioskTargets(context, KioskConfigStore.read(context), social));
        return ScheduleSuspension.Hold.of(schedule, now, core);
    }

    /**
     * What this pass's other settings keep available inside a window: the
     * trusted management apps, the home filter's VPN, and, while they apply,
     * the maintenance stores and the Play Store kept for compatibility.
     */
    private static Set<String> schedulePassCore(
            Context context,
            Set<String> trustedManagement,
            HomeFilterPolicy.Settings homeFilter,
            PlayStoreCompatibility.State playCompatibility
    ) {
        LinkedHashSet<String> core = new LinkedHashSet<>(trustedManagement);
        if (homeFilter.enabled()) {
            core.add(homeFilter.config().vpnPackage());
        }
        MaintenanceWindow window = liveMaintenanceWindow(context);
        if (MaintenanceAppPolicy.opensApplicationStores(window)
                && !(homeFilter.enabled() && conflictsWithHomeFilter(context, window))) {
            core.addAll(MaintenanceAppPolicy.managedStorePackages());
        }
        if (playCompatibility.keepsPlayStoreAvailable()) {
            // Kept for the apps that depend on it; installation stays blocked.
            core.add(PlayStoreCompatibility.PLAY_STORE_PACKAGE);
        }
        return core;
    }

    /**
     * The schedule step of a pass that stops early on a corrupt home filter
     * configuration. Chrome stays contained by that pass, and the filter's VPN
     * is unknown, so the live always-on VPN and the default one are kept
     * out of the suspension targets. Releases wait for verification, so a
     * retry is scheduled.
     */
    private static void reconcileScheduleWithoutFilter(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            SocialPass social,
            boolean chromeInScope,
            List<String> errors
    ) {
        ScheduleSettings schedule = ScheduleStore.read(context);
        Instant now = Instant.now();
        ScheduleDeviceGateway gateway = new ScheduleDeviceGateway(context, dpm, admin);
        LinkedHashSet<String> passCore = new LinkedHashSet<>(resolveTrustedManagementPackages(context, errors));
        passCore.add(HomeFilterPolicy.DEFAULT_VPN_PACKAGE);
        try {
            String alwaysOn = dpm.getAlwaysOnVpnPackage(admin);
            if (alwaysOn != null) {
                passCore.add(alwaysOn);
            }
        } catch (RuntimeException exception) {
            // The default VPN is kept; nothing else is known.
        }
        ScheduleSuspension.Hold hold = scheduleHold(context, dpm, schedule, now, passCore, social, gateway);
        reconcileSchedule(context, dpm, admin, schedule, now, hold, gateway, chromeInScope,
                ChromeFilterExemption.Decision.FILTER_DISABLED, social, false, errors);
        recordScheduleOutcome(context, schedule, now, false);
    }

    /**
     * Night and work hours: suspends every active window target, releases
     * suspensions no window still needs once the network is verified, and
     * re-arms the boundary alarm.
     *
     * <p>The schedule is the only step that suspends for a time window, and it
     * suspends only: hiding stays with {@link #applyPackagePolicy}. A package
     * another step of this pass contains (a catalogue social app without a
     * verified exemption, Chrome while its exemption is not shown, a
     * browser-backed WebView provider) is never released by the schedule.
     * A device that never stored a schedule makes no suspension call here.
     */
    private static void reconcileSchedule(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            ScheduleSettings schedule,
            Instant now,
            ScheduleSuspension.Hold hold,
            ScheduleDeviceGateway gateway,
            boolean chromeInScope,
            ChromeFilterExemption.Decision chrome,
            SocialPass social,
            boolean networkVerified,
            List<String> errors
    ) {
        if (schedule.enforcing() && !ScheduleClock.lock(context, dpm, admin)) {
            // Android 8.0/8.1 only: the windows keep being enforced, but the
            // pass is not verified while the clock can be changed.
            errors.add(ScheduleClock.UNLOCKED_ERROR);
        }
        LinkedHashSet<String> heldByOthers = new LinkedHashSet<>(BuiltInBlockExemptions.EXEMPTABLE_SOCIAL);
        heldByOthers.removeAll(social.verified());
        if (chromeInScope && !chrome.shown()) {
            heldByOthers.add(BuiltInBlockExemptions.CHROME);
        }
        String webViewProvider = resolveWebViewProvider(context.getPackageManager());
        if (webViewProvider != null && LockdownPackages.ALWAYS_BLOCKED.contains(webViewProvider)) {
            heldByOthers.add(webViewProvider);
        }
        ScheduleSuspension.Result result = ScheduleSuspension.reconcile(schedule, now,
                new ScheduleSuspension.Device(hold.exempt(), heldByOthers), gateway, networkVerified, errors);
        if (!result.activeWindows().isEmpty()) {
            Log.i(TAG, "Schedule windows active: " + result.activeWindows()
                    + ", suspended=" + result.suspended().size());
        }
    }

    /**
     * Records the pass for the night and work hours catch-up: only a verified
     * pass advances the instant a missed boundary is measured from. A failed
     * pass with an enforcing schedule is retried by the sweep job with backoff.
     */
    private static void recordScheduleOutcome(
            Context context, ScheduleSettings schedule, Instant now, boolean verified) {
        if (verified) {
            ScheduleCatchUp.State before = ScheduleStore.catchUpState(context);
            ScheduleStore.saveCatchUpState(context, ScheduleCatchUp.afterVerified(now));
            if (before.failedAttempts() > 0 || before.retryAt() != null) {
                try {
                    ScheduleAlarm.cancelRetry(context);
                } catch (RuntimeException exception) {
                    // A stale retry finds nothing due and finishes.
                    Log.w(TAG, "Schedule retry not cancelled", exception);
                }
            }
            return;
        }
        if (!schedule.enforcing()) {
            return;
        }
        ScheduleCatchUp.State next = ScheduleCatchUp.afterFailed(ScheduleStore.catchUpState(context), now);
        ScheduleStore.saveCatchUpState(context, next);
        try {
            ScheduleAlarm.scheduleRetry(context, ScheduleCatchUp.retryDelay(next.failedAttempts()));
        } catch (RuntimeException exception) {
            // The periodic sweep and the screen-on check still retry.
            Log.e(TAG, "Schedule retry not scheduled", exception);
        }
    }

    private static String resolveWebViewProvider(PackageManager pm) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            PackageInfo current = WebView.getCurrentWebViewPackage();
            if (current != null) {
                return current.packageName;
            }
        }

        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.P) {
            // Chrome is the standard provider on many Android 8/9 builds. A
            // hidden provider is also invisible to explicit package queries,
            // so return its package name directly to repair the stale state.
            return "com.android.chrome";
        }

        // Recover devices where the active provider was hidden by an older
        // policy revision. Android 8/9 commonly use Chrome as the provider.
        for (String candidate : new String[]{
                "com.android.chrome",
                "com.google.android.webview",
                "com.chrome.beta",
                "com.chrome.dev"
        }) {
            if (isUsableWebViewCandidate(pm, candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private static boolean isUsableWebViewCandidate(PackageManager pm, String packageName) {
        try {
            PackageInfo packageInfo;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageInfo = pm.getPackageInfo(
                        packageName,
                        PackageManager.PackageInfoFlags.of(PackageManager.MATCH_DISABLED_COMPONENTS)
                );
            } else {
                //noinspection deprecation
                packageInfo = pm.getPackageInfo(packageName, PackageManager.MATCH_DISABLED_COMPONENTS);
            }
            return packageInfo.applicationInfo != null && packageInfo.applicationInfo.enabled;
        } catch (PackageManager.NameNotFoundException ignored) {
            return false;
        }
    }

    private static void suspendBrowserBackedWebViewIfNeeded(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        String provider = resolveWebViewProvider(context.getPackageManager());
        if (provider == null || !LockdownPackages.ALWAYS_BLOCKED.contains(provider)) {
            return;
        }
        // Built-in blocked browsers cannot inherit the VPN exemption.
        try {
            String[] failed = dpm.setPackagesSuspended(admin, new String[]{provider}, true);
            if (failed.length > 0) {
                errors.add("browser-suspension-failed");
            } else if (!dpm.isPackageSuspended(admin, provider)) {
                errors.add("browser-suspension-unverified");
            }
        } catch (PackageManager.NameNotFoundException exception) {
            errors.add(context.getString(R.string.policy_reason_webview_missing));
        } catch (RuntimeException exception) {
            errors.add("browser-suspension:" + exception.getClass().getSimpleName());
        }
    }

    private static void unsuspendBrowserProviders(
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        for (String packageName : new String[]{
                "com.android.chrome",
                "com.google.android.webview",
                "com.chrome.beta",
                "com.chrome.dev"
        }) {
            try {
                String[] failed = dpm.setPackagesSuspended(admin, new String[]{packageName}, false);
                if (failed.length > 0) {
                    continue;
                }
                if (dpm.isPackageSuspended(admin, packageName)) {
                    errors.add("webview-release-unverified:" + packageName);
                }
            } catch (PackageManager.NameNotFoundException ignored) {
                // Provider is not installed.
            } catch (IllegalArgumentException ignored) {
                // Provider is not installed.
            } catch (RuntimeException exception) {
                errors.add("webview-release:" + exception.getClass().getSimpleName());
            }
        }
    }

    /**
     * The social half of the exemptions for one pass: each approved package's
     * single current signer, read once with the hidden-package query, against
     * the digest pinned at approval. An unreadable signer leaves the package
     * unverified and subject to containment.
     */
    private static final class SocialPass {
        private final BuiltInBlockExemptions.Settings settings;
        private final LinkedHashSet<String> verified = new LinkedHashSet<>();

        SocialPass(Context context, BuiltInBlockExemptions.Settings settings, Set<String> activeAdmins) {
            this.settings = settings;
            PackageManager pm = context.getPackageManager();
            for (String packageName : settings.socialPins().keySet()) {
                if (!isInstalled(pm, packageName)) {
                    continue;
                }
                String signer = PackageIdentity.currentSignerSha256IncludingHidden(pm, packageName);
                if (BuiltInBlockExemptions.socialAllowed(packageName, settings, signer, activeAdmins)) {
                    verified.add(packageName);
                }
            }
        }

        Set<String> approved() {
            return settings.socialPins().keySet();
        }

        boolean visible(String packageName) {
            return verified.contains(packageName);
        }

        Set<String> verified() {
            return verified;
        }
    }

    /**
     * The social half of the single containment step: every installed catalogue
     * social package without a verified exemption is hidden and read back. The
     * package sweep would hide them too; doing it here means it also happens on
     * a pass that returns early.
     */
    private static void containUnexemptedSocial(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            SocialPass social,
            List<String> errors
    ) {
        if (deferringHides(context)) {
            return;
        }
        PackageManager pm = context.getPackageManager();
        LinkedHashSet<String> refused = new LinkedHashSet<>();
        LinkedHashSet<String> confirmed = new LinkedHashSet<>();
        for (String packageName : BuiltInBlockExemptions.EXEMPTABLE_SOCIAL) {
            if (social.visible(packageName) || !isInstalled(pm, packageName)) {
                continue;
            }
            SocialContainment.Result result = SocialContainment.contain(
                    packageName, new AndroidSocialGateway(dpm, admin, packageName), errors);
            if (result == SocialContainment.Result.REFUSED) {
                refused.add(packageName);
                Log.e(TAG, SocialContainment.REFUSED_ERROR + ": " + packageName + " stays launchable");
            } else {
                confirmed.add(packageName);
            }
        }
        BuiltInBlockExemptionsStore.containmentOutcome(context, refused, confirmed, social.verified());
    }

    /**
     * Contains what an approval change revokes, before the change is saved:
     * each removed social package hidden (or suspended when Android refuses),
     * and Chrome the same way when its exemption is in scope.
     *
     * @return whether Android confirmed everything contained
     */
    static synchronized boolean containRevoked(Context context, BuiltInBlockExemptions.Revocation revocation) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            // Without Device Owner nothing was ever shown by an exemption.
            return true;
        }
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        PackageManager pm = context.getPackageManager();
        boolean contained = true;
        ArrayList<String> refusals = new ArrayList<>();
        for (String packageName : revocation.social()) {
            if (isInstalled(pm, packageName) && SocialContainment.contain(packageName,
                    new AndroidSocialGateway(dpm, admin, packageName), refusals)
                    == SocialContainment.Result.REFUSED) {
                contained = false;
            }
        }
        if (revocation.chrome()
                && ChromeFilterExemption.inScope(Build.VERSION.SDK_INT, resolveWebViewProvider(pm))
                && !ChromeFilterExemption.containForRevocation(new AndroidChromeGateway(context, dpm, admin))) {
            refusals.add(SocialContainment.REFUSED_ERROR + ":" + BuiltInBlockExemptions.CHROME);
            contained = false;
        }
        if (!contained) {
            Log.e(TAG, "Revocation containment refused: " + summarizeErrors(refusals));
        }
        return contained;
    }

    /**
     * Lifts a containment-fallback suspension from a social package; a failure
     * is a pass error.
     *
     * @return whether Android reports the package not suspended
     */
    private static boolean releaseSuspension(
            DevicePolicyManager dpm, ComponentName admin, String packageName, List<String> errors) {
        try {
            if (!dpm.isPackageSuspended(admin, packageName)) {
                return true;
            }
            String[] failed = dpm.setPackagesSuspended(admin, new String[]{packageName}, false);
            if ((failed != null && failed.length > 0) || dpm.isPackageSuspended(admin, packageName)) {
                errors.add("social-release-unverified:" + packageName);
                return false;
            }
            return true;
        } catch (PackageManager.NameNotFoundException ignored) {
            return true;
        } catch (RuntimeException exception) {
            errors.add("social-release:" + packageName + ":" + exception.getClass().getSimpleName());
            return false;
        }
    }

    /** One catalogue social package, through the Device Owner APIs. */
    private record AndroidSocialGateway(DevicePolicyManager dpm, ComponentName admin, String packageName)
            implements SocialContainment.Gateway {
        @Override
        public void hide() {
            dpm.setApplicationHidden(admin, packageName, true);
        }

        @Override
        public boolean hidden() {
            return dpm.isApplicationHidden(admin, packageName);
        }

        @Override
        public boolean suspend() {
            String[] failed = dpm.setPackagesSuspended(admin, new String[]{packageName}, true);
            return failed == null || failed.length == 0;
        }

        @Override
        public boolean suspended() {
            try {
                return dpm.isPackageSuspended(admin, packageName);
            } catch (PackageManager.NameNotFoundException exception) {
                return false;
            }
        }
    }

    /**
     * Packages with an active device-administrator component, or {@code null}
     * when Android could not be asked. Android refuses to hide or suspend these.
     */
    static Set<String> activeAdminPackages(DevicePolicyManager dpm) {
        if (dpm == null) {
            return null;
        }
        try {
            LinkedHashSet<String> packages = new LinkedHashSet<>();
            List<ComponentName> admins = dpm.getActiveAdmins();
            if (admins != null) {
                for (ComponentName component : admins) {
                    packages.add(component.getPackageName());
                }
            }
            return packages;
        } catch (RuntimeException exception) {
            return null;
        }
    }

    static Set<String> activeAdminPackages(Context context) {
        return activeAdminPackages(context.getSystemService(DevicePolicyManager.class));
    }

    /**
     * Records the decision for Chrome and what Android reports for it now, and
     * audits a change in that observation. The console shows only the decision
     * from this record; every Android state it shows is read live.
     */
    private static void recordExemptionReadback(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            BuiltInBlockExemptions.Settings exemptions,
            ChromeFilterExemption.Decision chrome,
            List<String> errors
    ) {
        BuiltInBlockExemptions.Observed chromeObserved =
                ChromeFilterExemption.observe(new AndroidChromeGateway(context, dpm, admin));
        BuiltInBlockExemptionsStore.Readback previous = BuiltInBlockExemptionsStore.readback(context);
        if (previous != null && previous.chromeObserved() != chromeObserved) {
            AuditLog.append(context, AuditEvent.EXEMPTION_VISIBILITY_CHANGED,
                    "builtin-exemption: chrome android=" + chromeObserved.name()
                            + " (was " + previous.chromeObserved().name() + ", decision=" + chrome.name() + ")");
        }
        boolean saved = BuiltInBlockExemptionsStore.saveReadback(context,
                new BuiltInBlockExemptionsStore.Readback(exemptions.auditText(), chrome, chromeObserved));
        if (!saved) {
            errors.add("builtin-exemption-readback-not-saved");
        }
    }

    /**
     * Brings {@code DISALLOW_CONFIG_CREDENTIALS} to what the saved approval and
     * the teardown guard require: on while Chrome is approved (or the record is
     * unreadable), released only when the guard would allow a teardown, and
     * otherwise left as it is — so a refused hide keeps the lock. Nothing else
     * in Maakeh sets this restriction, so releasing it cannot undo
     * another requirement.
     *
     * @return whether Android reports the lock as required ({@code true} when
     *         nothing is required)
     */
    private static boolean reconcileCredentialsLock(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        Boolean target = BuiltInBlockExemptions.credentialsLockTarget(
                BuiltInBlockExemptionsStore.chromeFlag(context), HomeFilterController.teardownVerdict(context));
        return target == null
                || BuiltInBlockExemptions.reconcileCredentialsLock(target, credentialsLock(dpm, admin), errors);
    }

    /** The same reconciliation outside a pass, after a failed approval save. */
    static void reconcileCredentialsLock(Context context) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm != null && dpm.isDeviceOwnerApp(context.getPackageName())) {
            reconcileCredentialsLock(context, dpm, LockdownAdminReceiver.componentName(context),
                    new ArrayList<>());
        }
    }

    /**
     * Sets the credentials lock and reads it back, for the approval save path,
     * which sets it before the approval is committed (also while paused).
     */
    static boolean lockCredentials(Context context) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            return false;
        }
        return BuiltInBlockExemptions.reconcileCredentialsLock(true,
                credentialsLock(dpm, LockdownAdminReceiver.componentName(context)), new ArrayList<>());
    }

    private static BuiltInBlockExemptions.CredentialsLock credentialsLock(
            DevicePolicyManager dpm,
            ComponentName admin
    ) {
        return new BuiltInBlockExemptions.CredentialsLock() {
            @Override
            public boolean isSet() {
                return dpm.getUserRestrictions(admin)
                        .getBoolean(android.os.UserManager.DISALLOW_CONFIG_CREDENTIALS);
            }

            @Override
            public void set(boolean locked) {
                if (locked) {
                    dpm.addUserRestriction(admin, android.os.UserManager.DISALLOW_CONFIG_CREDENTIALS);
                } else {
                    dpm.clearUserRestriction(admin, android.os.UserManager.DISALLOW_CONFIG_CREDENTIALS);
                }
            }
        };
    }

    /** The package Android reports as the current WebView provider, or {@code null}. */
    private static String currentWebViewProvider() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PackageInfo current = WebView.getCurrentWebViewPackage();
                return current == null ? null : current.packageName;
            }
        } catch (RuntimeException exception) {
            // Unknown: never claimed as Chrome.
        }
        return null;
    }

    /** Chrome as seen through DevicePolicyManager. */
    private static final class AndroidChromeGateway implements ChromeFilterExemption.Gateway {
        private final Context context;
        private final DevicePolicyManager dpm;
        private final ComponentName admin;

        AndroidChromeGateway(Context context, DevicePolicyManager dpm, ComponentName admin) {
            this.context = context;
            this.dpm = dpm;
            this.admin = admin;
        }

        @Override
        public boolean installed() {
            return isInstalled(context.getPackageManager(), BuiltInBlockExemptions.CHROME);
        }

        @Override
        public String currentSignerSha256() {
            return PackageIdentity.currentSignerSha256IncludingHidden(
                    context.getPackageManager(), BuiltInBlockExemptions.CHROME);
        }

        @Override
        @SuppressWarnings("deprecation")
        public Map<String, Object> restrictions() {
            android.os.Bundle bundle = dpm.getApplicationRestrictions(admin, BuiltInBlockExemptions.CHROME);
            java.util.LinkedHashMap<String, Object> values = new java.util.LinkedHashMap<>();
            if (bundle != null) {
                for (String key : bundle.keySet()) {
                    values.put(key, bundle.get(key));
                }
            }
            return values;
        }

        @Override
        public void setRestrictions(Map<String, Object> values) {
            android.os.Bundle bundle = new android.os.Bundle();
            for (Map.Entry<String, Object> entry : values.entrySet()) {
                Object value = entry.getValue();
                if (value instanceof Boolean flag) {
                    bundle.putBoolean(entry.getKey(), flag);
                } else if (value instanceof Integer number) {
                    bundle.putInt(entry.getKey(), number);
                } else if (value instanceof Long number) {
                    bundle.putLong(entry.getKey(), number);
                } else if (value instanceof String text) {
                    bundle.putString(entry.getKey(), text);
                } else if (value instanceof String[] list) {
                    bundle.putStringArray(entry.getKey(), list);
                } else if (value instanceof android.os.Bundle nested) {
                    bundle.putBundle(entry.getKey(), nested);
                } else if (value instanceof android.os.Parcelable[] parcels) {
                    bundle.putParcelableArray(entry.getKey(), parcels);
                }
                // An administrator-set value of another type is not carried over;
                // the read-back below only checks the required keys.
            }
            dpm.setApplicationRestrictions(admin, BuiltInBlockExemptions.CHROME, bundle);
        }

        @Override
        public void setHidden(boolean hidden) {
            dpm.setApplicationHidden(admin, BuiltInBlockExemptions.CHROME, hidden);
        }

        @Override
        public boolean hidden() {
            return dpm.isApplicationHidden(admin, BuiltInBlockExemptions.CHROME);
        }

        @Override
        public boolean enabled() {
            return isEnabled(context.getPackageManager(), BuiltInBlockExemptions.CHROME);
        }

        @Override
        public void setSuspended(boolean suspended) {
            String[] failed = dpm.setPackagesSuspended(
                    admin, new String[]{BuiltInBlockExemptions.CHROME}, suspended);
            if (failed != null && failed.length > 0) {
                throw new IllegalStateException("suspension-refused");
            }
        }

        @Override
        public boolean suspended() {
            try {
                return dpm.isPackageSuspended(admin, BuiltInBlockExemptions.CHROME);
            } catch (PackageManager.NameNotFoundException exception) {
                throw new IllegalStateException("chrome-missing", exception);
            }
        }
    }

    /**
     * Whether the installed package is enabled. Hidden packages answer only
     * queries that include uninstalled packages.
     */
    private static boolean isEnabled(PackageManager pm, String packageName) {
        try {
            long flags = PackageManager.MATCH_UNINSTALLED_PACKAGES
                    | PackageManager.MATCH_DISABLED_COMPONENTS;
            ApplicationInfo info;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                info = pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(flags));
            } else {
                //noinspection deprecation
                info = pm.getApplicationInfo(packageName, (int) flags);
            }
            return info.enabled;
        } catch (PackageManager.NameNotFoundException exception) {
            throw new IllegalStateException("package-missing", exception);
        }
    }

    private static boolean isInstalled(PackageManager pm, String packageName) {
        try {
            ApplicationInfo info;
            long flags = PackageManager.MATCH_UNINSTALLED_PACKAGES
                    | PackageManager.MATCH_DISABLED_COMPONENTS;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                info = pm.getApplicationInfo(
                        packageName,
                        PackageManager.ApplicationInfoFlags.of(flags)
                );
            } else {
                //noinspection deprecation
                info = pm.getApplicationInfo(packageName, (int) flags);
            }
            return (info.flags & ApplicationInfo.FLAG_INSTALLED) != 0;
        } catch (PackageManager.NameNotFoundException ignored) {
            return false;
        }
    }

    private static List<ApplicationInfo> getInstalledApplications(PackageManager pm) {
        long flags = PackageManager.MATCH_UNINSTALLED_PACKAGES
                | PackageManager.MATCH_DISABLED_COMPONENTS;
        List<ApplicationInfo> applications;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            applications = pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(flags));
        } else {
            //noinspection deprecation
            applications = pm.getInstalledApplications((int) flags);
        }
        ArrayList<ApplicationInfo> installed = new ArrayList<>();
        for (ApplicationInfo info : applications) {
            if ((info.flags & ApplicationInfo.FLAG_INSTALLED) != 0) {
                installed.add(info);
            }
        }
        return installed;
    }

    private static ComponentName resolveActivity(PackageManager pm, Intent intent) {
        android.content.pm.ResolveInfo resolved;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            resolved = pm.resolveActivity(
                    intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY)
            );
        } else {
            //noinspection deprecation
            resolved = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
        }
        if (resolved == null || resolved.activityInfo == null) {
            return null;
        }
        return new ComponentName(resolved.activityInfo.packageName, resolved.activityInfo.name);
    }

    private static String summarizeErrors(List<String> errors) {
        if (errors.isEmpty()) {
            return "";
        }
        String first = errors.get(0);
        return errors.size() == 1 ? first : first + " (and " + (errors.size() - 1) + " more)";
    }

    /**
     * What a pass did. {@code applied}: the pass read back clean, which is what
     * provisioning reports. {@code hidesDeferred}: the pass held hides back for setup
     * ({@code setup.deferHides}), so what it deferred is not in force; carried here,
     * with the pass, so that the stored reconciliation outcome and every verification
     * callback read the same answer ({@link #verified}).
     */
    public record PolicyResult(
            boolean deviceOwner,
            boolean applied,
            int blockedPackages,
            int allowedPackages,
            List<String> errors,
            boolean hidesDeferred
    ) {
        public PolicyResult {
            errors = List.copyOf(errors);
            if (applied && (!deviceOwner || !errors.isEmpty())) {
                throw new IllegalArgumentException("Applied policy must be owner-verified and error-free");
            }
        }

        /** A pass that deferred nothing. */
        public PolicyResult(boolean deviceOwner, boolean applied, int blockedPackages,
                            int allowedPackages, List<String> errors) {
            this(deviceOwner, applied, blockedPackages, allowedPackages, errors, false);
        }

        /** Applied and nothing held back: everything the pass was asked for is in force. */
        public boolean verified() {
            return applied && !hidesDeferred;
        }

        PolicyResult withHidesDeferred(boolean deferred) {
            return deferred == hidesDeferred ? this
                    : new PolicyResult(deviceOwner, applied, blockedPackages, allowedPackages, errors, deferred);
        }
    }
}
