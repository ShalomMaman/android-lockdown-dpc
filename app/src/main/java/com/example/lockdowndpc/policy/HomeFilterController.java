package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.ProxyInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

public final class HomeFilterController {
    static final String CORRUPT_CONFIGURATION = "home-filter:corrupt-configuration";

    private HomeFilterController() {}

    public record Snapshot(HomeFilterPolicy.Settings settings, HomeFilterPolicy.Report report) {}

    /**
     * Turning the filter off or removing its CA was refused: a Chrome approval
     * is saved or unreadable, or Android does not report Chrome contained now.
     */
    public static final class FilterTeardownRefusedException extends IllegalStateException {
        private final BuiltInBlockExemptions.TeardownVerdict verdict;

        private FilterTeardownRefusedException(BuiltInBlockExemptions.TeardownVerdict verdict) {
            super("Home filter teardown refused: " + verdict);
            this.verdict = verdict;
        }

        public BuiltInBlockExemptions.TeardownVerdict verdict() {
            return verdict;
        }
    }

    public static final class CorruptConfigurationException extends IllegalStateException {
        private CorruptConfigurationException() {
            super(CORRUPT_CONFIGURATION);
        }
    }

    public static Snapshot read(Context context) {
        return PolicyReconciliationCoordinator.callOnPolicyThread(() -> {
            HomeFilterPolicy.Settings settings = requireSettings(context);
            HomeFilterPolicy.Report report = HomeFilterPolicy.inspect(
                    settings, Build.VERSION.SDK_INT, gateway(context));
            return new Snapshot(settings, HomeFilterStore.includeApplyEvidence(
                    context, settings.enabled(), report));
        });
    }

    public static Snapshot enable(Context context, AdminAuthority authority,
                                  HomeFilterPolicy.Config config, String ca) {
        return change(context, authority, settings -> {
            if (!HomeFilterPolicy.supportedOn(Build.VERSION.SDK_INT)) {
                throw new UnsupportedOperationException("Home filter requires Android 10 (API 29) or later");
            }
            if (config.routing() == null) {
                throw new IllegalArgumentException("Tailscale routing settings are required");
            }
            if (settings.configured()) {
                throw new IllegalStateException("Home filter configuration is already present");
            }
            if (BuiltInBlockExemptions.isBuiltInBlocked(config.vpnPackage())) {
                // A blocked browser, store or social application entered as the
                // VPN would inherit the VPN's visibility override.
                throw new IllegalArgumentException("A built-in blocked package cannot be the VPN");
            }
            return new HomeFilterPolicy.Settings(config, true, ca, false);
        });
    }

    public static Snapshot installCa(Context context, AdminAuthority authority, String ca) {
        return change(context, authority, settings -> {
            if (!settings.enabled() || settings.ca() != null) {
                throw new IllegalStateException("Remove the old certificate before installing another");
            }
            return new HomeFilterPolicy.Settings(settings.config(), true, ca, false);
        });
    }

    public static Snapshot removeCa(Context context, AdminAuthority authority) {
        return change(context, authority, HomeFilterPolicy.Settings::requestRemoveCa);
    }

    public static Snapshot disable(Context context, AdminAuthority authority) {
        return change(context, authority, HomeFilterPolicy.Settings::requestDisable);
    }

    public static Snapshot retry(Context context, AdminAuthority authority) {
        return change(context, authority, UnaryOperator.identity());
    }

    private static Snapshot change(Context context, AdminAuthority authority,
                                   UnaryOperator<HomeFilterPolicy.Settings> operation) {
        return PolicyReconciliationCoordinator.callOnPolicyThread(() -> {
            DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
            if (!AdminAuthority.permitsLocalOrShell(context, authority) || dpm == null
                    || !dpm.isDeviceOwnerApp(context.getPackageName())) {
                throw new SecurityException("An unlocked device owner is required");
            }
            HomeFilterPolicy.Settings before = requireSettings(context);
            HomeFilterPolicy.Settings after = operation.apply(before);
            // Enforced here, before any side effect, from live facts only: no
            // saved (or unreadable) Chrome approval, and Chrome observed
            // contained right now.
            if (BuiltInBlockExemptions.isFilterTeardown(before, after)) {
                BuiltInBlockExemptions.TeardownVerdict verdict = teardownVerdict(context);
                if (verdict != BuiltInBlockExemptions.TeardownVerdict.ALLOWED) {
                    throw new FilterTeardownRefusedException(verdict);
                }
            }
            if (!before.equals(after)) {
                try {
                    if (!AuthorizedPolicyWriter.setHomeFilter(context, authority, after)) {
                        throw new SecurityException("An unlocked device owner is required");
                    }
                } catch (IllegalStateException failedWrite) {
                    // The previous settings were restored in memory; a pass
                    // still runs so every package is contained against them.
                    runPass(context);
                    throw failedWrite;
                }
                AuditLog.append(context, AuditEvent.HOME_FILTER_CHANGED,
                        "Home filter settings changed by administrator");
            }
            runPass(context);
            return read(context);
        });
    }

    private static void runPass(Context context) {
        if (AllowedAppsStore.isProtectionEnabled(context)) {
            LockdownPolicyController.apply(context);
        } else {
            LockdownPolicyController.pause(context);
        }
    }

    /** Device-owner lifecycle entry point. It only reasserts saved administrator intent. */
    static void reconcile(Context context, DevicePolicyManager dpm, ComponentName admin,
                          List<String> errors) {
        HomeFilterPolicy.Settings settings = readStored(context);
        if (settings == null) {
            errors.add(CORRUPT_CONFIGURATION);
            return;
        }
        reconcile(context, dpm, admin, errors, settledFilter(context, settings));
    }

    /**
     * Reconciles the settings a policy pass already settled. A pending teardown
     * (turn off, or CA removal) never finishes while a Chrome approval is saved
     * or Chrome is not observed contained: the filter is kept on with its CA,
     * the request stays pending, and the pass reports why. Boot and retry
     * passes come through here too. System policy and package steps use the
     * same settled value.
     */
    static boolean reconcile(Context context, DevicePolicyManager dpm, ComponentName admin,
                             List<String> errors, BuiltInBlockExemptions.PassFilter pass) {
        HomeFilterPolicy.Settings settings = pass.stored();
        if (settings == null) {
            errors.add(CORRUPT_CONFIGURATION);
            return false;
        }
        if (!settings.configured()) {
            return true;
        }
        boolean held = pass.held();
        HomeFilterPolicy.Settings enforced = pass.effective();
        if (held) {
            errors.add("home-filter:teardown-held:" + pass.hold());
        }
        AndroidGateway gateway = new AndroidGateway(context, dpm, admin);
        try {
            gateway.restoreVpnAvailability(enforced, null);
        } catch (RuntimeException exception) {
            errors.add("home-filter:vpn-availability:" + exception.getClass().getSimpleName());
            return false;
        }
        HomeFilterPolicy.Report report = HomeFilterPolicy.reconcile(enforced, Build.VERSION.SDK_INT, gateway);
        boolean verified = verifyReadback(enforced, report, errors);
        if (held) {
            HomeFilterStore.saveReadback(context, report);
            return verified;
        }
        HomeFilterPolicy.Settings remaining =
                AuthorizedPolicyWriter.finishHomeFilterReadback(context, settings, report);
        if (remaining.configured()) {
            HomeFilterStore.saveReadback(context, report);
        }
        return verified;
    }

    static boolean reconcileRemote(Context context, DevicePolicyManager dpm, ComponentName admin,
                                   HomeFilterPolicy.Settings settings, Predicate<Set<String>> recordReleases,
                                   List<String> errors) {
        AndroidGateway gateway = new AndroidGateway(context, dpm, admin);
        try {
            // A filter application the previous policy hid has to be visible before
            // Android can verify its VPN. The journal learns of that release first,
            // so a pass that does not end verified contains the application again.
            gateway.restoreVpnAvailability(settings, recordReleases);
        } catch (RuntimeException exception) {
            errors.add("home-filter:vpn-availability:" + exception.getClass().getSimpleName());
            return false;
        }
        NetworkOff networkOff = FamilyFilterStore.networkOffPending(context)
                ? mayEnd -> FamilyFilterStore.finishNetworkOff(context, Build.VERSION.SDK_INT,
                        FamilyFilter.android(dpm, admin, context.getPackageManager()), mayEnd)
                : null;
        return reconcileRemote(settings, Build.VERSION.SDK_INT, gateway, HomeFilterStore.retiredCas(context),
                HomeFilterStore.retiredFilters(context), networkOff,
                () -> AuthorizedPolicyWriter.finishRemoteFilterReadback(context), errors);
    }

    /**
     * A network-off this device still owes ({@link FamilyFilterStore#networkOffPending}).
     * It is recorded before the network-off pass changes anything and ends only
     * through {@link #releasePrivateDns}, so an interrupted pass or a replacement
     * policy cannot drop it.
     */
    @FunctionalInterface
    interface NetworkOff {
        /**
         * Runs after a verified teardown with no home filter in force: puts back a
         * Private DNS pin this app installed and reads it back. The obligation ends
         * only on a pass that finds the intended state without writing.
         *
         * @param mayEnd false while the tunnel DNS evidence is missing, so the
         *               obligation is kept whatever Private DNS reads back
         * @return whether Private DNS is in its intended state now
         */
        boolean releasePrivateDns(boolean mayEnd);
    }

    static boolean reconcileRemote(HomeFilterPolicy.Settings settings, int sdk, HomeFilterPolicy.Gateway gateway,
                                   Set<String> retiredCas, Set<HomeFilterPolicy.Config> retiredFilters,
                                   BooleanSupplier finish, List<String> errors) {
        return reconcileRemote(settings, sdk, gateway, retiredCas, retiredFilters, null, finish, errors);
    }

    /**
     * The remote pass never leaves the device with less than it had.
     *
     * <p>An enabled filter is brought up and read back before anything older is
     * removed. If verification fails, the previous VPN lockdown, proxy and VPN
     * app configuration are restored and read back. A teardown removes the PAC
     * proxy and certificates, then the uninstall block, routing settings and
     * profile restrictions, each read back, before releasing the VPN lockdown.
     *
     * <p>With a network-off pending, a retiring DNS-only route first has its tunnel
     * DNS switched off for good, and once the teardown has verified with no home
     * filter in force, a Private DNS pin this app installed is put back to automatic.
     * Both are deterministic read-backs of what Android stores; no lookup is timed.
     * Without one, the pass is exactly the ordinary teardown.
     *
     * @param networkOff the pending network-off, or null when none is owed
     */
    static boolean reconcileRemote(HomeFilterPolicy.Settings settings, int sdk, HomeFilterPolicy.Gateway gateway,
                                   Set<String> retiredCas, Set<HomeFilterPolicy.Config> retiredFilters,
                                   NetworkOff networkOff, BooleanSupplier finish, List<String> errors) {
        HomeFilterPolicy.Config active = settings.enabled() ? settings.config() : null;
        Set<HomeFilterPolicy.Config> previous = new java.util.LinkedHashSet<>(retiredFilters);
        if (active == null && settings.configured()) {
            previous.add(settings.config());
        }
        boolean verified = true;
        if (active != null) {
            LiveFilter before = LiveFilter.read(gateway, active.vpnPackage(), settings.ca());
            if (before == null) {
                // Nothing is changed that could not be put back afterwards.
                errors.add("home-filter:live-state-unreadable");
                return false;
            }
            verified = verifyReadback(settings, HomeFilterPolicy.reconcile(settings, sdk, gateway), errors);
            if (!verified && !before.restore(gateway, settings.ca())) {
                errors.add("home-filter:previous-protection-restore-unverified");
            }
        }
        if (verified) {
            for (HomeFilterPolicy.Config retired : previous) {
                if (!HomeFilterPolicy.retireProxy(retired, active, gateway)) {
                    errors.add("home-filter:previous-config-removal-unverified");
                    verified = false;
                }
            }
        }
        if (verified) {
            for (String certificate : retiredCas) {
                try {
                    if (gateway.hasCa(certificate)) gateway.setCa(certificate, false);
                    if (!gateway.hasCa(certificate)) continue;
                } catch (RuntimeException ignored) {
                    // No positive read-back that the retired CA is gone.
                }
                errors.add("home-filter:previous-ca-removal-unverified");
                verified = false;
            }
        }
        // The tunnel DNS evidence a pending network-off needs: the setting is read back
        // and the installed VPN app reads it. Without it the teardown still runs, so the
        // device gets as much of its network back as it can, but nothing is finished.
        boolean vpnDnsOff = true;
        if (verified && networkOff != null) {
            for (HomeFilterPolicy.Config retired : previous) {
                // Before the route's settings and the lockdown go. Skipped only when a
                // replacement DNS-only route on the same package sets tunnel DNS itself.
                // A full replacement on that package sets no value, so the check runs
                // here, and until it passes the retired route stays recorded.
                if (!retired.dnsOnly() || (active != null && active.dnsOnly()
                        && retired.vpnPackage().equals(active.vpnPackage()))) {
                    continue;
                }
                if (!HomeFilterPolicy.keepVpnDnsOff(retired.vpnPackage(), gateway)) {
                    errors.add("home-filter:vpn-dns-off-unverified");
                    verified = false;
                    continue;
                }
                HomeFilterPolicy.VpnDnsSupport support;
                try {
                    support = gateway.vpnDnsSupport(retired.vpnPackage());
                } catch (RuntimeException unreadable) {
                    support = HomeFilterPolicy.VpnDnsSupport.UNREADABLE;
                }
                if (support == HomeFilterPolicy.VpnDnsSupport.TOO_OLD) {
                    errors.add("home-filter:vpn-dns-setting-unsupported");
                    vpnDnsOff = false;
                } else if (support == HomeFilterPolicy.VpnDnsSupport.UNREADABLE) {
                    errors.add("home-filter:vpn-version-unreadable");
                    vpnDnsOff = false;
                }
            }
        }
        if (verified) {
            for (HomeFilterPolicy.Config retired : previous) {
                if (!HomeFilterPolicy.releaseVpnSettings(retired, active, gateway)) {
                    errors.add("home-filter:previous-config-removal-unverified");
                    verified = false;
                }
            }
        }
        if (verified && active == null && !previous.isEmpty()
                && !HomeFilterPolicy.releaseProfileRestrictions(gateway)) {
            errors.add("home-filter:previous-config-removal-unverified");
            verified = false;
        }
        if (verified) {
            // Everything else is proven gone. Only now does the old VPN lockdown go.
            for (HomeFilterPolicy.Config retired : previous) {
                if (!HomeFilterPolicy.clearVpnLockdown(retired, active, gateway)) {
                    errors.add("home-filter:previous-config-removal-unverified");
                    verified = false;
                }
            }
        }
        if (verified && active == null && settings.configured()) {
            // Read the whole teardown back.
            verified = verifyReadback(settings, HomeFilterPolicy.reconcile(settings, sdk, gateway), errors);
        }
        if (verified && networkOff != null && active == null && !networkOff.releasePrivateDns(vpnDnsOff)) {
            // The obligation stays recorded; the next pass, whatever its policy, tries again.
            errors.add("home-filter:private-dns-release-unverified");
            return false;
        }
        if (verified && !vpnDnsOff) {
            // The retired route stays recorded, so the next pass checks the VPN app again.
            return false;
        }
        if (verified && !finish.getAsBoolean()) {
            errors.add("journal-write-failed");
            return false;
        }
        return verified;
    }

    /** Live protection and VPN app configuration captured before trying a replacement. */
    private record LiveFilter(HomeFilterPolicy.VpnState vpn, String pacUrl, boolean newCaInstalled,
                              List<BooleanSupplier> managedConfigRollbacks) {
        static LiveFilter read(HomeFilterPolicy.Gateway gateway, String newVpnPackage, String newCa) {
            try {
                HomeFilterPolicy.VpnState vpn = gateway.vpnState();
                String previousPackage = vpn.packageName();
                List<BooleanSupplier> managedConfigRollbacks = new ArrayList<>(2);
                if (previousPackage != null) {
                    managedConfigRollbacks.add(gateway.captureManagedConfig(previousPackage));
                    if (!previousPackage.equals(newVpnPackage)) {
                        managedConfigRollbacks.add(gateway.captureManagedConfig(newVpnPackage));
                    }
                }
                return new LiveFilter(vpn, pac(gateway), newCa != null && gateway.hasCa(newCa),
                        managedConfigRollbacks);
            } catch (RuntimeException unreadable) {
                return null;
            }
        }

        /**
         * Puts back what a failed attempt moved, withdraws a certificate it added, and reads all of it back.
         * A device that had no filter VPN keeps any protection the attempt added.
         */
        boolean restore(HomeFilterPolicy.Gateway gateway, String newCa) {
            if (vpn.packageName() == null) {
                return true;
            }
            boolean restored;
            try {
                if (!vpnMatches(gateway)) {
                    gateway.restoreVpn(vpn);
                }
                if (!pacUrl.equals(pac(gateway))) {
                    gateway.setProxy(pacUrl.isEmpty() ? null : pacUrl);
                }
                if (newCa != null && !newCaInstalled && gateway.hasCa(newCa)) {
                    gateway.setCa(newCa, false);
                }
                restored = vpnMatches(gateway) && pacUrl.equals(pac(gateway))
                        && (newCa == null || newCaInstalled || !gateway.hasCa(newCa));
            } catch (RuntimeException refused) {
                restored = false;
            }
            for (BooleanSupplier rollback : managedConfigRollbacks) {
                try {
                    if (!rollback.getAsBoolean()) restored = false;
                } catch (RuntimeException refused) {
                    restored = false;
                }
            }
            return restored;
        }

        private boolean vpnMatches(HomeFilterPolicy.Gateway gateway) {
            try {
                return vpn.equals(gateway.vpnState());
            } catch (RuntimeException unreadable) {
                return false;
            }
        }

        private static String pac(HomeFilterPolicy.Gateway gateway) {
            String url = gateway.proxyPacUrl();
            return url == null ? "" : url;
        }
    }

    /**
     * The applications behind a filter VPN that may be in force right now: the
     * always-on package Android reports, and every filter this store still owes
     * a cleanup for. A built-in blocked package never qualifies.
     */
    static Set<String> liveFilterVpnPackages(Context context, DevicePolicyManager dpm, ComponentName admin) {
        Set<String> packages = new java.util.LinkedHashSet<>();
        try {
            String alwaysOn = dpm.getAlwaysOnVpnPackage(admin);
            if (alwaysOn != null) packages.add(alwaysOn);
        } catch (RuntimeException unreadable) {
            // The stored filters below still name what this owner configured.
        }
        try {
            for (HomeFilterPolicy.Config retired : HomeFilterStore.retiredFilters(context)) {
                packages.add(retired.vpnPackage());
            }
            HomeFilterPolicy.Settings stored = HomeFilterStore.read(context);
            if (stored.configured()) packages.add(stored.config().vpnPackage());
        } catch (RuntimeException corrupt) {
            // A corrupt store stops the pass elsewhere.
        }
        packages.removeIf(BuiltInBlockExemptions::isBuiltInBlocked);
        packages.remove(context.getPackageName());
        return packages;
    }

    static boolean verifyReadback(HomeFilterPolicy.Settings enforced, HomeFilterPolicy.Report report,
                                  List<String> errors) {
        boolean verified = enforced.enabled() ? report.androidSettingsConfirmed(enforced) : report.removed();
        if (!verified) {
            errors.add("home-filter:vpn=" + report.vpn() + ",proxy=" + report.proxy()
                    + ",ca=" + report.ca() + ",restrictions=" + report.restrictions()
                    + ",private-dns=" + report.privateDns());
        }
        return verified;
    }

    /**
     * The single place that settles which home filter settings policy writers
     * enforce: the stored settings, with a pending teardown held while the
     * teardown guard refuses it. A policy pass (through ExemptionPassStart),
     * maintenance open and restore, and pause all come through here.
     *
     * @return {@code null} when the stored settings cannot be read
     */
    public static BuiltInBlockExemptions.PassFilter settledFilter(
            Context context, HomeFilterPolicy.Settings stored) {
        return stored == null ? null
                : BuiltInBlockExemptions.PassFilter.forPass(stored, () -> teardownVerdict(context));
    }

    public static BuiltInBlockExemptions.PassFilter settledFilter(Context context) {
        return settledFilter(context, readStored(context));
    }

    /** Whether system policy must treat the home filter as on right now; see {@link #settledFilter}. */
    public static boolean enforcedEnabled(Context context) {
        return BuiltInBlockExemptions.PassFilter.enforcedEnabled(settledFilter(context));
    }

    /** The teardown guard's verdict from the raw approval flag and a live observation. */
    static BuiltInBlockExemptions.TeardownVerdict teardownVerdict(Context context) {
        return BuiltInBlockExemptions.teardownVerdict(
                BuiltInBlockExemptionsStore.chromeFlag(context),
                ExemptionObserver.observe(context, BuiltInBlockExemptions.CHROME),
                !ManagementModeStore.read(context).usesLocalPolicy()
                        || AllowedAppsStore.isProtectionEnabled(context));
    }

    /** Whether the stored filter is in DNS-only mode. An unreadable record is not. */
    public static boolean isDnsOnly(Context context) {
        try {
            return HomeFilterPolicy.dnsOnly(readStored(context));
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    public static boolean isEnabled(Context context) {
        HomeFilterPolicy.Settings settings = readStored(context);
        return settings == null || settings.enabled();
    }

    static boolean needsReconciliation(Context context) {
        HomeFilterPolicy.Settings settings = readStored(context);
        return settings == null || settings.configured();
    }

    public static boolean isConfiguredVpn(Context context, String packageName) {
        HomeFilterPolicy.Settings settings = readStored(context);
        if (settings == null) return false;
        return settings.configured() && settings.config().vpnPackage().equals(packageName);
    }

    public static boolean vpnBlocksActiveStatus(Context context) {
        HomeFilterPolicy.Settings settings = readStored(context);
        return settings == null || (settings.enabled()
                && HomeFilterPolicy.inspectVpn(settings, Build.VERSION.SDK_INT, gateway(context))
                    != HomeFilterPolicy.State.CONFIRMED);
    }

    static HomeFilterPolicy.Settings readStored(Context context) {
        return HomeFilterStore.readOrReport(() -> HomeFilterStore.read(context), () -> {
            if (ManagementModeStore.read(context).usesLocalPolicy()
                    && (AllowedAppsStore.getPolicyState(context) != AllowedAppsStore.PolicyState.FAILED
                        || !CORRUPT_CONFIGURATION.equals(AllowedAppsStore.getPolicyError(context)))) {
                AllowedAppsStore.markApplyFailed(context, CORRUPT_CONFIGURATION,
                        AllowedAppsStore.isProtectionEnabled(context));
            }
        });
    }

    private static HomeFilterPolicy.Settings requireSettings(Context context) {
        HomeFilterPolicy.Settings settings = readStored(context);
        if (settings == null) throw new CorruptConfigurationException();
        return settings;
    }

    public static Runnable watch(Context context, Runnable listener) {
        return HomeFilterStore.watch(context, listener);
    }

    private static AndroidGateway gateway(Context context) {
        return new AndroidGateway(context, context.getSystemService(DevicePolicyManager.class),
                LockdownAdminReceiver.componentName(context));
    }

    private record AndroidGateway(Context context, DevicePolicyManager dpm, ComponentName admin)
            implements HomeFilterPolicy.Gateway {

        @SuppressWarnings("deprecation")
        private static final int VPN_PACKAGE_FLAGS =
                PackageManager.MATCH_UNINSTALLED_PACKAGES | PackageManager.MATCH_DISABLED_COMPONENTS;

        /** Record any visibility or suspension change before making the filter launchable. */
        private void restoreVpnAvailability(HomeFilterPolicy.Settings settings,
                                            Predicate<Set<String>> recordRelease) {
            if (!settings.enabled() || !HomeFilterPolicy.supportedOn(Build.VERSION.SDK_INT)) {
                return;
            }
            String packageName = settings.config().vpnPackage();
            if (!settings.keepsVpnVisible(packageName)) {
                return;
            }
            try {
                ApplicationInfo info = context.getPackageManager().getApplicationInfo(packageName, VPN_PACKAGE_FLAGS);
                if ((info.flags & ApplicationInfo.FLAG_INSTALLED) == 0 || !info.enabled) {
                    return;
                }
                boolean hidden = dpm.isApplicationHidden(admin, packageName);
                if ((!hidden && !dpm.isPackageSuspended(admin, packageName))
                        || vpnSignerState(settings.config()) != HomeFilterPolicy.PackageState.INSTALLED) {
                    return;
                }
                if (recordRelease != null && !recordRelease.test(Set.of(packageName))) {
                    throw new IllegalStateException("The release could not be recorded");
                }
                if (hidden) {
                    dpm.setApplicationHidden(admin, packageName, false);
                }
                if (!dpm.isApplicationHidden(admin, packageName)
                        && dpm.isPackageSuspended(admin, packageName)) {
                    dpm.setPackagesSuspended(admin, new String[]{packageName}, false);
                }
            } catch (PackageManager.NameNotFoundException ignored) {
                // It disappeared from inventory. VPN read-back will report it missing.
            }
        }

        @Override
        public HomeFilterPolicy.PackageState vpnPackageState(HomeFilterPolicy.Config config) {
            String packageName = config.vpnPackage();
            PackageManager pm = context.getPackageManager();
            try {
                // Hidden packages can be absent from ordinary queries but still installed.
                ApplicationInfo info = pm.getApplicationInfo(packageName, VPN_PACKAGE_FLAGS);
                if ((info.flags & ApplicationInfo.FLAG_INSTALLED) == 0) {
                    return HomeFilterPolicy.PackageState.MISSING;
                }
                if (!info.enabled || dpm.isApplicationHidden(admin, packageName)
                        || dpm.isPackageSuspended(admin, packageName)) {
                    return HomeFilterPolicy.PackageState.HIDDEN;
                }
                return vpnSignerState(config);
            } catch (PackageManager.NameNotFoundException ignored) {
                return HomeFilterPolicy.PackageState.MISSING;
            }
        }

        private HomeFilterPolicy.PackageState vpnSignerState(HomeFilterPolicy.Config config) {
            String packageName = config.vpnPackage();
            Set<String> pins = config.signerPin().isEmpty()
                    ? AllowedAppsStore.getManagementCertificatePins(context).getOrDefault(packageName, Set.of())
                    : Set.of(config.signerPin());
            LockdownPackages.ManagementPackage record = new LockdownPackages.ManagementPackage(packageName, pins);
            return HomeFilterPolicy.installedVpnState(
                    LockdownPolicyController.managementSignerVerdict(context, record, VPN_PACKAGE_FLAGS));
        }

        @Override
        public String alwaysOnPackage() {
            return dpm.getAlwaysOnVpnPackage(admin);
        }

        @Override
        public HomeFilterPolicy.VpnState vpnState() {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                throw new UnsupportedOperationException("Lockdown read-back requires Android 10");
            }
            return new HomeFilterPolicy.VpnState(alwaysOnPackage(),
                    dpm.isAlwaysOnVpnLockdownEnabled(admin),
                    dpm.getAlwaysOnVpnLockdownWhitelist(admin));
        }

        @Override
        public boolean setVpn(String packageName) {
            return setVpn(packageName, packageName != null, Collections.emptySet());
        }

        @Override
        public boolean restoreVpn(HomeFilterPolicy.VpnState previous) {
            return setVpn(previous.packageName(), previous.lockdown(), previous.exemptions());
        }

        private boolean setVpn(String packageName, boolean lockdown, Set<String> exemptions) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    dpm.setAlwaysOnVpnPackage(admin, packageName, lockdown, exemptions);
                } else {
                    dpm.setAlwaysOnVpnPackage(admin, packageName, lockdown);
                }
                return true;
            } catch (PackageManager.NameNotFoundException ignored) {
                return false;
            }
        }

        @Override
        public boolean uninstallBlocked(String packageName) {
            return dpm.isUninstallBlocked(admin, packageName);
        }

        @Override
        public boolean setVpnUninstallBlocked(String packageName, boolean blocked) {
            dpm.setUninstallBlocked(admin, packageName, blocked);
            return true;
        }

        @Override
        public boolean retainVpnUninstallBlock(String packageName) {
            if (context.getPackageName().equals(packageName)) return true;
            return LockdownPackages.managementPackages(AllowedAppsStore.getManagementCertificatePins(context))
                    .stream().filter(record -> record.packageName().equals(packageName))
                    .anyMatch(record -> LockdownPackages.grantsManagementTrust(
                            LockdownPolicyController.managementSignerVerdict(context, record)));
        }

        @Override
        @SuppressWarnings("deprecation")
        public Map<String, Object> managedConfig(String packageName) {
            Bundle readback = dpm.getApplicationRestrictions(admin, packageName);
            Map<String, Object> values = new java.util.LinkedHashMap<>();
            for (String key : readback.keySet()) {
                values.put(key, readback.get(key));
            }
            return values;
        }

        @Override
        @SuppressWarnings("deprecation")
        public boolean setManagedConfig(String packageName, Map<String, Object> changes, boolean enabled) {
            Bundle updated = new Bundle(dpm.getApplicationRestrictions(admin, packageName));
            changes.forEach((key, value) -> {
                if (!enabled) {
                    if (value.equals(updated.get(key))) updated.remove(key);
                } else if (value instanceof Boolean flag) {
                    updated.putBoolean(key, flag);
                } else {
                    updated.putString(key, (String) value);
                }
            });
            dpm.setApplicationRestrictions(admin, packageName, updated);
            return true;
        }

        @Override
        public BooleanSupplier captureManagedConfig(String packageName) {
            Bundle previous = dpm.getApplicationRestrictions(admin, packageName).deepCopy();
            return () -> {
                if (managedConfigMatches(packageName, previous)) return true;
                dpm.setApplicationRestrictions(admin, packageName, previous);
                return managedConfigMatches(packageName, previous);
            };
        }

        private boolean managedConfigMatches(String packageName, Bundle expected) {
            try {
                return restrictionValuesMatch(expected, dpm.getApplicationRestrictions(admin, packageName));
            } catch (RuntimeException unreadable) {
                // Still attempt a restore if the current configuration cannot be inspected.
                return false;
            }
        }

        @SuppressWarnings("deprecation")
        private static boolean restrictionValuesMatch(Object expected, Object actual) {
            if (expected instanceof Bundle before && actual instanceof Bundle after) {
                return before.keySet().equals(after.keySet()) && before.keySet().stream()
                        .allMatch(key -> restrictionValuesMatch(before.get(key), after.get(key)));
            }
            if (expected instanceof Object[] before && actual instanceof Object[] after) {
                if (before.length != after.length) return false;
                for (int i = 0; i < before.length; i++) {
                    if (!restrictionValuesMatch(before[i], after[i])) return false;
                }
                return true;
            }
            return Objects.deepEquals(expected, actual);
        }

        @Override
        public boolean privateDnsOpportunistic() {
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                    && dpm.getGlobalPrivateDnsMode(admin) == DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
        }

        @Override
        public String privateDnsFallbackHost() {
            return MacDnsWatch.fallbackHost(context);
        }

        @Override
        public boolean vpnConnected() {
            return MacDnsWatch.vpnConnected(context);
        }

        @Override
        public String publicFamilyHost() {
            FamilyFilter.Settings family = FamilyFilterStore.read(context);
            return family.enabled() ? family.host() : null;
        }

        @Override
        public boolean setVpnLockdown(String packageName, boolean lockdown) {
            return setVpn(packageName, lockdown, Collections.emptySet());
        }

        @Override
        public boolean privateDnsHostIs(String host) {
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                    && dpm.getGlobalPrivateDnsMode(admin) == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
                    && host.equalsIgnoreCase(String.valueOf(dpm.getGlobalPrivateDnsHost(admin)));
        }

        @Override
        public boolean setPrivateDnsHost(String host) {
            // The pin is recorded as this app's before Android is asked for it.
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !FamilyFilterStore.recordOwnedPin(context, host)
                    || dpm.setGlobalPrivateDnsModeSpecifiedHost(admin, host)
                        != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) {
                return false;
            }
            // Legacy ownership is given up only by a pass that finds the pin without
            // writing it (pinAccepted), or when a network-off ends.
            return true;
        }

        @Override
        public void pinAccepted(String host) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) FamilyFilterStore.pinAccepted(context, host);
        }

        @Override
        @SuppressWarnings("deprecation")
        public HomeFilterPolicy.VpnDnsSupport vpnDnsSupport(String packageName) {
            try {
                // Hidden or suspended apps are still installed, and still read their version.
                android.content.pm.PackageInfo info =
                        context.getPackageManager().getPackageInfo(packageName, VPN_PACKAGE_FLAGS);
                if (info.applicationInfo == null
                        || (info.applicationInfo.flags & ApplicationInfo.FLAG_INSTALLED) == 0) {
                    return HomeFilterPolicy.VpnDnsSupport.NOT_INSTALLED;
                }
                return HomeFilterPolicy.vpnDnsSupportOf(info.versionName);
            } catch (PackageManager.NameNotFoundException absent) {
                return HomeFilterPolicy.VpnDnsSupport.NOT_INSTALLED;
            }
        }

        @Override
        public boolean setPrivateDnsOpportunistic() {
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                    && dpm.setGlobalPrivateDnsModeOpportunistic(admin)
                        == DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        }

        @Override
        public String proxyPacUrl() {
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            if (cm == null) {
                throw new IllegalStateException("Missing connectivity service");
            }
            ProxyInfo proxy = cm.getDefaultProxy();
            Uri pac = proxy == null ? null : proxy.getPacFileUrl();
            return pac == null ? "" : pac.toString();
        }

        @Override
        public boolean setProxy(String pacUrl) {
            dpm.setRecommendedGlobalProxy(admin,
                    pacUrl == null ? null : ProxyInfo.buildPacProxy(Uri.parse(pacUrl)));
            return true;
        }

        @Override
        public boolean hasCa(String certificate) {
            return dpm.hasCaCertInstalled(admin, Base64.getDecoder().decode(certificate));
        }

        @Override
        public boolean setCa(String certificate, boolean install) {
            byte[] der = Base64.getDecoder().decode(certificate);
            if (install) {
                return dpm.installCaCert(admin, der);
            }
            dpm.uninstallCaCert(admin, der);
            return true;
        }

        @Override
        public boolean restrictionsMatch(boolean enabled) {
            Bundle restrictions = dpm.getUserRestrictions(admin);
            boolean appsProtected = !enabled && AllowedAppsStore.isProtectionEnabled(context);
            Map<SystemPolicyControl, Boolean> choices =
                    appsProtected ? SystemPolicyStore.baseChoices(context) : Map.of();
            SystemPolicyProfile profile = appsProtected ? SystemPolicyStore.effectiveProfile(context) : null;
            for (SystemPolicyControl control : HomeFilterPolicy.requiredControls(isDnsOnly(context))) {
                if (!control.supportedOn(Build.VERSION.SDK_INT)) {
                    if (enabled) {
                        return false;
                    }
                    continue;
                }
                boolean requested = enabled || (appsProtected
                        && SystemPolicyEnforcer.requestedFor(control, profile, choices));
                for (SystemPolicyControl.Restriction restriction :
                        control.supportedRestrictions(Build.VERSION.SDK_INT)) {
                    if (restrictions.getBoolean(restriction.key()) != requested) {
                        return false;
                    }
                }
            }
            for (SystemPolicyControl.Restriction restriction :
                    HomeFilterPolicy.profileRestrictions(Build.VERSION.SDK_INT)) {
                if (restrictions.getBoolean(restriction.key()) != enabled) return false;
            }
            return true;
        }

        @Override
        public boolean setProfileRestrictions(boolean enabled) {
            Bundle restrictions = dpm.getUserRestrictions(admin);
            for (SystemPolicyControl.Restriction restriction :
                    HomeFilterPolicy.profileRestrictions(Build.VERSION.SDK_INT)) {
                String key = restriction.key();
                if (restrictions.getBoolean(key) == enabled) continue;
                if (enabled) {
                    dpm.addUserRestriction(admin, key);
                } else {
                    dpm.clearUserRestriction(admin, key);
                }
            }
            return true;
        }
    }
}
