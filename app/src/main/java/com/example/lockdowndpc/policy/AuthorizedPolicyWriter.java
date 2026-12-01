package com.example.lockdowndpc.policy;

import android.content.Context;

import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/** Entry points for administrator-controlled policy preference writes. */
public final class AuthorizedPolicyWriter {
    private AuthorizedPolicyWriter() {}

    public static boolean setProtectionMode(Context context, AdminAuthority authority,
                                            AllowedAppsStore.ProtectionMode mode) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && AllowedAppsStore.setProtectionMode(context, mode);
    }

    public static boolean setAllowedPackages(Context context, AdminAuthority authority,
                                             Set<String> packages, Set<String> managed,
                                             Set<String> systemSelection) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && AllowedAppsStore.setAllowedPackages(context, packages, managed, systemSelection);
    }

    public static boolean recordSystemRiskAcceptance(Context context, AdminAuthority authority,
                                                      SystemAppRiskAcceptance acceptance) {
        return AdminAuthority.permitsLocal(context, authority)
                && AllowedAppsStore.recordSystemRiskAcceptance(context, acceptance);
    }

    public static boolean setManagementCertificatePins(Context context, AdminAuthority authority,
                                                       String packageName, Set<String> digests) {
        return AdminAuthority.permitsLocal(context, authority)
                && AllowedAppsStore.setManagementCertificatePins(context, packageName, digests);
    }

    public static boolean setSystemControl(Context context, AdminAuthority authority,
                                           SystemPolicyControl control, boolean requested) {
        return AdminAuthority.permitsLocal(context, authority)
                && SystemPolicyStore.setRequested(context, control, requested);
    }

    public static boolean setPlayCompatibility(Context context, AdminAuthority authority,
                                                boolean enabled) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && PlayStoreCompatibilityStore.setEnabled(context, enabled);
    }

    /**
     * The app section of a local policy document, all or nothing: protection
     * mode, the selection for that mode and, when given, Play compatibility.
     * Both stores are snapshotted first and put back when any write fails.
     */
    public static synchronized boolean setAppSection(Context context, AdminAuthority authority,
                                                     AllowedAppsStore.ProtectionMode mode, Set<String> selection,
                                                     Boolean playCompatibility) {
        if (!AdminAuthority.permitsLocalOrShell(context, authority)) {
            return false;
        }
        Map<String, ?> apps = AllowedAppsStore.snapshot(context);
        boolean play = PlayStoreCompatibilityStore.isEnabled(context);
        Set<String> managed = new java.util.HashSet<>(AllowedAppsStore.getManagedPackages(context));
        for (String packageName : selection) {
            // Third-party only, like the console's managedPackagesToPersist: a system
            // or OEM package becomes managed only through the signer-pinned path.
            if (!LocalPolicyDocument.isSystemPackage(context, packageName)) {
                managed.add(packageName);
            }
        }
        boolean saved = AllowedAppsStore.setProtectionMode(context, mode)
                && AllowedAppsStore.setAllowedPackages(context, selection, managed,
                        AllowedAppsStore.getAdminSelectedSystemPackages(context))
                && (playCompatibility == null || PlayStoreCompatibilityStore.setEnabled(context, playCompatibility));
        if (!saved) {
            AllowedAppsStore.restore(context, apps);
            if (PlayStoreCompatibilityStore.isEnabled(context) != play) {
                PlayStoreCompatibilityStore.setEnabled(context, play);
            }
        }
        return saved;
    }

    /**
     * Sets, or with an empty list clears, the owner's factory reset protection
     * accounts, confirmed. Local administrator only. Callers must first have shown
     * the administrator every ID and had them accept it (the console's confirmation
     * screen, or the shell's echo). Not part of the v1 fleet policy: accounts and
     * ownership stay outside the remote pilot ({@code ConsoleParity}).
     */
    public static boolean setFactoryResetProtectionAccounts(Context context, AdminAuthority authority,
                                                            java.util.List<String> accounts) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && FactoryResetProtectionStore.setAccounts(context, accounts, true);
    }

    /**
     * Confirms accounts that arrived unconfirmed (from the QR payload). {@code expected}
     * must equal the stored list exactly. Local administrator only.
     */
    public static boolean confirmFactoryResetProtectionAccounts(Context context, AdminAuthority authority,
                                                                java.util.List<String> expected) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && FactoryResetProtectionStore.confirmAccounts(context, expected);
    }

    /**
     * Turns the light family filter on or off, or changes its resolver. A console
     * session or a PIN-proven shell call. Refused while the home filter is on,
     * which owns DNS and Chrome. Not part of the v1 fleet policy.
     */
    public static boolean setFamilyFilter(Context context, AdminAuthority authority,
                                          FamilyFilter.Settings settings) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && !(settings.enabled() && HomeFilterController.isEnabled(context)
                        && !HomeFilterController.isDnsOnly(context))
                // LIGHT hides nothing; without the filter it would be no protection at all.
                && !(!settings.enabled() && LightProfileStore.isEnabled(context))
                && FamilyFilterStore.write(context, settings);
    }

    /**
     * The light filter's route to the Mac: a DNS-only home filter (Tailscale lockdown
     * VPN, tailnet DNS forced on). A console session or a PIN-proven shell call. Only
     * creates the route or re-asserts the same one; anything else is the console's.
     */
    public static boolean setDnsOnlyHomeFilter(Context context, AdminAuthority authority,
                                               HomeFilterPolicy.Config route) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && FamilyFilterStore.installDnsOnlyRoute(context, route);
    }

    /**
     * Turns the LIGHT protection profile on or off: no app hiding, only the family
     * filter and its floor. A console session or a PIN-proven shell call.
     */
    public static boolean setLightProfile(Context context, AdminAuthority authority, boolean light) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && (!light || FamilyFilterStore.isEnabled(context))
                && LightProfileStore.write(context, light);
    }

    /**
     * Sets the daily OS update install window. Local administrator only. The
     * system update policy is design section 14.8 (Later) for fleet policies.
     */
    public static boolean setSystemUpdateWindow(Context context, AdminAuthority authority,
                                                SystemUpdateWindow.Window window) {
        return AdminAuthority.permitsLocal(context, authority)
                && SystemUpdateWindowStore.setWindow(context, window);
    }

    /**
     * Names this tablet (a label; {@code ""} clears it). The console behind the
     * administrator PIN, or a PIN-proven shell {@code apply-policy}.
     *
     * @throws IllegalArgumentException for a name {@link com.example.lockdowndpc.classroom.DeviceName} refuses
     */
    public static boolean setDeviceName(Context context, AdminAuthority authority, String name) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && ClassroomStore.setDeviceName(context, name);
    }

    /**
     * When the kiosk forgets the last student: the "End lesson" button, the
     * nightly clear, both or neither. Re-arms the nightly alarm.
     */
    public static boolean setSessionReset(Context context, AdminAuthority authority,
                                          com.example.lockdowndpc.classroom.SessionReset reset) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && ClassroomStore.setSessionReset(context, reset);
    }

    /** When the kiosk is open to students; outside these hours it rests. */
    public static boolean setSchoolHours(Context context, AdminAuthority authority,
                                         com.example.lockdowndpc.classroom.SchoolHours hours) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && ClassroomStore.setSchoolHours(context, hours);
    }

    /**
     * Opens the kiosk outside school hours until {@code untilMillis} (wall
     * clock), or with 0 ends such an opening. The administrator PIN at the
     * tablet only: an opening is for the person standing in front of it.
     */
    public static boolean openOutsideSchoolHours(Context context, AdminAuthority authority, long untilMillis) {
        return AdminAuthority.permitsLocal(context, authority)
                && ClassroomStore.setOverrideUntil(context, Math.max(0L, untilMillis));
    }

    /**
     * The staged-update ring: pilot installs a verified update at once, general
     * waits until it has been published for the delay. Never touches verification.
     */
    public static boolean setUpdateRollout(Context context, AdminAuthority authority,
                                           com.example.lockdowndpc.classroom.UpdateRollout rollout) {
        return AdminAuthority.permitsLocalOrShell(context, authority)
                && ClassroomStore.setUpdateRollout(context, rollout);
    }

    static boolean setSchedule(Context context, AdminAuthority authority, ScheduleSettings settings) {
        if (ManagementModeStore.read(context) != ManagementMode.LOCAL_PIN) {
            return false;
        }
        // Tightening remains available from the locked local console.
        return (AdminAuthority.permitsLocal(context, authority)
                || ScheduleSettings.classify(ScheduleStore.read(context), settings)
                    != SchedulePolicy.Change.LOOSEN)
                && ScheduleStore.write(context, settings);
    }

    static boolean setBuiltInExemptions(Context context, AdminAuthority authority,
                                        BuiltInBlockExemptions.Settings settings) {
        if (ManagementModeStore.read(context) != ManagementMode.LOCAL_PIN) {
            return false;
        }
        BuiltInBlockExemptions.Record current = BuiltInBlockExemptionsStore.record(context);
        return (AdminAuthority.permitsLocal(context, authority)
                || (!current.unreadable() && !BuiltInBlockExemptionsStore.untrusted(context)
                    && !current.enforced().loosensTo(settings)))
                && BuiltInBlockExemptionsStore.write(context, settings);
    }

    static boolean recordScheduleOwnership(Context context, AdminAuthority authority, Set<String> owned) {
        return AdminAuthority.PolicyPass.permits(context, authority) && ScheduleStore.saveOwned(context, owned);
    }

    static boolean rememberManagedPackage(
            Context context, AdminAuthority authority, String packageName, String label
    ) {
        return AdminAuthority.PolicyPass.permits(context, authority)
                && AllowedAppsStore.rememberManagedPackage(context, packageName, label);
    }

    /** Commits a validated local change through the kiosk package's private store. */
    public static boolean commitKioskChange(Context context, AdminAuthority authority,
                                            BooleanSupplier commit) {
        return AdminAuthority.permitsKiosk(context, authority) && commit.getAsBoolean();
    }

    static boolean setHomeFilter(Context context, AdminAuthority authority,
                                 HomeFilterPolicy.Settings settings) {
        if (!AdminAuthority.permitsLocal(context, authority)) {
            return false;
        }
        HomeFilterStore.write(context, settings);
        return true;
    }

    static boolean projectSelection(Context context, AdminAuthority authority,
                                    AllowedAppsStore.ProtectionMode mode, Set<String> packages) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && AllowedAppsStore.projectSelection(context, mode, packages);
    }

    static boolean projectSystemSelection(Context context, AdminAuthority authority, Set<String> packages) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && AllowedAppsStore.projectSystemSelection(context, packages);
    }

    static boolean projectSystemAcceptance(Context context, AdminAuthority authority,
                                           SystemAppRiskAcceptance acceptance) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && AllowedAppsStore.recordSystemRiskAcceptance(context, acceptance);
    }

    static boolean projectPlayCompatibility(Context context, AdminAuthority authority, boolean enabled) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && PlayStoreCompatibilityStore.projectRemote(context, enabled);
    }

    static boolean projectControls(Context context, AdminAuthority authority, Map<String, Boolean> choices) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && SystemPolicyStore.projectControls(context, choices);
    }

    static boolean projectManagementPins(Context context, AdminAuthority authority, Map<String, Set<String>> pins) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && AllowedAppsStore.projectManagementPins(context, pins);
    }

    static boolean projectFilter(Context context, AdminAuthority authority, HomeFilterPolicy.Settings settings) {
        return AdminAuthority.CommittedPolicy.permits(context, authority)
                && HomeFilterStore.projectRemote(context, settings);
    }

    public static boolean commitRemoteKioskChange(Context context, AdminAuthority authority,
                                                  BooleanSupplier commit) {
        return AdminAuthority.CommittedPolicy.permits(context, authority) && commit.getAsBoolean();
    }

    static boolean finishRemoteFilterReadback(Context context) {
        return HomeFilterStore.finishRemote(context);
    }

    /** A policy pass can only settle an existing filter request against its read-back. */
    static HomeFilterPolicy.Settings finishHomeFilterReadback(
            Context context, HomeFilterPolicy.Settings stored, HomeFilterPolicy.Report report) {
        HomeFilterPolicy.Settings remaining = stored.afterReadback(report);
        if (!remaining.equals(stored) && ManagementModeStore.read(context).usesLocalPolicy()) {
            HomeFilterStore.write(context, remaining);
        }
        return remaining;
    }
}
