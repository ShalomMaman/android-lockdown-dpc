package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.policy.BuiltInBlockExemptions;
import com.example.lockdowndpc.policy.LockdownPackages;
import com.example.lockdowndpc.security.AppLabelSanitizer;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Which installed applications an administrator may pin as a single-app kiosk
 * target, decided purely.
 *
 * <p>One source of truth on purpose. The console picker filters with
 * {@link #selectable(List)} and {@link KioskController#resolveTarget} feeds the
 * same rule into {@link KioskConfigValidator}, so an entry that never appears in
 * the picker is also rejected when it arrives from stored configuration, a stale
 * preference or a future caller.
 *
 * <p>The exclusions are not cosmetic. Pinning a file manager, a documents
 * picker or the setup wizard as "the one allowed app" hands the student the
 * exact escape surface kiosk hides everywhere else, and pinning an essential
 * system component or the management transport takes the device somewhere the
 * console cannot repair. A browser is refused for the same reason: lock task
 * contains the application, not the web, so a browser as "the one allowed app"
 * is an unfiltered browser.
 */
public final class KioskAppCatalog {

    private KioskAppCatalog() {}

    /**
     * What the device reports about one candidate, before any kiosk rule applies.
     *
     * @param packageName       candidate package
     * @param label             user-visible label, or the package name when unknown
     * @param installed         present with {@code FLAG_INSTALLED} for this user
     * @param enabled           application component state is enabled
     * @param launchable        resolves a MAIN/LAUNCHER entry point, including
     *                          while Maakeh currently hides the package
     * @param deviceGuardItself the DPC's own package
     * @param browser           has browser evidence on the device: a
     *                          {@code CATEGORY_APP_BROWSER} entry point or an
     *                          activity that takes every http or https link
     *                          ({@link KioskController#hasBrowserEvidence})
     */
    public record Candidate(
            String packageName,
            String label,
            boolean installed,
            boolean enabled,
            boolean launchable,
            boolean deviceGuardItself,
            boolean browser
    ) {
        public Candidate {
            packageName = packageName == null ? "" : packageName.trim();
            label = AppLabelSanitizer.sanitize(label);
            label = label == null || label.isBlank() ? packageName : label;
        }
    }

    /**
     * Packages that must never become a kiosk target, whatever the device says
     * about them.
     *
     * <p>Classified with an empty administrator-selected set on purpose: an
     * operator opting a system app into ordinary allow/block management must not
     * thereby make an escape surface eligible as the pinned kiosk application.
     */
    public static boolean isProtectedFromKiosk(String packageName) {
        return isProtectedFromKiosk(packageName, Set.of());
    }

    /**
     * The same rule, with the social and messaging applications an
     * administrator exempted and whose pinned signer verified now. Any other
     * package from {@link BuiltInBlockExemptions#EXEMPTABLE_SOCIAL} is built-in
     * blocked, and kiosk is not a way around that block.
     *
     * @param verifiedSocialExemptions exempted social packages whose signer matched
     */
    public static boolean isProtectedFromKiosk(String packageName, Set<String> verifiedSocialExemptions) {
        if (packageName == null || packageName.isEmpty()) {
            return true;
        }
        if (LockdownPackages.ALWAYS_BLOCKED.contains(packageName)) {
            return true;
        }
        // A catalogued browser, whatever the device reports about it now.
        if (LockdownPackages.KNOWN_BROWSER_AND_SOCIAL.contains(packageName)
                && !BuiltInBlockExemptions.isExemptableSocial(packageName)) {
            return true;
        }
        if (BuiltInBlockExemptions.isExemptableSocial(packageName)
                && (verifiedSocialExemptions == null || !verifiedSocialExemptions.contains(packageName))) {
            return true;
        }
        LockdownPackages.PackageClass packageClass =
                LockdownPackages.classify(packageName, Set.of());
        return packageClass == LockdownPackages.PackageClass.ESSENTIAL_SYSTEM_PACKAGE
                || packageClass == LockdownPackages.PackageClass.MANAGEMENT
                || packageClass == LockdownPackages.PackageClass.KIOSK_ESCAPE_SURFACE;
    }

    /** Whether {@code candidate} may be offered to, and chosen by, an administrator. */
    public static boolean isSelectable(Candidate candidate) {
        return isSelectable(candidate, Set.of());
    }

    public static boolean isSelectable(Candidate candidate, Set<String> verifiedSocialExemptions) {
        return candidate != null
                && !candidate.packageName().isEmpty()
                && !candidate.deviceGuardItself()
                && candidate.installed()
                && candidate.enabled()
                && candidate.launchable()
                && !candidate.browser()
                && !isProtectedFromKiosk(candidate.packageName(), verifiedSocialExemptions);
    }

    /**
     * The eligible subset, de-duplicated by package and ordered the way an
     * operator reads it: by label, case-insensitively, with the package name as
     * the tie-breaker so the order is stable between two identically labelled
     * applications.
     */
    public static List<Candidate> selectable(List<Candidate> candidates) {
        return selectable(candidates, Set.of());
    }

    public static List<Candidate> selectable(
            List<Candidate> candidates,
            Set<String> verifiedSocialExemptions
    ) {
        if (candidates == null) {
            return List.of();
        }
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        ArrayList<Candidate> eligible = new ArrayList<>();
        for (Candidate candidate : candidates) {
            if (isSelectable(candidate, verifiedSocialExemptions)
                    && seen.add(candidate.packageName())) {
                eligible.add(candidate);
            }
        }
        eligible.sort(Comparator
                .comparing((Candidate candidate) -> candidate.label().toLowerCase(Locale.ROOT))
                .thenComparing(Candidate::packageName));
        return List.copyOf(eligible);
    }
}
