package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import com.example.lockdowndpc.security.DurablePreferences;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * Clears the way for this app's link routing and keeps browsers contained.
 *
 * <p>Android resolves a plain web link through the default-browser role holder
 * ({@code RoleManager.ROLE_BROWSER} from Android 10, the default-browser setting
 * before it). While that holder is visible, Android drops every other catch-all
 * browser from the candidates, the blocked-link page included, so the persistent
 * preferred activity this app registers never applies (emulator evidence: links
 * resolved to the blocked page only once the role holder was hidden). The holder
 * itself cannot be read: {@code RoleManager.getRoleHolders} needs
 * {@code MANAGE_ROLE_HOLDERS}, which no device owner has. What Android actually
 * resolves a link to is the holder, so that is what this class acts on.
 *
 * <p>What may be contained: a package from the built-in browser catalogues, or a
 * package with browser evidence, meaning it is the package a plain web link
 * resolves to, or it declares a {@code CATEGORY_APP_BROWSER} entry point. For a
 * system package, merely having an activity matching every web URL is not
 * enough; for a user-installed one it is, once that package can be launched
 * (Firefox Focus is such a browser and is in no catalogue). Never contained
 * here: the {@link Keep} set (this app, the WebView provider, Chrome while its
 * exemption is in scope, the kiosk target, every filter VPN that may be live,
 * HOME launchers and the other always-available role apps, Settings,
 * application stores, administrator-selected system apps), essential system
 * packages, management packages, exemptable social apps, and user-installed
 * packages the administrator explicitly allowed ({@link Keep#allowed}).
 *
 * <p>Containment is hiding; when Android refuses the hide, the package is
 * suspended instead and that is read back. Each package is recorded durably
 * before it is touched, and a suspension again before it is applied. The record
 * makes this class the single owner of that package's visibility: the package
 * step leaves {@linkplain #owned owned} packages alone, an incomplete inventory
 * never releases one, and pause shows and unsuspends them again. A recorded
 * package that leaves ownership (it is kept or protected now) gets the
 * suspension this class applied lifted again ({@link #releaseSuspensions}).
 */
final class LinkHandlerSweep {
    private static final String TAG = "LinkHandlerSweep";
    static final String PREFS = "link_handlers";
    static final String KEY_HIDDEN = "hidden_packages";
    /** The packages this class suspended because Android refused the hide. */
    static final String KEY_SUSPENDED = "suspended_packages";
    /** Hide-and-retry rounds after a failed verification; bounds a role fallback chain. */
    static final int WINNER_ROUNDS = 3;
    static final String UNVERIFIED = "link-filter-target-unverified";
    /** Named in the failure code when no activity at all resolves the link. */
    static final String NO_WINNER = "none";
    /** A browser this class may contain that is neither hidden nor suspended at the end of a pass. */
    static final String VISIBLE = "link-handler-visible";
    /** A kept package with browser evidence that is neither hidden nor suspended. */
    static final String KEPT_BROWSER = "link-handler-kept-browser";
    /** The protection inventory could not be read, so nothing new was contained by guesswork. */
    static final String INVENTORY_INCOMPLETE = "link-handler-inventory-incomplete";
    static final String INVENTORY_FAILED = "link-handler-inventory";
    /** A suspension this class applied that could not be lifted, or forgotten, after release. */
    static final String RELEASE_UNVERIFIED = "link-handler-release-unverified";

    private LinkHandlerSweep() {}

    /**
     * What is never contained here, settled once per pass by the caller.
     *
     * @param visible           packages another step keeps visible or owns
     * @param browserExempt     kept packages allowed to be a visible browser:
     *                          this app, Chrome while its exemption is in scope.
     *                          Never the kiosk target: a browser there fails closed
     * @param allowed           user-installed packages the administrator
     *                          explicitly allowed; one with browser evidence stays
     *                          visible and, when it wins a link, is named by the
     *                          route check. The catalogues are not affected
     * @param inventoryComplete whether the role-app, launcher and Settings
     *                          inventory was read in full; when it was not, no
     *                          new uncatalogued package is contained and the pass
     *                          fails, while existing containment stays
     */
    record Keep(Set<String> visible, Set<String> browserExempt, Set<String> allowed, boolean inventoryComplete) {
        Keep {
            visible = Collections.unmodifiableSet(new LinkedHashSet<>(visible));
            browserExempt = Collections.unmodifiableSet(new LinkedHashSet<>(browserExempt));
            allowed = Collections.unmodifiableSet(new LinkedHashSet<>(allowed));
        }

        Keep(Set<String> visible, Set<String> browserExempt, boolean inventoryComplete) {
            this(visible, browserExempt, Set.of(), inventoryComplete);
        }

        Keep(Set<String> visible) {
            this(visible, Set.of(), Set.of(), true);
        }

        boolean contains(String packageName) {
            return visible.contains(packageName);
        }
    }

    /** The device seams, faked in tests. */
    interface Gateway {
        /** Packages with an activity that takes every http or https link, unfiltered by the role. */
        Set<String> catchAllHandlers();

        /** Packages with a {@code CATEGORY_APP_BROWSER} main entry point. */
        Set<String> browserApps();

        /** The package a plain link of {@code scheme} resolves to now, or {@code null}. */
        String winner(String scheme);

        boolean isSystem(String packageName);

        /** Whether the package has a MAIN/LAUNCHER entry point a person can open. */
        boolean isLaunchable(String packageName);

        boolean isInstalled(String packageName);

        boolean isHidden(String packageName);

        void hide(String packageName);

        boolean isSuspended(String packageName);

        void suspend(String packageName);

        /** Records the package durably before it is touched. */
        boolean record(String packageName);

        void unsuspend(String packageName);

        /** Records durably, before the suspension is applied, that this class suspends the package. */
        boolean recordSuspended(String packageName);

        Set<String> suspendedRecords();

        /** Forgets a suspension this class lifted again. */
        boolean dropSuspendedRecord(String packageName);
    }

    /** Never contained here, whatever the evidence. */
    static boolean isProtected(String packageName, Keep keep) {
        return packageName == null || packageName.isEmpty() || keep.contains(packageName)
                || LockdownPackages.ESSENTIAL_SYSTEM.contains(packageName)
                || LockdownPackages.isManagementPackage(packageName)
                || BuiltInBlockExemptions.isExemptableSocial(packageName)
                || (keep.allowed().contains(packageName) && !catalogued(packageName));
    }

    private static boolean catalogued(String packageName) {
        return LockdownPackages.ALWAYS_BLOCKED.contains(packageName)
                || LockdownPackages.KNOWN_BROWSER_AND_SOCIAL.contains(packageName);
    }

    /**
     * Whether this class may contain a package not yet recorded.
     *
     * @param browserEvidence what {@code Evidence#isBrowser} decided for it
     */
    static boolean mayContain(String packageName, boolean browserEvidence, Keep keep) {
        if (isProtected(packageName, keep)) {
            return false;
        }
        if (catalogued(packageName)) {
            return true;
        }
        return browserEvidence && keep.inventoryComplete();
    }

    /**
     * The recorded packages this class owns in this pass. A recorded package was
     * eligible when it was contained, so only an explicit keep or protection
     * hands it back to the package step; an incomplete inventory never does.
     */
    static Set<String> owned(Set<String> recorded, Keep keep) {
        Set<String> owned = new LinkedHashSet<>();
        for (String packageName : recorded) {
            if (!isProtected(packageName, keep)) {
                owned.add(packageName);
            }
        }
        return owned;
    }

    /** Contains every eligible browser: owned packages, the winners and browser apps. */
    static void sweep(Gateway gateway, Keep keep, Set<String> owned) {
        Evidence evidence;
        try {
            evidence = Evidence.read(gateway);
        } catch (RuntimeException exception) {
            // The end-of-pass check reads it again and fails the pass if it still cannot.
            Log.w(TAG, "Browser inventory failed: " + exception.getClass().getSimpleName());
            evidence = Evidence.winnersOnly(gateway);
        }
        for (String packageName : owned) {
            contain(gateway, keep, packageName, true, true);
        }
        for (String packageName : evidence.candidates()) {
            contain(gateway, keep, packageName, evidence.isBrowser(gateway, packageName), false);
        }
    }

    /**
     * Lifts the suspension this class applied from every recorded package that
     * left its ownership, because it is kept or protected now (an approved kiosk
     * target, an allowed or administrator-selected app), and reads that back.
     * An owned package keeps its suspension; so does a package whose suspension
     * another step holds in this pass ({@code heldElsewhere}), which lifts it
     * itself. A lifted suspension is forgotten; one that is still in force, or
     * cannot be forgotten, is {@code link-handler-release-unverified:<package>}.
     */
    static void releaseSuspensions(
            Gateway gateway, Keep keep, Predicate<String> heldElsewhere, List<String> errors
    ) {
        Set<String> suspended;
        try {
            suspended = gateway.suspendedRecords();
        } catch (RuntimeException exception) {
            errors.add(RELEASE_UNVERIFIED + ":" + NO_WINNER);
            return;
        }
        for (String packageName : suspended) {
            if (!isProtected(packageName, keep) || heldElsewhere.test(packageName)) {
                continue;
            }
            try {
                if (gateway.isInstalled(packageName) && gateway.isSuspended(packageName)) {
                    gateway.unsuspend(packageName);
                    if (gateway.isSuspended(packageName)) {
                        errors.add(RELEASE_UNVERIFIED + ":" + packageName);
                        continue;
                    }
                    Log.i(TAG, "Lifted the suspension of a released browser: " + packageName);
                }
                if (!gateway.dropSuspendedRecord(packageName)) {
                    errors.add(RELEASE_UNVERIFIED + ":" + packageName);
                }
            } catch (RuntimeException exception) {
                errors.add(RELEASE_UNVERIFIED + ":" + packageName);
            }
        }
    }

    /**
     * Verifies one scheme. Each time verification fails while a package this
     * class may contain still wins, that package is hidden and verification
     * runs again, at most {@link #WINNER_ROUNDS} times. A final failure adds a
     * code naming the package that still wins.
     *
     * @return whether links of {@code scheme} reach the target
     */
    /**
     * {@link #verify}, except while {@code setup.deferHides} holds hides back
     * (Android's setup still running). Then a winner such as Chrome, the default
     * browser, is neither contained nor reported: containing it is exactly the
     * hide being deferred, and the pass at {@code user_setup_complete} verifies
     * the filter. Failing here failed QR enrolment (0.7.3, MQ-F07ACDFF).
     *
     * @return {@code true} when verified or deferred
     */
    static boolean verifyUnlessDeferred(
            Gateway gateway, Keep keep, String scheme, BooleanSupplier resolvesToTarget, boolean deferring,
            List<String> errors
    ) {
        if (deferring) {
            return true;
        }
        return verify(gateway, keep, scheme, resolvesToTarget, errors);
    }

    static boolean verify(
            Gateway gateway, Keep keep, String scheme, BooleanSupplier resolvesToTarget, List<String> errors
    ) {
        if (resolvesToTarget.getAsBoolean()) {
            return true;
        }
        for (int round = 0; round < WINNER_ROUNDS; round++) {
            String winner = winnerOrNull(gateway, scheme);
            if (!contain(gateway, keep, winner, true, false)) {
                break;
            }
            if (resolvesToTarget.getAsBoolean()) {
                return true;
            }
        }
        errors.add(unverifiedCode(scheme, winnerOrNull(gateway, scheme)));
        return false;
    }

    /**
     * The end-of-pass containment check, after every step that changes
     * visibility. Owned packages are contained again, then every package this
     * class may contain must be hidden or suspended
     * ({@code link-handler-visible:<package>}), and every kept package with
     * browser evidence that is not exempt must be too
     * ({@code link-handler-kept-browser:<package>}): keeping a launcher or a role
     * app visible is not proof that it holds no browser.
     */
    static void verifyContained(Gateway gateway, Keep keep, Set<String> owned, List<String> errors) {
        if (!keep.inventoryComplete()) {
            errors.add(INVENTORY_INCOMPLETE);
        }
        for (String packageName : owned) {
            contain(gateway, keep, packageName, true, true);
        }
        Evidence evidence;
        try {
            evidence = Evidence.read(gateway);
        } catch (RuntimeException exception) {
            errors.add(INVENTORY_FAILED + ":" + exception.getClass().getSimpleName());
            evidence = Evidence.winnersOnly(gateway);
        }
        Set<String> candidates = new LinkedHashSet<>(owned);
        candidates.addAll(evidence.candidates());
        for (String packageName : candidates) {
            try {
                boolean eligible = owned.contains(packageName)
                        || mayContain(packageName, evidence.isBrowser(gateway, packageName), keep);
                if (eligible && !contained(gateway, packageName)) {
                    errors.add(VISIBLE + ":" + packageName);
                } else if (!eligible && keep.contains(packageName) && evidence.browserApps.contains(packageName)
                        && !keep.browserExempt().contains(packageName) && !contained(gateway, packageName)) {
                    errors.add(KEPT_BROWSER + ":" + packageName);
                }
            } catch (RuntimeException exception) {
                errors.add(VISIBLE + ":" + packageName);
            }
        }
    }

    /**
     * The end-of-pass route decision. Both schemes must resolve to the same
     * accepted target: the blocked-link page, or Chrome while its exemption
     * shows it (a Chrome routing that fell back to the blocked page is accepted).
     * Earlier route codes of this pass stay: steps after an early failure may
     * have skipped work, so the pass stays failed and the next one verifies.
     *
     * @param chrome Chrome's link activity while its exemption shows it, else {@code null}
     * @return whether the routes are verified
     */
    static boolean settleRoutes(
            ComponentName http, ComponentName https, ComponentName blocked, ComponentName chrome,
            List<String> errors
    ) {
        ComponentName expected = chrome != null && (chrome.equals(http) || chrome.equals(https)) ? chrome : blocked;
        boolean verified = true;
        if (!expected.equals(http)) {
            addOnce(errors, unverifiedCode("http", http == null ? null : http.getPackageName()));
            verified = false;
        }
        if (!expected.equals(https)) {
            addOnce(errors, unverifiedCode("https", https == null ? null : https.getPackageName()));
            verified = false;
        }
        return verified;
    }

    private static void addOnce(List<String> errors, String code) {
        if (!errors.contains(code)) errors.add(code);
    }

    /** {@code link-filter-target-unverified:<scheme>:<winning package or none>}. */
    static String unverifiedCode(String scheme, String winner) {
        return UNVERIFIED + ":" + scheme + ":" + (winner == null || winner.isEmpty() ? NO_WINNER : winner);
    }

    /** Hidden, or suspended because Android refused the hide. */
    private static boolean contained(Gateway gateway, String packageName) {
        return !gateway.isInstalled(packageName) || gateway.isHidden(packageName)
                || gateway.isSuspended(packageName);
    }

    /**
     * Records, hides and reads back; suspends when the hide is refused.
     *
     * @return whether the package was visible and is now hidden
     */
    private static boolean contain(
            Gateway gateway, Keep keep, String packageName, boolean browserEvidence, boolean recorded
    ) {
        try {
            boolean eligible = recorded ? !isProtected(packageName, keep)
                    : mayContain(packageName, browserEvidence, keep);
            if (!eligible || !gateway.isInstalled(packageName) || gateway.isHidden(packageName)) {
                return false;
            }
            if (!gateway.record(packageName)) {
                Log.w(TAG, "Browser not recorded, left untouched: " + packageName);
                return false;
            }
            gateway.hide(packageName);
            if (gateway.isHidden(packageName)) {
                Log.i(TAG, "Hid browser " + packageName);
                return true;
            }
            if (!gateway.isSuspended(packageName)) {
                if (!gateway.recordSuspended(packageName)) {
                    Log.w(TAG, "Suspension not recorded, left unsuspended: " + packageName);
                    return false;
                }
                gateway.suspend(packageName);
            }
            Log.w(TAG, "Hide refused, suspended=" + gateway.isSuspended(packageName) + ": " + packageName);
            return false;
        } catch (RuntimeException exception) {
            Log.w(TAG, "Browser containment failed: " + packageName + " "
                    + exception.getClass().getSimpleName());
            return false;
        }
    }

    private static String winnerOrNull(Gateway gateway, String scheme) {
        try {
            return gateway.winner(scheme);
        } catch (RuntimeException exception) {
            return null;
        }
    }

    /** One reading of the browser evidence on the device. */
    private record Evidence(Set<String> winners, Set<String> browserApps, Set<String> catchAll) {

        /** @throws RuntimeException when the browser inventory cannot be read */
        static Evidence read(Gateway gateway) {
            return new Evidence(winners(gateway), new LinkedHashSet<>(gateway.browserApps()),
                    new LinkedHashSet<>(gateway.catchAllHandlers()));
        }

        static Evidence winnersOnly(Gateway gateway) {
            return new Evidence(winners(gateway), Set.of(), Set.of());
        }

        private static Set<String> winners(Gateway gateway) {
            Set<String> winners = new LinkedHashSet<>();
            for (String scheme : new String[]{"http", "https"}) {
                String winner = winnerOrNull(gateway, scheme);
                if (winner != null) winners.add(winner);
            }
            return winners;
        }

        /**
         * The package a link resolves to, a {@code CATEGORY_APP_BROWSER} entry
         * point, or a user-installed, launchable catch-all handler. A system
         * catch-all handler alone is not a browser (a theme store matches every
         * web URL too). An unreadable answer for a catch-all handler counts as a
         * browser: protected packages are excluded before this matters.
         */
        boolean isBrowser(Gateway gateway, String packageName) {
            if (winners.contains(packageName) || browserApps.contains(packageName)) {
                return true;
            }
            if (!catchAll.contains(packageName)) {
                return false;
            }
            try {
                return !gateway.isSystem(packageName) && gateway.isLaunchable(packageName);
            } catch (RuntimeException unreadable) {
                return true;
            }
        }

        Set<String> candidates() {
            Set<String> all = new LinkedHashSet<>(winners);
            all.addAll(browserApps);
            all.addAll(catchAll);
            return all;
        }
    }

    /**
     * Every HOME launcher: the default one and every other activity that
     * answers CATEGORY_HOME. Hiding one could strand the device.
     *
     * @throws RuntimeException when the inventory cannot be read
     */
    static Set<String> homeHandlers(PackageManager pm) {
        return resolvers(pm, new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME));
    }

    /**
     * Every package that answers {@code ACTION_SETTINGS}, default or not.
     *
     * @throws RuntimeException when the inventory cannot be read
     */
    static Set<String> settingsHandlers(PackageManager pm) {
        return resolvers(pm, new Intent(android.provider.Settings.ACTION_SETTINGS));
    }

    private static Set<String> resolvers(PackageManager pm, Intent intent) {
        Set<String> packages = new LinkedHashSet<>();
        ResolveInfo resolved;
        List<ResolveInfo> all;
        long flags = PackageManager.MATCH_ALL | PackageManager.MATCH_DISABLED_COMPONENTS;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            resolved = pm.resolveActivity(intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
            all = pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(flags));
        } else {
            //noinspection deprecation
            resolved = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            //noinspection deprecation
            all = pm.queryIntentActivities(intent, (int) flags);
        }
        if (all == null) {
            throw new IllegalStateException("Activity inventory unavailable");
        }
        if (resolved != null && resolved.activityInfo != null) {
            packages.add(resolved.activityInfo.packageName);
        }
        for (ResolveInfo info : all) {
            if (info.activityInfo != null) {
                packages.add(info.activityInfo.packageName);
            }
        }
        return packages;
    }

    /** Every package this class has contained, for pause to release again. */
    static synchronized Set<String> recorded(Context context) {
        Set<String> stored = prefs(context).getStringSet(KEY_HIDDEN, null);
        return stored == null ? Set.of() : Set.copyOf(stored);
    }

    static synchronized boolean addRecord(Context context, String packageName) {
        SharedPreferences prefs = prefs(context);
        Set<String> next = new LinkedHashSet<>(recorded(context));
        if (!next.add(packageName)) {
            return true;
        }
        return DurablePreferences.commit(prefs, prefs.edit().putStringSet(KEY_HIDDEN, next), KEY_HIDDEN);
    }

    /** Every package this class suspended and has not lifted again. */
    static synchronized Set<String> suspendedRecords(Context context) {
        Set<String> stored = prefs(context).getStringSet(KEY_SUSPENDED, null);
        return stored == null ? Set.of() : Set.copyOf(stored);
    }

    static synchronized boolean addSuspendedRecord(Context context, String packageName) {
        SharedPreferences prefs = prefs(context);
        Set<String> next = new LinkedHashSet<>(suspendedRecords(context));
        if (!next.add(packageName)) {
            return true;
        }
        return DurablePreferences.commit(prefs, prefs.edit().putStringSet(KEY_SUSPENDED, next), KEY_SUSPENDED);
    }

    /** Forgets a suspension that was lifted again (release, or pause). */
    static synchronized boolean dropSuspendedRecord(Context context, String packageName) {
        SharedPreferences prefs = prefs(context);
        Set<String> next = new LinkedHashSet<>(suspendedRecords(context));
        if (!next.remove(packageName)) {
            return true;
        }
        return DurablePreferences.commit(prefs, prefs.edit().putStringSet(KEY_SUSPENDED, next), KEY_SUSPENDED);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** The device implementation. */
    static final class AndroidGateway implements Gateway {
        private final Context context;
        private final DevicePolicyManager dpm;
        private final ComponentName admin;

        AndroidGateway(Context context, DevicePolicyManager dpm, ComponentName admin) {
            this.context = context;
            this.dpm = dpm;
            this.admin = admin;
        }

        static Intent probe(String scheme) {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(scheme + "://policy-check.invalid"));
            intent.addCategory(Intent.CATEGORY_BROWSABLE);
            return intent;
        }

        @Override
        public Set<String> catchAllHandlers() {
            Set<String> packages = new LinkedHashSet<>();
            // MATCH_ALL turns off the default-browser filtering that hides
            // every other browser behind the role holder.
            for (String scheme : new String[]{"http", "https"}) {
                packages.addAll(query(probe(scheme), PackageManager.MATCH_ALL | PackageManager.MATCH_DEFAULT_ONLY));
            }
            return packages;
        }

        @Override
        public Set<String> browserApps() {
            return query(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_BROWSER),
                    PackageManager.MATCH_ALL);
        }

        private Set<String> query(Intent intent, int flags) {
            PackageManager pm = context.getPackageManager();
            List<ResolveInfo> matches;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                matches = pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(flags));
            } else {
                //noinspection deprecation
                matches = pm.queryIntentActivities(intent, flags);
            }
            Set<String> packages = new LinkedHashSet<>();
            for (ResolveInfo match : matches) {
                if (match.activityInfo != null) {
                    packages.add(match.activityInfo.packageName);
                }
            }
            return packages;
        }

        @Override
        public String winner(String scheme) {
            PackageManager pm = context.getPackageManager();
            ResolveInfo resolved;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                resolved = pm.resolveActivity(probe(scheme),
                        PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
            } else {
                //noinspection deprecation
                resolved = pm.resolveActivity(probe(scheme), PackageManager.MATCH_DEFAULT_ONLY);
            }
            return resolved == null || resolved.activityInfo == null ? null : resolved.activityInfo.packageName;
        }

        private ApplicationInfo info(String packageName) throws PackageManager.NameNotFoundException {
            long flags = PackageManager.MATCH_UNINSTALLED_PACKAGES | PackageManager.MATCH_DISABLED_COMPONENTS;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return context.getPackageManager().getApplicationInfo(
                        packageName, PackageManager.ApplicationInfoFlags.of(flags));
            }
            //noinspection deprecation
            return context.getPackageManager().getApplicationInfo(packageName, (int) flags);
        }

        @Override
        public boolean isSystem(String packageName) {
            try {
                return (info(packageName).flags
                        & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            } catch (PackageManager.NameNotFoundException missing) {
                return false;
            }
        }

        @Override
        public boolean isLaunchable(String packageName) {
            Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                    .setPackage(packageName);
            return !query(launcher, 0).isEmpty();
        }

        @Override
        public boolean isInstalled(String packageName) {
            try {
                return (info(packageName).flags & ApplicationInfo.FLAG_INSTALLED) != 0;
            } catch (PackageManager.NameNotFoundException missing) {
                return false;
            }
        }

        @Override
        public boolean isHidden(String packageName) {
            return dpm.isApplicationHidden(admin, packageName);
        }

        @Override
        public void hide(String packageName) {
            dpm.setApplicationHidden(admin, packageName, true);
        }

        @Override
        public boolean isSuspended(String packageName) {
            try {
                return dpm.isPackageSuspended(admin, packageName);
            } catch (PackageManager.NameNotFoundException missing) {
                return false;
            }
        }

        @Override
        public void suspend(String packageName) {
            dpm.setPackagesSuspended(admin, new String[]{packageName}, true);
        }

        @Override
        public boolean record(String packageName) {
            return addRecord(context, packageName);
        }

        @Override
        public void unsuspend(String packageName) {
            dpm.setPackagesSuspended(admin, new String[]{packageName}, false);
        }

        @Override
        public boolean recordSuspended(String packageName) {
            return addSuspendedRecord(context, packageName);
        }

        @Override
        public Set<String> suspendedRecords() {
            return LinkHandlerSweep.suspendedRecords(context);
        }

        @Override
        public boolean dropSuspendedRecord(String packageName) {
            return LinkHandlerSweep.dropSuspendedRecord(context, packageName);
        }
    }
}
