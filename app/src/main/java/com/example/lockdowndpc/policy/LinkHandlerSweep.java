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

/**
 * Clears the way for this app's link routing before it is verified.
 *
 * <p>Android resolves a plain web link through the default-browser role holder
 * ({@code RoleManager.ROLE_BROWSER} from Android 10, the default-browser setting
 * before it). While that holder is visible, Android drops every other catch-all
 * browser from the candidates, the blocked-link page included, so the persistent
 * preferred activity this app registers never applies (emulator evidence:
 * links resolved to the blocked page only once the role holder was hidden).
 * The holder itself cannot be read: {@code RoleManager.getRoleHolders} needs
 * {@code MANAGE_ROLE_HOLDERS}, which no device owner has. What Android actually
 * resolves a link to is the holder, so that is what this class acts on, together
 * with every package that takes every http or https link, because Android may
 * hand the role to another browser once its holder is hidden.
 *
 * <p>What may be hidden: a package from the built-in browser catalogues, or a
 * system package that catches every web link (a browser by function, such as an
 * OEM browser missing from the catalogue). Never hidden here: this app, the
 * packages another step owns or keeps visible ({@link Keep}: the WebView
 * provider, Chrome while its exemption is in scope, the kiosk target, the filter
 * VPN, administrator-selected system apps), essential system packages,
 * management packages, exemptable social apps, and non-system packages, whose
 * visibility the administrator's allowlist decides. A package kept visible that
 * still wins resolution fails verification, and the code names it.
 *
 * <p>Each package is recorded durably before it is hidden, so pausing protection
 * shows it again even though hidden packages drop out of PackageManager queries.
 */
final class LinkHandlerSweep {
    private static final String TAG = "LinkHandlerSweep";
    static final String PREFS = "link_handlers";
    static final String KEY_HIDDEN = "hidden_packages";
    /** Hide-and-retry rounds after a failed verification; bounds a role fallback chain. */
    static final int WINNER_ROUNDS = 3;
    static final String UNVERIFIED = "link-filter-target-unverified";
    /** Named in the failure code when no activity at all resolves the link. */
    static final String NO_WINNER = "none";

    private LinkHandlerSweep() {}

    /** Packages that are never hidden here, settled once per pass by the caller. */
    record Keep(Set<String> visible) {
        Keep {
            visible = Collections.unmodifiableSet(new LinkedHashSet<>(visible));
        }

        boolean contains(String packageName) {
            return visible.contains(packageName);
        }
    }

    /** The device seams, faked in tests. */
    interface Gateway {
        /** Packages with an activity that takes every http or https link, unfiltered by the role. */
        Set<String> catchAllHandlers();

        /** The package a plain link of {@code scheme} resolves to now, or {@code null}. */
        String winner(String scheme);

        boolean isSystem(String packageName);

        boolean isHidden(String packageName);

        void hide(String packageName);

        /** Records the package durably before it is hidden. */
        boolean record(String packageName);
    }

    /** Whether this class may hide {@code packageName}. */
    static boolean mayHide(String packageName, boolean system, Keep keep) {
        if (packageName == null || packageName.isEmpty() || keep.contains(packageName)) {
            return false;
        }
        if (LockdownPackages.ESSENTIAL_SYSTEM.contains(packageName)
                || LockdownPackages.isManagementPackage(packageName)
                || BuiltInBlockExemptions.isExemptableSocial(packageName)) {
            return false;
        }
        if (LockdownPackages.ALWAYS_BLOCKED.contains(packageName)
                || LockdownPackages.KNOWN_BROWSER_AND_SOCIAL.contains(packageName)) {
            return true;
        }
        return system;
    }

    /**
     * Hides every catch-all link handler and the current winner of each scheme
     * that {@link #mayHide} allows. A package that cannot be hidden is logged,
     * not reported: if it wins resolution, verification names it.
     */
    static void sweep(Gateway gateway, Keep keep) {
        Set<String> candidates = new LinkedHashSet<>();
        try {
            candidates.addAll(gateway.catchAllHandlers());
        } catch (RuntimeException exception) {
            Log.w(TAG, "Link handler query failed: " + exception.getClass().getSimpleName());
        }
        for (String scheme : new String[]{"http", "https"}) {
            try {
                String winner = gateway.winner(scheme);
                if (winner != null) {
                    candidates.add(winner);
                }
            } catch (RuntimeException exception) {
                Log.w(TAG, "Link resolution unreadable: " + exception.getClass().getSimpleName());
            }
        }
        for (String packageName : candidates) {
            hide(gateway, keep, packageName);
        }
    }

    /**
     * Verifies one scheme. Each time verification fails while a package this
     * class may hide still wins, that package is hidden and verification runs
     * again, at most {@link #WINNER_ROUNDS} times. A final failure adds a code
     * naming the package that still wins.
     *
     * @return whether links of {@code scheme} reach the target
     */
    static boolean verify(
            Gateway gateway, Keep keep, String scheme, BooleanSupplier resolvesToTarget, List<String> errors
    ) {
        if (resolvesToTarget.getAsBoolean()) {
            return true;
        }
        for (int round = 0; round < WINNER_ROUNDS; round++) {
            String winner = winnerOrNull(gateway, scheme);
            if (!hide(gateway, keep, winner)) {
                break;
            }
            if (resolvesToTarget.getAsBoolean()) {
                return true;
            }
        }
        errors.add(unverifiedCode(scheme, winnerOrNull(gateway, scheme)));
        return false;
    }

    /** {@code link-filter-target-unverified:<scheme>:<winning package or none>}. */
    static String unverifiedCode(String scheme, String winner) {
        return UNVERIFIED + ":" + scheme + ":" + (winner == null || winner.isEmpty() ? NO_WINNER : winner);
    }

    /** @return whether the package was visible and is now hidden */
    private static boolean hide(Gateway gateway, Keep keep, String packageName) {
        try {
            if (!mayHide(packageName, gateway.isSystem(packageName), keep) || gateway.isHidden(packageName)) {
                return false;
            }
            if (!gateway.record(packageName)) {
                Log.w(TAG, "Link handler not recorded, left visible: " + packageName);
                return false;
            }
            gateway.hide(packageName);
            if (!gateway.isHidden(packageName)) {
                Log.w(TAG, "Link handler hide not confirmed: " + packageName);
                return false;
            }
            Log.i(TAG, "Hid catch-all link handler " + packageName);
            return true;
        } catch (RuntimeException exception) {
            Log.w(TAG, "Link handler hide failed: " + packageName + " "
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

    /** Every package this class has hidden, for pause to show again. */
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
            PackageManager pm = context.getPackageManager();
            Set<String> packages = new LinkedHashSet<>();
            // MATCH_ALL turns off the default-browser filtering that hides
            // every other browser behind the role holder.
            long flags = PackageManager.MATCH_ALL | PackageManager.MATCH_DEFAULT_ONLY;
            for (String scheme : new String[]{"http", "https"}) {
                List<ResolveInfo> matches;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    matches = pm.queryIntentActivities(probe(scheme), PackageManager.ResolveInfoFlags.of(flags));
                } else {
                    //noinspection deprecation
                    matches = pm.queryIntentActivities(probe(scheme), (int) flags);
                }
                for (ResolveInfo match : matches) {
                    if (match.activityInfo != null) {
                        packages.add(match.activityInfo.packageName);
                    }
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

        @Override
        public boolean isSystem(String packageName) {
            try {
                long flags = PackageManager.MATCH_UNINSTALLED_PACKAGES | PackageManager.MATCH_DISABLED_COMPONENTS;
                ApplicationInfo info;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    info = context.getPackageManager().getApplicationInfo(
                            packageName, PackageManager.ApplicationInfoFlags.of(flags));
                } else {
                    //noinspection deprecation
                    info = context.getPackageManager().getApplicationInfo(packageName, (int) flags);
                }
                return (info.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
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
        public boolean record(String packageName) {
            return addRecord(context, packageName);
        }
    }
}
