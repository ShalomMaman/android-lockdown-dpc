package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.LockdownPackages;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What an app-tile kiosk suspends so that an opened app cannot reach a browser,
 * a store or a social app inside its own task. Decided purely.
 *
 * <p>Lock task only refuses packages that would start a <em>new</em> task. An
 * activity started without {@code FLAG_ACTIVITY_NEW_TASK}, such as a Custom Tab
 * or a store's detail page opened by an app tile, joins the app tile's locked
 * task whatever its package is. A multi-site kiosk without app tiles never has
 * that problem: only Device Guard's guarded WebView runs in lock task. With app
 * tiles, every browser, store and social app on the device is suspended while
 * the kiosk contains the device, even when managed filtering is paused, and is
 * released only by Device Guard when the kiosk stops needing it.
 *
 * <p>Essential system components (Settings among them) and management
 * packages are never suspended: an app tile that opens Settings reaches the
 * screens that the student kiosk floor's user restrictions already limit.
 */
public final class KioskTileContainment {

    private KioskTileContainment() {}

    /** Packages to suspend now, and previously suspended ones to release. */
    public record Plan(Set<String> suspend, Set<String> release) {
        public Plan {
            suspend = Set.copyOf(suspend);
            release = Set.copyOf(release);
        }
    }

    /** Whether the stored kiosk needs browser containment for its app tiles. */
    public static boolean required(KioskState state, KioskConfig config) {
        return KioskConfigStore.isContainmentState(state)
                && config != null
                && config.mode() == KioskMode.MULTI_SITE
                && !config.apps().isEmpty();
    }

    /**
     * The escape packages among {@code candidates}: browsers, stores and social
     * apps that are installed, minus Device Guard, the app tiles themselves,
     * essential system components and management packages.
     *
     * @param candidates the catalogued browsers, stores and social apps plus
     *                   every installed package with browser evidence
     */
    public static Set<String> targets(
            Collection<String> candidates, String ownPackage, List<String> pinnedPackages) {
        Set<String> targets = new LinkedHashSet<>();
        if (candidates == null) {
            return targets;
        }
        for (String packageName : candidates) {
            if (packageName == null || packageName.isEmpty()
                    || packageName.equals(ownPackage)
                    || pinnedPackages.contains(packageName)) {
                continue;
            }
            LockdownPackages.PackageClass packageClass = LockdownPackages.classify(packageName, Set.of());
            if (packageClass == LockdownPackages.PackageClass.ESSENTIAL_SYSTEM_PACKAGE
                    || packageClass == LockdownPackages.PackageClass.MANAGEMENT) {
                continue;
            }
            targets.add(packageName);
        }
        return targets;
    }

    /**
     * @param required whether containment is needed ({@link #required})
     * @param targets  the escape packages installed now ({@link #targets})
     * @param recorded packages this kiosk suspended earlier and still owns
     */
    public static Plan plan(boolean required, Set<String> targets, Set<String> recorded) {
        Set<String> suspend = required ? new LinkedHashSet<>(targets) : new LinkedHashSet<>();
        Set<String> release = new LinkedHashSet<>(recorded);
        release.removeAll(suspend);
        return new Plan(suspend, release);
    }
}
