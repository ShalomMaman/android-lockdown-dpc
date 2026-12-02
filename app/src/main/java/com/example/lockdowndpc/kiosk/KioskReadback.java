package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Reads the device back against the stored kiosk profile, for every kiosk mode.
 *
 * <p>The full managed-filtering pass is what normally verifies a kiosk change.
 * While managed filtering is paused that pass does not run, so a kiosk change
 * (on a kiosk-only school tablet, every kiosk change) has nothing else to prove
 * it. This check is that proof. It is pure so each mode is covered by unit
 * tests:
 *
 * <ul>
 *   <li>The stored profile still validates. For {@link KioskMode#MULTI_SITE}
 *   that is every tile and every extra origin, through the same
 *   {@link KioskConfigValidator} rule the console and the shell use.</li>
 *   <li>While kiosk contains the device: the lock-task allowlist is exactly
 *   Device Guard, plus the pinned app of an active single-app kiosk or the
 *   app tiles of an active multi-site kiosk (a site kiosk pins no other
 *   package), the kiosk host is enabled and HOME resolves to it.</li>
 *   <li>Otherwise: the allowlist is empty and the host is disabled.</li>
 * </ul>
 */
public final class KioskReadback {

    static final String PREFIX = "kiosk-readback:";

    private KioskReadback() {}

    /** What the device reported. {@code lockTaskPackages} is null when unreadable. */
    public record Observed(
            String[] lockTaskPackages,
            boolean hostEnabled,
            boolean homeIsHost,
            int lockTaskFeatures,
            int expectedFeatures
    ) {
        /** Not checked: below Android 9 there is no feature selector. */
        public static final int FEATURES_UNCHECKED = -1;

        public Observed(String[] lockTaskPackages, boolean hostEnabled, boolean homeIsHost) {
            this(lockTaskPackages, hostEnabled, homeIsHost, FEATURES_UNCHECKED, FEATURES_UNCHECKED);
        }
    }

    /**
     * @param ownPackage   this app's package name
     * @param configValid  whether the stored profile passed {@link KioskConfigValidator}
     * @return the mismatches, empty when the device matches the stored profile
     */
    public static List<String> check(
            KioskState state,
            KioskConfig config,
            boolean configValid,
            String ownPackage,
            Observed observed
    ) {
        return check(state, config, configValid, ownPackage, observed, false);
    }

    /**
     * @param tilesClosed whether school hours close the app tiles now
     *                    ({@link KioskSchoolHours#tilesClosed}); lock task then
     *                    expects only Device Guard, and a listed tile is an extra
     */
    public static List<String> check(
            KioskState state,
            KioskConfig config,
            boolean configValid,
            String ownPackage,
            Observed observed,
            boolean tilesClosed
    ) {
        List<String> errors = new ArrayList<>();
        KioskState stored = state == null ? KioskState.OFF : state;
        KioskConfig profile = config == null ? KioskConfig.OFF : config;
        if ((stored == KioskState.ARMED || stored == KioskState.ACTIVE) && !configValid) {
            errors.add(PREFIX + "config-invalid");
        }
        if (observed == null || observed.lockTaskPackages() == null) {
            errors.add(PREFIX + "lock-task-unreadable");
            return errors;
        }
        Set<String> actual = new LinkedHashSet<>(Arrays.asList(observed.lockTaskPackages()));
        if (KioskConfigStore.isContainmentState(stored)) {
            Set<String> expected = new LinkedHashSet<>();
            expected.add(ownPackage);
            if (stored == KioskState.ACTIVE) {
                // The pinned app, or the app tiles of a multi-site kiosk (none
                // while school hours close them).
                expected.addAll(KioskSchoolHours.permittedTiles(profile.pinnedPackages(),
                        tilesClosed && profile.mode() == KioskMode.MULTI_SITE));
            }
            for (String packageName : expected) {
                if (!actual.contains(packageName)) {
                    errors.add(PREFIX + "lock-task-missing:" + packageName);
                }
            }
            for (String packageName : actual) {
                // A FAULT kiosk may still list a pinned app or app tile that was
                // refused after it was pinned; that is the platform catching up,
                // not a widening.
                boolean staleTarget = stored == KioskState.FAULT
                        && profile.pinnedPackages().contains(packageName);
                if (!expected.contains(packageName) && !staleTarget) {
                    errors.add(PREFIX + "lock-task-extra:" + packageName);
                }
            }
            if (!observed.hostEnabled()) {
                errors.add(PREFIX + "host-disabled");
            }
            if (!observed.homeIsHost()) {
                errors.add(PREFIX + "home-not-host");
            }
            int wantedFeatures = observed.expectedFeatures();
            if (wantedFeatures != Observed.FEATURES_UNCHECKED && observed.lockTaskFeatures() != wantedFeatures
                    // HOME is dropped when the platform refuses it; that is reported
                    // by the pass itself and never widens anything.
                    && observed.lockTaskFeatures()
                        != (wantedFeatures & ~android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_HOME)) {
                errors.add(PREFIX + "lock-task-features:" + observed.lockTaskFeatures() + "!=" + wantedFeatures);
            }
        } else {
            if (!actual.isEmpty()) {
                errors.add(PREFIX + "lock-task-not-released");
            }
            if (observed.hostEnabled()) {
                errors.add(PREFIX + "host-still-enabled");
            }
        }
        return errors;
    }
}
