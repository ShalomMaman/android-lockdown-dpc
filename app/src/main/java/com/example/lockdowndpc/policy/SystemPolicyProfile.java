package com.example.lockdowndpc.policy;

import com.example.lockdowndpc.BuildConfig;

/**
 * Which deployment an installation belongs to, which is what decides whether a
 * control that removes the pilot break-glass path may default to on.
 *
 * <p>0.5.1 pilot devices are reachable over ADB on purpose: the signed
 * self-update drill has not been completed on hardware yet, so debugging is
 * still the documented recovery path. Turning {@code DISALLOW_DEBUGGING_FEATURES}
 * on by default during an update would remove that path from a device that is
 * relying on it, with no administrator action and no way back short of
 * re-provisioning. The profile is the seam that prevents it.
 *
 * <p>Pilot and production builds share the application ID
 * {@value #PRODUCTION_APPLICATION_ID} (it replaced the template ID
 * {@code com.example.lockdowndpc}; see {@code docs/app-id-migration.md}). The ID
 * alone therefore no longer separates them. A device is {@link #PRODUCTION} only
 * when it runs that application ID <em>and</em> was built by the explicit
 * {@code production.init.gradle.kts} path, which alone sets
 * {@code BuildConfig.PRODUCTION_PROFILE}. Every pilot-channel APK keeps the
 * safe default.
 *
 * <p>Everything unrecognised is {@link #PILOT}. A renamed, forked or
 * white-labelled build therefore keeps the safe default rather than silently
 * inheriting production hardening it was never validated for.
 */
public enum SystemPolicyProfile {

    /** Pilot and every unrecognised build. Debugging stays available by default. */
    PILOT,

    /** The separately built and signed production release. Hardened by default. */
    PRODUCTION;

    /**
     * The application ID of every Maakeh build, pilot and production alike.
     * {@code app/build.gradle.kts} and {@code gradle/production-identity.gradle}
     * both set it; if it ever changes, this constant moves with it, and the safe
     * failure mode if it is forgotten is that a production device is treated as
     * a pilot.
     */
    public static final String PRODUCTION_APPLICATION_ID = "il.co.shalommaman.deviceguard";

    /** The profile of this build running as {@code applicationId}. Unknown means pilot. */
    public static SystemPolicyProfile detect(String applicationId) {
        return detect(applicationId, BuildConfig.PRODUCTION_PROFILE);
    }

    /**
     * The profile implied by a running application ID and the build's
     * production switch. Both must agree for {@link #PRODUCTION}.
     */
    public static SystemPolicyProfile detect(String applicationId, boolean productionBuild) {
        return productionBuild && PRODUCTION_APPLICATION_ID.equals(applicationId) ? PRODUCTION : PILOT;
    }

    /**
     * Reconciles the profile recorded on first run with the one detected now,
     * always in favour of the weaker default.
     *
     * <p>A device only becomes {@link #PRODUCTION} when both agree. Any
     * disagreement — a restored backup, a stored value from a different build, a
     * value that failed to parse — resolves to {@link #PILOT}, so the worst case
     * of a confused record is that an administrator has to switch debugging off
     * by hand, never that a device loses its recovery path unannounced.
     */
    public static SystemPolicyProfile safest(SystemPolicyProfile stored, SystemPolicyProfile detected) {
        return stored == PRODUCTION && detected == PRODUCTION ? PRODUCTION : PILOT;
    }
}
