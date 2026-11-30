package com.example.lockdowndpc.policy;

import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The floor the student kiosk raises under the system policy controls.
 *
 * <p>A tablet handed to students in a contained kiosk must not be resettable or
 * bootable around the DPC from the device itself. While kiosk containment is
 * required ({@code KioskConfigStore.requiresContainment}, so a faulted kiosk counts
 * too), {@link SystemPolicyControl#FACTORY_RESET} and
 * {@link SystemPolicyControl#SAFE_BOOT} are on regardless of the stored choice,
 * exactly as the home filter raises its own required controls. No
 * {@code MaintenanceCapability} relaxes either control, so a maintenance window
 * cannot open them either.
 *
 * <p>The settings reset is closed by these controls. A reset from recovery mode is
 * not; Android does not let a device owner block it. What makes that reset useless
 * to a student is factory reset protection with the owner's accounts
 * ({@link FactoryResetProtection}).
 *
 * <h2>Debugging</h2>
 *
 * <p>{@link SystemPolicyControl#DEVELOPER_OPTIONS_AND_ADB} joins the floor only when
 * {@link #ADB_LOCK_AFTER_DRILL} is {@code true}. It stays {@code false} until the
 * signed self-update drill has passed on the tablet's firmware family (design
 * blocker 7, {@code docs/remote-management.md} section 13). Wireless ADB is today's
 * only out-of-band path to the pilot tablets, and the drill is what proves that the
 * signed update channel can replace it. Turning it on is a reviewed one-line change
 * in a release that cites the recorded drill in {@code docs/hardware-validation.md}.
 * {@code StudentKioskHardeningTest} pins the value so the change cannot happen
 * silently.
 *
 * <p>Even with the flag on, the floor goes into the base choices that
 * {@code MaintenancePlan} relaxes. So the {@code ADB_DEBUGGING} maintenance window
 * (PIN, bounded, audited, closed on reboot) stays the only way to reopen debugging.
 */
public final class StudentKioskHardening {

    /**
     * Whether the student kiosk also locks developer options and ADB. Blocker 7:
     * keep this {@code false} until the self-update drill is recorded.
     */
    public static final boolean ADB_LOCK_AFTER_DRILL = false;

    /** Held on in the kiosk, and no maintenance window can open them. */
    public static final Set<SystemPolicyControl> NEVER_RELAXABLE = Collections.unmodifiableSet(
            EnumSet.of(SystemPolicyControl.FACTORY_RESET, SystemPolicyControl.SAFE_BOOT));

    /**
     * Wi-Fi settings ({@code no_config_wifi}) are held on in the kiosk only. On
     * other profiles the control stays opt-in. The {@code WIFI_SETTINGS} maintenance
     * window lets an administrator change networks, for example after the school
     * changes its password.
     */
    private static final Set<SystemPolicyControl> ALWAYS = Collections.unmodifiableSet(
            EnumSet.of(SystemPolicyControl.FACTORY_RESET, SystemPolicyControl.SAFE_BOOT,
                    SystemPolicyControl.WIFI_CONFIGURATION));

    private StudentKioskHardening() {}

    /** The controls the kiosk floor raises in this build. */
    public static Set<SystemPolicyControl> requiredControls() {
        return requiredControls(ADB_LOCK_AFTER_DRILL);
    }

    static Set<SystemPolicyControl> requiredControls(boolean adbLock) {
        if (!adbLock) {
            return ALWAYS;
        }
        EnumSet<SystemPolicyControl> controls = EnumSet.copyOf(ALWAYS);
        controls.add(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB);
        return Collections.unmodifiableSet(controls);
    }

    /** Whether {@code control} is held on by the kiosk floor right now. */
    public static boolean locksControl(SystemPolicyControl control, boolean kioskContained) {
        return kioskContained && requiredControls().contains(control);
    }

    /** {@code base} raised by the kiosk floor when containment is required. */
    public static Map<SystemPolicyControl, Boolean> choicesFor(
            Map<SystemPolicyControl, Boolean> base, boolean kioskContained) {
        return choicesFor(base, kioskContained, ADB_LOCK_AFTER_DRILL);
    }

    static Map<SystemPolicyControl, Boolean> choicesFor(
            Map<SystemPolicyControl, Boolean> base, boolean kioskContained, boolean adbLock) {
        if (!kioskContained) {
            return base;
        }
        Map<SystemPolicyControl, Boolean> choices = new LinkedHashMap<>(base);
        for (SystemPolicyControl control : requiredControls(adbLock)) {
            choices.put(control, true);
        }
        return choices;
    }
}
