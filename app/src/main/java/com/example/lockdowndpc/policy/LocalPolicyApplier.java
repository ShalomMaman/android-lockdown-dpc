package com.example.lockdowndpc.policy;

import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskConfigValidator;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskPresentation;
import com.example.lockdowndpc.kiosk.KioskStateMachine;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Applies a validated {@link LocalPolicyDocument.Plan}: the one pipeline behind
 * the shell bridge's {@code apply-policy} and its kiosk shortcuts, and the one a
 * server path is meant to reuse.
 *
 * <p>Every section was validated before this runs. Each change then goes
 * through the console's own entry points ({@link AuthorizedPolicyWriter},
 * {@link KioskController}) with the caller's authority, so the state machine,
 * the writers' authority checks and the audit log are the console's. Sections
 * apply in a fixed order: a pause, the classroom switches, the profile and family
 * filter, the other console settings ({@link LocalPolicySettings}), apps, kiosk
 * profile, kiosk presentation, lock state, and last protection on.
 * A step that is refused stops the steps after it. A section the plan does
 * not carry is left as it is; an unchanged value is not written again, so
 * re-applying the exported document changes nothing.
 */
public final class LocalPolicyApplier {
    /** How long one step waits for the serialized policy pass to verify it. */
    public static final long POLICY_PASS_TIMEOUT_SECONDS = 30;

    private LocalPolicyApplier() {}

    /** The device side, replaced in tests. */
    public interface Device {
        KioskConfigStore.Settings readKiosk();

        KioskPresentation readPresentation();

        /**
         * Stores a profile together with its presentation. With {@code keepLocked}
         * a locked kiosk is changed in place and stays locked.
         */
        KioskController.Result configure(KioskConfig config, KioskPresentation presentation, boolean keepLocked,
                                         AdminAuthority authority, Consumer<Boolean> done);

        KioskController.Result present(KioskPresentation presentation, AdminAuthority authority,
                                       Consumer<Boolean> done);

        KioskController.Result clear(AdminAuthority authority, Consumer<Boolean> done);

        KioskController.Result enter(AdminAuthority authority, Consumer<Boolean> done);

        KioskController.Result exit(AdminAuthority authority, Consumer<Boolean> done);

        /** Brings the kiosk host forward after a lock. */
        default void startHost() {}

        /** Saves the app section; null on success, else an error code. */
        default String saveApps(LocalPolicyDocument.AppsPlan apps, AdminAuthority authority) {
            return "apps:unsupported";
        }

        /** Saves the profile (LIGHT or standard); null on success, else an error code. */
        default String saveProfile(boolean light, AdminAuthority authority) {
            return "profile:unsupported";
        }

        /** Saves the filter section; null on success, else an error code. */
        default String saveFilter(LocalPolicyDocument.FilterPlan filter, AdminAuthority authority) {
            return "filter:unsupported";
        }

        /** Turns protection on (a pass the device verifies) or pauses it; null on success, else an error code. */
        default String setProtection(boolean on, AdminAuthority authority) {
            return "protection:unsupported";
        }

        /** Runs the console's home filter change; null on success, else an error code. */
        default String saveHomeFilter(LocalPolicySettings.HomeFilterPlan plan, AdminAuthority authority) {
            return "homeFilter:unsupported";
        }

        /** Saves the changed system controls (the Wi-Fi lock among them). */
        default String saveControls(java.util.Map<SystemPolicyControl, Boolean> controls, AdminAuthority authority) {
            return "systemControls:unsupported";
        }

        /** Saves the changed certificate pins, per management package. */
        default String savePins(java.util.Map<String, java.util.Set<String>> pins, AdminAuthority authority) {
            return "managementPins:unsupported";
        }

        default String saveUpdateWindow(SystemUpdateWindow.Window window, AdminAuthority authority) {
            return "systemUpdateWindow:unsupported";
        }

        /** Saves the owner's FRP accounts, confirmed: the document is what the owner reviewed. */
        default String saveFrpAccounts(List<String> accounts, AdminAuthority authority) {
            return "frp:unsupported";
        }

        /** Both night and work hours on, or both off: the console's single switch. */
        default String saveSchedule(boolean enabled, AdminAuthority authority) {
            return "schedule:unsupported";
        }

        default String saveExemptions(BuiltInBlockExemptions.Settings exemptions, AdminAuthority authority) {
            return "builtInExemptions:unsupported";
        }

        /** The console language: "system", "he" or "en". */
        default String saveLocale(String locale, AdminAuthority authority) {
            return "locale:unsupported";
        }

        /** The owner's setup.deferHides switch; null on success, else an error code. */
        default String saveSetupDeferHides(boolean defer, AdminAuthority authority) {
            return "setup:unsupported";
        }

        /** Saves and removes the Device Owner's Wi-Fi networks; null on success, else an error code. */
        default String saveWifi(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi, AdminAuthority authority) {
            return "wifi:unsupported";
        }

        /**
         * Warnings the last package pass left in force that the owner should see in
         * the apply result, never a failure: today {@code apps:kept-network-owner}
         * (a setup or provisioning package kept visible so a saved Wi-Fi network it
         * may own is not deleted, {@code SetupNetworkGuard}). Empty by default.
         */
        default List<String> passWarnings() {
            return List.of();
        }

        /**
         * {@link #saveWifi} with every code of the pass, errors and warnings
         * ({@code WifiNetworks.isWarning}); empty on success. By default the one code
         * {@link #saveWifi} returns.
         */
        default List<String> saveWifiCodes(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi,
                                           AdminAuthority authority) {
            String code = saveWifi(wifi, authority);
            return code == null ? List.of() : List.of(code);
        }

        /**
         * Saves the classroom switches that differ from the stored ones. Returns
         * the names of the switches it changed, or throws
         * {@link IllegalStateException} with an error code when a write was refused.
         */
        default List<String> saveClassroom(LocalPolicyDocument.ClassroomPlan classroom, AdminAuthority authority) {
            throw new IllegalStateException("classroom:unsupported");
        }

        /** Starts a verified pass for the app section; false when protection is paused. */
        default boolean reconcileApps(Consumer<Boolean> done) {
            return false;
        }

        /** Waits for a pass; null on timeout. */
        default Boolean await(Waiter waiter) {
            try {
                return waiter.latch.await(POLICY_PASS_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        ? waiter.verified.get() : null;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
    }

    /** Receives the policy-pass verdict a request reports once. */
    public static final class Waiter implements Consumer<Boolean> {
        public final CountDownLatch latch = new CountDownLatch(1);
        public final AtomicBoolean verified = new AtomicBoolean(false);

        @Override
        public void accept(Boolean value) {
            verified.set(Boolean.TRUE.equals(value));
            latch.countDown();
        }
    }

    /**
     * What happened. {@code code} is the first refusal, or {@code unverified} /
     * {@code policy-pass-timeout} when every step was recorded but the device
     * did not confirm one, or {@code applied} / {@code unchanged}.
     */
    public record Outcome(boolean ok, String code, List<String> steps, List<String> errors, Boolean verified) {
        public Outcome {
            steps = List.copyOf(steps);
            errors = List.copyOf(errors);
        }
    }

    /** Normalizes a kiosk profile the way {@link KioskController} stores it, or reports why not. */
    public static KioskConfig normalize(KioskConfig config, List<String> errors) {
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(config, null);
        if (config.mode() == KioskMode.SINGLE_APP) {
            return config;
        }
        if (!validation.valid()) {
            errors.addAll(validation.errors());
            return null;
        }
        return switch (config.mode()) {
            case SINGLE_SITE -> KioskConfig.singleSite(validation.normalizedSiteUrl())
                    .withNavigation(config.navigation());
            // App tiles are shape-checked here; the controller checks them
            // against the device before anything is stored.
            case MULTI_SITE -> validation.sites().toConfig(config.navigation());
            default -> config;
        };
    }

    public static Outcome apply(LocalPolicyDocument.Plan plan, AdminAuthority authority, Device device) {
        try {
            return applyPlan(plan, authority, device);
        } finally {
            // Wi-Fi passphrases are held only for this call.
            if (plan.settings.wifi != null) {
                plan.settings.wifi.wipe();
            }
        }
    }

    private static Outcome applyPlan(LocalPolicyDocument.Plan plan, AdminAuthority authority, Device device) {
        Run run = new Run(device);
        LocalPolicySettings.Plan settings = plan.settings;
        // Pausing goes first, so nothing below is enforced half-way; turning protection
        // on goes last, so its pass enforces everything the document changed.
        if (Boolean.FALSE.equals(settings.protection) && !run.simple("protection:paused",
                () -> device.setProtection(false, authority))) {
            return run.finish();
        }
        if (plan.classroom != null && !run.classroom(plan.classroom, authority)) {
            return run.finish();
        }
        // LIGHT needs the filter on: turning LIGHT on goes after the filter, turning it
        // off goes before the filter may be turned off.
        if (Boolean.FALSE.equals(plan.light) && !run.profile(false, authority)) {
            return run.finish();
        }
        if (plan.filter != null && !run.filter(plan.filter, authority)) {
            return run.finish();
        }
        if (Boolean.TRUE.equals(plan.light) && !run.profile(true, authority)) {
            return run.finish();
        }
        if (settings.getChangesSettings() && !run.settings(settings, authority)) {
            return run.finish();
        }
        if (plan.apps != null && !run.apps(plan.apps, authority)) {
            return run.finish();
        }
        if (plan.kiosk != null) {
            run.kiosk(plan.kiosk, authority);
        }
        if (Boolean.TRUE.equals(settings.protection) && !run.failed()) {
            run.simple("protection:on", () -> device.setProtection(true, authority));
        }
        return run.finish();
    }

    /** One application of a plan, collecting steps and the first refusal. */
    private static final class Run {
        private final Device device;
        private final List<String> steps = new ArrayList<>();
        private final List<String> errors = new ArrayList<>();
        private String refusal;
        private boolean timedOut;
        private boolean unverified;

        Run(Device device) {
            this.device = device;
        }

        boolean failed() {
            return refusal != null;
        }

        /** Records a step that is null on success, else the refusal code. */
        boolean simple(String name, java.util.function.Supplier<String> write) {
            String error;
            try {
                error = write.get();
            } catch (RuntimeException failed) {
                // Steps already written stay reported; this one did not complete.
                error = name.substring(0, name.indexOf(':')) + ":failed:" + failed.getClass().getSimpleName();
            }
            return simple(name, error);
        }

        boolean simple(String name, String error) {
            if (error != null) {
                refusal = error;
                return false;
            }
            steps.add(name);
            return true;
        }

        /**
         * The console settings, each through its own writer, in a fixed order: home
         * filter, controls, pins, update window, FRP, schedule, exemptions, language,
         * Wi-Fi networks.
         * One verified pass then enforces them together.
         */
        boolean settings(LocalPolicySettings.Plan settings, AdminAuthority authority) {
            boolean ok = (settings.homeFilter == null
                    || simple("homeFilter:" + settings.homeFilter.op.name().toLowerCase(java.util.Locale.ROOT),
                            () -> device.saveHomeFilter(settings.homeFilter, authority)))
                    && (settings.controls.isEmpty()
                    || simple("systemControls:saved", () -> device.saveControls(settings.controls, authority)))
                    && (settings.pins.isEmpty()
                    || simple("managementPins:saved", () -> device.savePins(settings.pins, authority)))
                    && (settings.updateWindow == null
                    || simple("systemUpdateWindow:saved", () -> device.saveUpdateWindow(settings.updateWindow, authority)))
                    && (settings.frpAccounts == null
                    || simple("frp:saved", () -> device.saveFrpAccounts(settings.frpAccounts, authority)))
                    && (settings.scheduleEnabled == null
                    || simple("schedule:saved", () -> device.saveSchedule(settings.scheduleEnabled, authority)))
                    && (settings.exemptions == null
                    || simple("builtInExemptions:saved", () -> device.saveExemptions(settings.exemptions, authority)))
                    && (settings.locale == null
                    || simple("locale:saved", () -> device.saveLocale(settings.locale, authority)))
                    && (settings.setupDeferHides == null
                    || simple("setup:saved", () -> device.saveSetupDeferHides(settings.setupDeferHides, authority)))
                    && (settings.wifi == null || wifi(settings.wifi, authority));
            if (!ok) {
                return false;
            }
            Waiter waiter = new Waiter();
            if (device.reconcileApps(waiter)) {
                record(device.await(waiter), List.of());
            }
            return true;
        }

        /**
         * The Wi-Fi networks. Every code of the pass is reported in
         * {@link Outcome#errors}: a warning ({@code wifi:owned-elsewhere}, the network
         * saved and enabled but kept as another app's) never stops the step, and is
         * never dropped because a save failed too. The first error is the refusal.
         */
        boolean wifi(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi, AdminAuthority authority) {
            List<String> codes;
            try {
                codes = device.saveWifiCodes(wifi, authority);
            } catch (RuntimeException failed) {
                codes = List.of("wifi:failed:" + failed.getClass().getSimpleName());
            }
            String error = null;
            for (String code : codes) {
                if (code == null) {
                    continue;
                }
                if (!com.example.lockdowndpc.wifi.WifiNetworks.isWarning(code) && error == null) {
                    error = code;
                }
                if (com.example.lockdowndpc.wifi.WifiNetworks.isWarning(code) && !errors.contains(code)) {
                    errors.add(code);
                }
            }
            return simple("wifi:networks", error);
        }

        boolean profile(boolean light, AdminAuthority authority) {
            String error = device.saveProfile(light, authority);
            if (error != null) {
                refusal = error;
                return false;
            }
            steps.add(light ? "profile:light" : "profile:standard");
            return true;
        }

        boolean filter(LocalPolicyDocument.FilterPlan filter, AdminAuthority authority) {
            String error = device.saveFilter(filter, authority);
            if (error != null) {
                refusal = error;
                return false;
            }
            steps.add("filter:saved");
            Waiter waiter = new Waiter();
            if (device.reconcileApps(waiter)) {
                record(device.await(waiter), List.of());
            }
            return true;
        }

        /** Classroom switches are plain settings: stored, audited, no policy pass to wait for. */
        boolean classroom(LocalPolicyDocument.ClassroomPlan classroom, AdminAuthority authority) {
            try {
                for (String name : device.saveClassroom(classroom, authority)) {
                    steps.add("classroom:" + name);
                }
                return true;
            } catch (IllegalStateException refused) {
                refusal = refused.getMessage() == null ? "classroom:save-failed" : refused.getMessage();
                return false;
            }
        }

        boolean apps(LocalPolicyDocument.AppsPlan apps, AdminAuthority authority) {
            String error = device.saveApps(apps, authority);
            if (error != null) {
                refusal = error;
                return false;
            }
            steps.add("apps:saved");
            Waiter waiter = new Waiter();
            if (device.reconcileApps(waiter)) {
                record(device.await(waiter), List.of());
            }
            return true;
        }

        void kiosk(LocalPolicyDocument.KioskPlan kiosk, AdminAuthority authority) {
            KioskConfigStore.Settings current = device.readKiosk();
            boolean wasLocked = KioskConfigStore.isContainmentState(current.state());
            // OFF is unlocked by definition: there is no profile to lock.
            boolean lock = kiosk.config.mode() != KioskMode.OFF
                    && (kiosk.locked != null ? kiosk.locked : wasLocked);
            try {
                kioskSteps(kiosk, authority, current, lock);
            } finally {
                // Whatever happened above, a kiosk that was locked and is meant to
                // stay locked is never left open: re-lock and report it.
                if (wasLocked && lock && !KioskConfigStore.isContainmentState(device.readKiosk().state())) {
                    KioskController.Result relock = device.enter(authority, waiter());
                    if (relock.allowed() || isRecorded(relock.reason())) {
                        steps.add("kiosk:relocked");
                        startHost();
                    } else {
                        errors.add("relock-failed:" + relock.reason());
                        if (refusal == null) {
                            refusal = "relock-failed";
                        }
                    }
                }
            }
        }

        private void kioskSteps(LocalPolicyDocument.KioskPlan kiosk, AdminAuthority authority,
                                KioskConfigStore.Settings current, boolean lock) {
            boolean wasLocked = KioskConfigStore.isContainmentState(current.state());
            if (kiosk.config.mode() == KioskMode.OFF) {
                // A terminal state: clearing releases lock task, and there is no
                // presentation or lock step after it.
                if (current.config().mode() != KioskMode.OFF) {
                    step("kiosk:cleared", device.clear(authority, waiter()));
                }
                return;
            } else if (!kiosk.config.equals(current.config())) {
                // Profile and presentation are written together, the presentation
                // first. A locked kiosk that stays locked is changed in place:
                // lock task is never released, so there is no unlocked window.
                boolean inPlace = wasLocked && lock;
                if (!step(inPlace ? "kiosk:reconfigured" : "kiosk:configured",
                        device.configure(kiosk.config, kiosk.presentation, inPlace, authority, waiter()))) {
                    return;
                }
                if (inPlace) {
                    // The host re-reads the new sites when it comes forward.
                    startHost();
                }
            }
            if (!kiosk.presentation.equals(device.readPresentation())) {
                if (!step("kiosk:presented", device.present(kiosk.presentation, authority, waiter()))) {
                    return;
                }
                // A locked kiosk's screen reads the presentation only when it is
                // rendered: bring it forward so the new look shows now.
                startHost();
            }
            KioskStateMachine.KioskState now = device.readKiosk().state();
            boolean lockedNow = KioskConfigStore.isContainmentState(now);
            // FAULT contains the device but is not a working kiosk: a lock request
            // re-enters, which is how a kiosk recovers once its target works again.
            if (lock && now != KioskStateMachine.KioskState.ACTIVE) {
                if (step("kiosk:locked", device.enter(authority, waiter()))) {
                    startHost();
                }
            } else if (!lock && lockedNow) {
                step("kiosk:unlocked", device.exit(authority, waiter()));
            }
        }

        private Waiter pending;

        private Waiter waiter() {
            pending = new Waiter();
            return pending;
        }

        private void startHost() {
            try {
                device.startHost();
            } catch (RuntimeException exception) {
                errors.add("host-start:" + exception.getClass().getSimpleName());
            }
        }

        /** Records one kiosk request; false when it was refused before anything was stored. */
        private boolean step(String name, KioskController.Result result) {
            if (!result.allowed() && !isRecorded(result.reason())) {
                refusal = result.reason() == null ? "refused" : result.reason();
                errors.addAll(result.errors());
                return false;
            }
            steps.add(name);
            record(device.await(pending), result.allowed() ? result.errors() : addReason(result));
            return true;
        }

        private static List<String> addReason(KioskController.Result result) {
            List<String> all = new ArrayList<>(result.errors());
            all.add("unconfirmed:" + result.reason());
            return all;
        }

        private void record(Boolean verified, List<String> stepErrors) {
            errors.addAll(stepErrors);
            if (verified == null) {
                timedOut = true;
            } else if (!verified || !stepErrors.isEmpty()) {
                unverified = true;
            }
        }

        Outcome finish() {
            // A warning of the last package pass is reported with every outcome; it
            // never refuses or unverifies the apply.
            List<String> warnings;
            try {
                warnings = device.passWarnings();
            } catch (RuntimeException unreadable) {
                warnings = List.of();
            }
            for (String warning : warnings) {
                if (warning != null && !errors.contains(warning)) {
                    errors.add(warning);
                }
            }
            if (refusal != null) {
                return new Outcome(false, refusal, steps, errors, null);
            }
            if (timedOut) {
                return new Outcome(false, "policy-pass-timeout", steps, errors, null);
            }
            if (unverified) {
                return new Outcome(false, "unverified", steps, errors, false);
            }
            return new Outcome(true, steps.isEmpty() ? "unchanged" : "applied", steps, errors, true);
        }
    }

    /** The reasons a console treats as "recorded", even when a device step was unconfirmed. */
    public static boolean isRecorded(String reason) {
        return "configured".equals(reason) || "entered".equals(reason) || "exited".equals(reason)
                || "cleared".equals(reason) || "presented".equals(reason) || "reconfigured".equals(reason);
    }
}
