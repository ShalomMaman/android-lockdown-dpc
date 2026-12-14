package com.example.lockdowndpc.kiosk;

import android.app.ActivityManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.classroom.SchoolClock;
import com.example.lockdowndpc.classroom.SchoolHoursScheduler;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskAction;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.BuiltInExemptionsController;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Device-side owner of kiosk mode: authorization, lock task, and the controlled
 * HOME component.
 *
 * <p>Authorization is never delegated. Every entry point derives the
 * administrator session from {@link AdminSession} itself, so no caller — UI,
 * receiver or future integration — can assert authentication on its own behalf.
 * The transition rules live in the pure {@link KioskStateMachine}.
 */
public final class KioskController {

    private static final String TAG = "KioskController";

    /** Kiosk host, referenced by name to keep this package free of UI coupling. */
    static final String HOST_ACTIVITY = "com.example.lockdowndpc.kiosk.KioskHostActivity";

    /** The reason every kiosk transition gives the serialized policy pass. */
    public static final String RECONCILE_REASON = "kiosk-state-change";
    /** A closing whose host and resting screen are not yet confirmed in front. */
    static final String CLOSE_HOST_UNCONFIRMED = "close-host-unconfirmed";
    /** An opening held back because the kiosk is in FAULT; followed by the first fault reason. */
    static final String OPEN_FAULT = "open-fault";

    /** {@link #OPEN_FAULT} with the first validation error, as a status-safe token. */
    static String openFaultProblem(String faultReason) {
        String first = faultReason == null ? "" : faultReason.split(",", 2)[0].trim();
        String token = first.replaceAll("[^A-Za-z0-9._:-]", "");
        if (token.length() > 64) {
            token = token.substring(0, 64);
        }
        return token.isEmpty() ? OPEN_FAULT : OPEN_FAULT + ":" + token;
    }

    /**
     * Package queries include hidden and disabled entries. A package this DPC
     * currently hides still reports {@code FLAG_INSTALLED}, and it has to stay
     * resolvable so an administrator can pin it and have the next policy pass
     * unhide it.
     */
    private static final long TARGET_QUERY_FLAGS =
            PackageManager.MATCH_UNINSTALLED_PACKAGES | PackageManager.MATCH_DISABLED_COMPONENTS;

    /** Boot restoration runs once per process, not once per activity recreation. */
    private static boolean bootRestoreAttempted;

    private KioskController() {}

    public record Result(boolean allowed, KioskState state, String reason, List<String> errors) {
        public Result {
            errors = List.copyOf(errors);
        }

        static Result denied(KioskState state, String reason) {
            return new Result(false, state, reason, List.of());
        }
    }

    // ---------------------------------------------------------------- requests

    /**
     * Stores a configuration and arms kiosk. Requires an unlocked admin session.
     *
     * <p>Arming is deliberately not locking. A saved profile changes nothing an
     * end user can see; only {@link #requestEnter} takes the device.
     *
     * @param onPolicyReconciled run once the serialized policy pass this request
     *                           queued has finished, or immediately when the
     *                           request was refused before queueing one. Receives
     *                           true only for a verified pass. May be {@code null}.
     */
    public static synchronized Result requestConfigure(
            Context context,
            KioskConfig config,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        Context app = context.getApplicationContext();
        KioskConfigValidator.Validation validation =
                validate(app, config);
        KioskState from = KioskConfigStore.readState(app);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                from,
                KioskAction.CONFIGURE,
                AdminAuthority.permitsKiosk(app, authority),
                validation.valid()
        ));
        if (!outcome.allowed()) {
            return settle(
                    new Result(false, from, outcome.reason(), validation.errors()),
                    onPolicyReconciled
            );
        }
        // A multi-site kiosk is stored normalized, exactly like a single-site URL:
        // what the device later reads back is what the validator accepted.
        KioskConfig stored = validation.sites() == null ? config : validation.sites().toConfig(config.navigation());
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority,
                () -> KioskConfigStore.writeConfig(app, stored, validation.normalizedSiteUrl(), outcome.state()))) {
            return settle(Result.denied(from, "kiosk-save-failed"), onPolicyReconciled);
        }
        auditConfigured(app, config, validation);
        return applyNow(app, outcome.state(), outcome.reason(), onPolicyReconciled);
    }

    /**
     * Stores a profile and its presentation together, for remote configuration.
     *
     * <p>Both are validated before anything is written, and the presentation is
     * written first. With {@code keepLocked} on a locked kiosk the state stays
     * {@code ACTIVE} ({@link KioskAction#RECONFIGURE_LOCKED}): lock task, the
     * HOME preference and the host are never released, so a remote change has
     * no unlocked window. Otherwise it arms exactly like {@link #requestConfigure}.
     */
    public static synchronized Result requestReconfigure(
            Context context,
            KioskConfig config,
            KioskPresentation presentation,
            boolean keepLocked,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        Context app = context.getApplicationContext();
        KioskConfigValidator.Validation validation =
                validate(app, config);
        KioskState from = KioskConfigStore.readState(app);
        boolean inPlace = keepLocked && KioskConfigStore.isContainmentState(from);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                from,
                inPlace ? KioskAction.RECONFIGURE_LOCKED : KioskAction.CONFIGURE,
                AdminAuthority.permitsKiosk(app, authority),
                validation.valid()
        ));
        if (!outcome.allowed()) {
            return settle(new Result(false, from, outcome.reason(), validation.errors()), onPolicyReconciled);
        }
        KioskConfig stored = validation.sites() == null ? config : validation.sites().toConfig(config.navigation());
        List<String> problems = presentationProblems(app, stored, presentation);
        if (!problems.isEmpty()) {
            return settle(new Result(false, from, "invalid-presentation", problems), onPolicyReconciled);
        }
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority,
                () -> KioskConfigStore.writePresentation(app, presentation)
                        && KioskConfigStore.writeConfig(app, stored, validation.normalizedSiteUrl(), outcome.state()))) {
            return settle(Result.denied(from, "kiosk-save-failed"), onPolicyReconciled);
        }
        auditConfigured(app, config, validation);
        return applyNow(app, outcome.state(), outcome.reason(), onPolicyReconciled);
    }

    /** Enters lock task. Requires an unlocked admin session and a valid config. */
    public static synchronized Result requestEnter(
            Context context,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        return requestTransition(context, KioskAction.ENTER, authority, onPolicyReconciled);
    }

    /** Leaves lock task. Requires an unlocked admin session. */
    public static synchronized Result requestExit(
            Context context,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        return requestTransition(context, KioskAction.EXIT, authority, onPolicyReconciled);
    }

    /** Drops the kiosk configuration and returns to managed filtering only. */
    public static synchronized Result requestClear(
            Context context,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        Context app = context.getApplicationContext();
        KioskState from = KioskConfigStore.readState(app);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                from, KioskAction.CLEAR, AdminAuthority.permitsKiosk(app, authority), true
        ));
        if (!outcome.allowed()) {
            return settle(Result.denied(from, outcome.reason()), onPolicyReconciled);
        }
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority, () -> KioskConfigStore.clear(app))) {
            return settle(Result.denied(from, "kiosk-save-failed"), onPolicyReconciled);
        }
        AuditLog.append(app, AuditEvent.KIOSK_CLEARED, app.getString(R.string.audit_kiosk_cleared));
        return applyNow(app, KioskState.OFF, outcome.reason(), onPolicyReconciled);
    }

    /**
     * Records what was configured without recording anything sensitive.
     *
     * <p>A package name and an origin (scheme, host, effective port) are the
     * identifiers an administrator needs in order to audit a change. The path,
     * query and fragment of a single-site target are never written to the log:
     * they routinely carry tokens, and the audit log is readable from the
     * console by anyone holding the administrator PIN.
     */
    static void auditConfigured(
            Context app,
            KioskConfig config,
            KioskConfigValidator.Validation validation
    ) {
        switch (config.mode()) {
            case SINGLE_APP -> AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED, app.getString(
                    R.string.audit_kiosk_configured_app, config.targetPackage()));
            case SINGLE_SITE -> AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED, app.getString(
                    R.string.audit_kiosk_configured_site,
                    validation.origin() == null ? "" : validation.origin().value()));
            case MULTI_SITE -> AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED,
                    validation.sites() == null || validation.sites().apps().isEmpty()
                            ? app.getString(R.string.audit_kiosk_configured_sites,
                                    originList(validation.allowedOrigins()))
                            : app.getString(R.string.audit_kiosk_configured_sites_apps,
                                    originList(validation.allowedOrigins()),
                                    String.join(", ", validation.sites().toConfig().pinnedPackages())));
            default -> AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED,
                    app.getString(R.string.audit_kiosk_configured_off));
        }
        if (config.navigation() == KioskNavigation.OPEN) {
            // Open navigation widens what the WebView may reach: it is audited on its own line.
            AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED, app.getString(R.string.audit_kiosk_navigation_open));
        }
    }

    /** Origins only, comma separated: never a path, a query or a tile label. */
    private static String originList(List<KioskOrigin> origins) {
        List<String> values = new ArrayList<>();
        for (KioskOrigin origin : origins) {
            values.add(origin.value());
        }
        return String.join(", ", values);
    }

    /**
     * Re-asserts kiosk after a reboot or a process restart.
     *
     * <p>Deliberately unauthenticated, and deliberately one-directional: it can
     * only restore a state that was already {@code ACTIVE}, so a reboot is never
     * a way out of kiosk. A configuration that no longer validates lands in
     * {@link KioskState#FAULT}, where the host shows a safe error instead of
     * falling back to a launcher.
     */
    public static synchronized Result restoreAfterBootOnce(Context context) {
        if (bootRestoreAttempted) {
            return Result.denied(KioskConfigStore.readState(context), "already-restored");
        }
        bootRestoreAttempted = true;
        Result result = restoreAfterBoot(context);
        if (REMOTE_RECOVERY_UNAVAILABLE.equals(result.reason())
                && !PolicyReconciliationCoordinator.isPolicyThread()) {
            // Not settled off the policy thread: the queued policy-thread restore may still try.
            bootRestoreAttempted = false;
        }
        return result;
    }

    public static synchronized Result restoreAfterBoot(Context context) {
        Context app = context.getApplicationContext();
        SchoolHoursScheduler.recheckExactAlarm(app);
        KioskConfigStore.Settings settings = KioskConfigStore.read(app);
        if (settings.state() == KioskState.OFF) {
            return Result.denied(KioskState.OFF, "kiosk-off");
        }
        // On a remote-managed device the stored kiosk is what the journal projected
        // from the committed fleet policy (or OFF under the kiosk-off override). It is
        // restored only where kiosk-off can run; otherwise it is not entered, and the
        // host and the next pass release it.
        if (!remoteKioskRecoverable(app)) {
            return Result.denied(settings.state(), REMOTE_RECOVERY_UNAVAILABLE);
        }
        KioskConfigValidator.Validation validation = validate(app);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                settings.state(), KioskAction.BOOT_RESTORE, false, validation.valid()
        ));
        if (!outcome.allowed()) {
            return Result.denied(settings.state(), outcome.reason());
        }
        if (outcome.state() == KioskState.FAULT) {
            AuditLog.append(app, AuditEvent.KIOSK_RESTORE_FAILED, app.getString(
                    R.string.audit_kiosk_restore_failed, String.join(", ", validation.errors())));
        } else {
            AuditLog.append(app, AuditEvent.KIOSK_RESTORED, app.getString(R.string.audit_kiosk_restored));
        }
        if (!KioskConfigStore.writeState(app, outcome.state(), faultReason(validation))) {
            return Result.denied(settings.state(), "kiosk-save-failed");
        }
        return applyNow(app, outcome.state(), outcome.reason(), null);
    }

    /**
     * Records that kiosk cannot be honoured. Unauthenticated on purpose — it only
     * ever moves towards the safe error state, never out of kiosk.
     */
    public static synchronized Result reportFault(Context context, String reason) {
        Context app = context.getApplicationContext();
        KioskState from = KioskConfigStore.readState(app);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                from, KioskAction.FAULT, false, false
        ));
        if (!outcome.allowed() || from == KioskState.FAULT) {
            return Result.denied(from, outcome.reason());
        }
        if (!KioskConfigStore.writeState(app, KioskState.FAULT, reason)) {
            return Result.denied(from, "kiosk-save-failed");
        }
        AuditLog.append(app, AuditEvent.KIOSK_FAULTED, app.getString(R.string.audit_kiosk_fault, reason));
        return new Result(true, KioskState.FAULT, outcome.reason(), List.of());
    }

    private static Result requestTransition(
            Context context,
            KioskAction action,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        Context app = context.getApplicationContext();
        KioskConfigValidator.Validation validation = validate(app);
        KioskState from = KioskConfigStore.readState(app);
        KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                from, action, AdminAuthority.permitsKiosk(app, authority), validation.valid()
        ));
        if (!outcome.allowed()) {
            // A refused activation is the interesting audit event: it is what an
            // administrator sees after a target was uninstalled, a session
            // expired, or a stored configuration went stale.
            if (action == KioskAction.ENTER) {
                AuditLog.append(app, AuditEvent.KIOSK_START_FAILED, app.getString(
                        R.string.audit_kiosk_activation_failed, outcome.reason()));
            }
            return settle(
                    new Result(false, from, outcome.reason(), validation.errors()),
                    onPolicyReconciled
            );
        }
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority,
                () -> KioskConfigStore.writeState(app, outcome.state(), ""))) {
            return settle(Result.denied(from, "kiosk-save-failed"), onPolicyReconciled);
        }
        if (action == KioskAction.ENTER) {
            AuditLog.append(app, AuditEvent.KIOSK_STARTED, app.getString(R.string.audit_kiosk_activated));
        }
        if (action == KioskAction.EXIT) {
            // Recorded when the exit is committed, so a pass that fails or never
            // finishes still leaves the exit in the log.
            AuditLog.append(app, AuditEvent.KIOSK_EXITED, app.getString(R.string.audit_kiosk_exit_recorded));
        }
        Consumer<Boolean> completion = verified -> {
            if (action == KioskAction.EXIT) {
                AuditLog.append(app, AuditEvent.KIOSK_EXITED, app.getString(verified
                        ? R.string.audit_kiosk_exited : R.string.audit_kiosk_exit_unverified));
            }
            if (onPolicyReconciled != null) {
                onPolicyReconciled.accept(verified);
            }
        };
        return applyNow(app, outcome.state(), outcome.reason(), completion);
    }

    /** Returns {@code result} after releasing a caller that is waiting on a pass. */
    private static Result settle(Result result, Consumer<Boolean> onPolicyReconciled) {
        if (onPolicyReconciled != null) {
            onPolicyReconciled.accept(false);
        }
        return result;
    }

    // ------------------------------------------------------------- validation

    public static KioskConfigValidator.Validation validate(Context context) {
        return validate(context, KioskConfigStore.readConfig(context));
    }

    /**
     * Validates {@code config} against this device: the single-app target and
     * every multi-site app tile go through {@link #resolveTarget}, so an app tile
     * is refused exactly where a pinned app would be (a browser, store, settings,
     * social app or any other {@link KioskAppCatalog} escape surface included).
     */
    public static KioskConfigValidator.Validation validate(Context context, KioskConfig config) {
        KioskConfig profile = config == null ? KioskConfig.OFF : config;
        return KioskConfigValidator.validate(
                profile,
                resolveTarget(context, profile.targetPackage()),
                packageName -> resolveTarget(context, packageName));
    }

    /**
     * The packages lock task permits next to Device Guard for this stored state:
     * the profile's pinned app or app tiles while it is {@code ACTIVE}, minus any
     * that is now refused.
     */
    public static List<String> allowedLockTaskApps(Context context, KioskConfigStore.Settings settings) {
        if (settings == null || settings.state() != KioskState.ACTIVE) {
            return List.of();
        }
        return containedApps(context, settings, BuiltInExemptionsController.verifiedSocial(context));
    }

    /**
     * The pinned app or app tiles that stay visible and unsuspended while kiosk
     * contains the device ({@code ACTIVE} or {@code FAULT}), minus any that is
     * refused, so nothing keeps a browser visible. Used by the policy engine.
     */
    public static List<String> containedApps(
            Context context, KioskConfigStore.Settings settings, Set<String> verifiedSocialExemptions) {
        if (settings == null || !KioskConfigStore.isContainmentState(settings.state())) {
            return List.of();
        }
        List<String> kept = new ArrayList<>();
        for (String packageName : settings.config().pinnedPackages()) {
            if (!isRefusedTarget(context, packageName, verifiedSocialExemptions)) {
                kept.add(packageName);
            }
        }
        return List.copyOf(kept);
    }

    /**
     * Resolves what the device reports about a candidate single-app target.
     *
     * <p>The protected-package decision is delegated to {@link KioskAppCatalog},
     * which is the same rule the console picker filters with. That is what stops
     * a kiosk escape surface — a file manager, a documents picker, the setup
     * wizard — from being pinned as "the one allowed app" through a stale
     * preference or a caller that never went through the picker.
     */
    public static KioskAppTarget resolveTarget(Context context, String packageName) {
        if (packageName == null || packageName.isEmpty()) {
            return null;
        }
        PackageManager pm = context.getPackageManager();
        boolean deviceGuardItself = packageName.equals(context.getPackageName());
        boolean protectedPackage = isRefusedTarget(
                context, packageName, BuiltInExemptionsController.verifiedSocial(context));
        ApplicationInfo info;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                info = pm.getApplicationInfo(
                        packageName, PackageManager.ApplicationInfoFlags.of(TARGET_QUERY_FLAGS));
            } else {
                //noinspection deprecation
                info = pm.getApplicationInfo(packageName, (int) TARGET_QUERY_FLAGS);
            }
        } catch (PackageManager.NameNotFoundException ignored) {
            return new KioskAppTarget(
                    packageName, false, false, false, protectedPackage, deviceGuardItself);
        }
        boolean installed = (info.flags & ApplicationInfo.FLAG_INSTALLED) != 0;
        return new KioskAppTarget(
                packageName,
                installed,
                info.enabled,
                isLaunchable(pm, packageName),
                protectedPackage,
                deviceGuardItself
        );
    }

    /**
     * Whether a single-app target is refused: the {@link KioskAppCatalog} rule,
     * or browser evidence on the device. A stored target that became a browser
     * is refused on every pass, so kiosk never opens into an unfiltered browser.
     */
    public static boolean isRefusedTarget(
            Context context, String packageName, Set<String> verifiedSocialExemptions) {
        return KioskAppCatalog.isProtectedFromKiosk(packageName, verifiedSocialExemptions)
                || hasBrowserEvidence(context, packageName);
    }

    /**
     * Whether {@code packageName} is a browser on this device: it declares a
     * {@code CATEGORY_APP_BROWSER} entry point, or an activity that takes every
     * http or https link. Hidden and disabled entries count. This app is not
     * one (its blocked-link page is the filter). A query Android refuses counts
     * as evidence: the target fails closed.
     */
    public static boolean hasBrowserEvidence(Context context, String packageName) {
        if (packageName == null || packageName.isEmpty() || packageName.equals(context.getPackageName())) {
            return false;
        }
        PackageManager pm = context.getPackageManager();
        try {
            if (resolvesIn(pm, new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_APP_BROWSER).setPackage(packageName))) {
                return true;
            }
            for (String scheme : new String[]{"http", "https"}) {
                Intent link = new Intent(Intent.ACTION_VIEW, Uri.parse(scheme + "://policy-check.invalid"))
                        .addCategory(Intent.CATEGORY_BROWSABLE)
                        .setPackage(packageName);
                if (resolvesIn(pm, link)) {
                    return true;
                }
            }
            return false;
        } catch (RuntimeException unreadable) {
            Log.w(TAG, "Browser evidence unreadable, target refused: " + unreadable.getClass().getSimpleName());
            return true;
        }
    }

    private static boolean resolvesIn(PackageManager pm, Intent intent) {
        List<ResolveInfo> matches;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            matches = pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(TARGET_QUERY_FLAGS));
        } else {
            //noinspection deprecation
            matches = pm.queryIntentActivities(intent, (int) TARGET_QUERY_FLAGS);
        }
        if (matches == null) {
            throw new IllegalStateException("Activity query unavailable");
        }
        return !matches.isEmpty();
    }

    /**
     * Whether {@code packageName} has an entry point a person can open.
     *
     * <p>Deliberately not {@code getLaunchIntentForPackage}: a package this DPC
     * currently hides is invisible to that call, and an administrator must be
     * able to select an app that today's allow/block list hides — pinning it as
     * the kiosk target is exactly what unhides it on the next policy pass.
     */
    static boolean isLaunchable(PackageManager pm, String packageName) {
        Intent launcher = new Intent(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
                .setPackage(packageName);
        List<ResolveInfo> matches;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            matches = pm.queryIntentActivities(
                    launcher, PackageManager.ResolveInfoFlags.of(TARGET_QUERY_FLAGS));
        } else {
            //noinspection deprecation
            matches = pm.queryIntentActivities(launcher, (int) TARGET_QUERY_FLAGS);
        }
        return matches != null && !matches.isEmpty();
    }

    public static boolean isActive(Context context) {
        return KioskConfigStore.isActive(context);
    }

    // ------------------------------------------------------------ enforcement

    private static Result applyNow(
            Context context,
            KioskState state,
            String reason,
            Consumer<Boolean> onPolicyReconciled
    ) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        ArrayList<String> errors = new ArrayList<>();
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            errors.add("not-device-owner");
            return settle(new Result(false, state, "not-device-owner", errors), onPolicyReconciled);
        }
        reconcile(context, dpm, admin, errors);
        // Package hiding stays owned by the policy engine. Entering kiosk has to
        // hide the escape surfaces and leaving it has to restore them, so hand the
        // full pass to the existing serialized reconciler instead of duplicating
        // setApplicationHidden here. It no-ops while protection is paused, which is
        // also the only state in which those packages were never hidden.
        //
        // Leaving kiosk also clears this package's persistent preferred
        // activities, which takes the managed-filtering link handlers with it, so
        // the pass below is what puts them back. A console caller waits on
        // onPolicyReconciled rather than reporting success while that is still in
        // flight. The result-bearing coordinator always runs the completion and
        // reports a skipped, failed or crashed pass as unverified.
        boolean localVerified = errors.isEmpty();
        PolicyReconciliationCoordinator.reconcileAsyncVerified(
                context,
                RECONCILE_REASON,
                verified -> {
                    if (onPolicyReconciled != null) {
                        onPolicyReconciled.accept(localVerified && verified);
                    }
                });
        return new Result(errors.isEmpty(), KioskConfigStore.readState(context), reason, errors);
    }

    /**
     * Brings lock task, lock task features and the HOME component in line with the
     * stored kiosk state.
     *
     * <p>Intentionally not {@code synchronized}: it is called from inside
     * {@code LockdownPolicyController.apply()/pause()} (which hold their own
     * monitor) and from {@link #applyNow}. Taking a second lock here would create
     * a lock-ordering cycle between the policy engine and the kiosk controller.
     *
     * @return {@code true} when persistent preferred activities were cleared, so
     *         the caller can re-register the managed-filtering link handlers
     */
    public static boolean reconcile(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        // Android cancels an exact alarm when its permission is revoked, silently:
        // every pass re-checks it rather than trusting the recorded mode.
        SchoolHoursScheduler.recheckExactAlarm(context);
        KioskConfigStore.Settings settings = KioskConfigStore.read(context);
        // Before lock task changes: an app tile is never permitted while the
        // browsers it could open in its own task are still available.
        reconcileTileContainment(context, dpm, admin, settings, errors);
        if (!KioskConfigStore.isContainmentState(settings.state())) {
            boolean kioskOff = settings.state() == KioskState.OFF
                    && settings.config().mode() == KioskMode.OFF;
            return disableKiosk(context, dpm, admin, kioskOff, errors);
        }
        applyLockTaskPackages(context, dpm, admin, settings, SchoolClock.now(), errors);
        // Order matters: the HOME component and the kiosk HOME preference are
        // installed before the feature set that depends on them. The platform
        // refuses LOCK_TASK_FEATURE_HOME when no launcher is available to it, and
        // enabling HOME before this DPC owns HOME would be the one configuration
        // in which the key could land somewhere we did not choose.
        setHostComponentEnabled(context, true, errors);
        boolean homeRegistered = registerHome(context, dpm, admin, errors);
        KioskPresentation presentation = KioskConfigStore.readPresentation(context);
        applyLockTaskFeatures(
                dpm,
                admin,
                presentation.lockTaskFeatures(
                        settings.config().mode(),
                        KioskRecoveryPolicy.allowHomeKeyFor(
                                settings.state(), settings.config(), homeRegistered)),
                errors
        );
        // Comfort settings, never containment: a refusal is retried, not reported.
        KioskDeviceControls.reconcile(context, dpm, admin);
        return false;
    }

    /**
     * Suspends every browser, store and social app while a kiosk with app tiles
     * contains the device, and releases what this kiosk suspended once it no
     * longer does. See {@link KioskTileContainment} for why lock task alone is
     * not enough. Runs whether or not managed filtering is paused.
     *
     * <p>Only packages that were not already suspended are recorded as owned, so
     * a release never lifts a suspension another policy put in place.
     */
    public static void reconcileTileContainment(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            KioskConfigStore.Settings settings,
            List<String> errors
    ) {
        boolean required = KioskTileContainment.required(settings.state(), settings.config());
        Set<String> recorded = KioskConfigStore.readTileSuspended(context);
        if (!required && recorded.isEmpty()) {
            if (KioskConfigStore.isTileContainmentVerified(context)
                    && !KioskConfigStore.writeTileContainment(context, recorded, false)) {
                errors.add("kiosk-tile-containment-save-failed");
            }
            return;
        }
        PackageManager pm = context.getPackageManager();
        Set<String> candidates = new LinkedHashSet<>();
        if (required) {
            candidates.addAll(com.example.lockdowndpc.policy.LockdownPackages.ALWAYS_BLOCKED);
            candidates.addAll(com.example.lockdowndpc.policy.LockdownPackages.KNOWN_BROWSER_AND_SOCIAL);
            try {
                candidates.addAll(browserPackages(pm));
            } catch (RuntimeException unreadable) {
                errors.add("kiosk-tile-containment-unreadable:" + unreadable.getClass().getSimpleName());
            }
            candidates.removeIf(packageName -> !isPresent(pm, packageName));
        }
        KioskTileContainment.Plan plan = KioskTileContainment.plan(required,
                KioskTileContainment.targets(candidates, context.getPackageName(),
                        settings.config().pinnedPackages()),
                recorded);
        Set<String> owned = new LinkedHashSet<>(recorded);
        boolean verified = required && errors.stream().noneMatch(
                error -> error.startsWith("kiosk-tile-containment"));
        for (String packageName : suspendOrder(plan.suspend())) {
            boolean claimed = false;
            try {
                boolean already = dpm.isPackageSuspended(admin, packageName);
                if (!already) {
                    // Recorded as owned before the call: suspending the active
                    // WebView provider (Chrome on many Android 8/9 builds)
                    // force-stops it, and Android kills every process that has
                    // loaded it, this one included. A pass cut short there must
                    // not leave a suspension nobody releases.
                    claimed = owned.add(packageName);
                    if (!KioskConfigStore.writeTileContainment(context, owned, false)) {
                        errors.add("kiosk-tile-containment-save-failed");
                        verified = false;
                    }
                    String[] failed = dpm.setPackagesSuspended(admin, new String[]{packageName}, true);
                    if (failed != null && failed.length > 0) {
                        owned.remove(packageName);
                    }
                }
                if (!dpm.isPackageSuspended(admin, packageName)) {
                    errors.add("kiosk-tile-containment-unverified:" + packageName);
                    verified = false;
                }
            } catch (PackageManager.NameNotFoundException gone) {
                owned.remove(packageName);
            } catch (RuntimeException exception) {
                errors.add("kiosk-tile-containment:" + packageName + ":" + exception.getClass().getSimpleName());
                verified = false;
                if (claimed && !isSuspendedQuietly(dpm, admin, packageName)) {
                    owned.remove(packageName);
                }
            }
        }
        for (String packageName : plan.release()) {
            try {
                String[] failed = dpm.setPackagesSuspended(admin, new String[]{packageName}, false);
                if (failed == null || failed.length == 0) {
                    owned.remove(packageName);
                } else if (!isPresent(pm, packageName)) {
                    owned.remove(packageName);
                } else {
                    errors.add("kiosk-tile-release-failed:" + packageName);
                }
            } catch (RuntimeException exception) {
                errors.add("kiosk-tile-release:" + packageName + ":" + exception.getClass().getSimpleName());
            }
        }
        if (!KioskConfigStore.writeTileContainment(context, owned, verified)) {
            errors.add("kiosk-tile-containment-save-failed");
        }
    }

    /** Every installed package with browser evidence, hidden and disabled entries included. */
    private static Set<String> browserPackages(PackageManager pm) {
        Set<String> packages = new LinkedHashSet<>();
        List<Intent> probes = List.of(
                new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_BROWSER),
                new Intent(Intent.ACTION_VIEW, Uri.parse("http://policy-check.invalid"))
                        .addCategory(Intent.CATEGORY_BROWSABLE),
                new Intent(Intent.ACTION_VIEW, Uri.parse("https://policy-check.invalid"))
                        .addCategory(Intent.CATEGORY_BROWSABLE));
        for (Intent probe : probes) {
            List<ResolveInfo> matches;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                matches = pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(TARGET_QUERY_FLAGS));
            } else {
                //noinspection deprecation
                matches = pm.queryIntentActivities(probe, (int) TARGET_QUERY_FLAGS);
            }
            if (matches == null) {
                throw new IllegalStateException("Activity query unavailable");
            }
            for (ResolveInfo match : matches) {
                if (match.activityInfo != null) {
                    packages.add(match.activityInfo.packageName);
                }
            }
        }
        return packages;
    }

    private static boolean isPresent(PackageManager pm, String packageName) {
        try {
            ApplicationInfo info;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                info = pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(TARGET_QUERY_FLAGS));
            } else {
                //noinspection deprecation
                info = pm.getApplicationInfo(packageName, (int) TARGET_QUERY_FLAGS);
            }
            return (info.flags & ApplicationInfo.FLAG_INSTALLED) != 0;
        } catch (PackageManager.NameNotFoundException absent) {
            return false;
        }
    }

    /**
     * Verifies a kiosk transition while managed filtering is paused.
     *
     * <p>The full policy pass is skipped while protection is paused, so it can
     * neither confirm nor refute a kiosk change. A kiosk-only device (managed
     * filtering never enabled) would otherwise report every kiosk change as
     * unverified even though lock task is in place. This re-asserts the kiosk
     * device state, then reads it back with {@link KioskReadback}. Runs on the
     * policy thread.
     */
    public static boolean verifyWhilePaused(Context context, List<String> errors) {
        Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
        DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())) {
            errors.add("not-device-owner");
            return false;
        }
        ComponentName admin = LockdownAdminReceiver.componentName(app);
        int before = errors.size();
        try {
            reconcile(app, dpm, admin, errors);
            errors.addAll(readBack(app, dpm, admin));
        } catch (RuntimeException exception) {
            errors.add(KioskReadback.PREFIX + exception.getClass().getSimpleName());
        }
        boolean verified = errors.size() == before;
        if (!verified) {
            Log.w(TAG, "Kiosk readback while paused: " + String.join(", ", errors.subList(before, errors.size())));
        }
        return verified;
    }

    /** Read-only readback for a status report; null when this app is not the device owner. */
    public static List<String> readBackForStatus(Context context) {
        Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
        DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())) {
            return null;
        }
        try {
            List<String> problems = new ArrayList<>(readBack(app, dpm, LockdownAdminReceiver.componentName(app)));
            problems.addAll(schoolHoursStatus(app));
            return problems;
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /**
     * For an active multi-site kiosk whose app tiles follow school hours: an
     * alarm that may fire late (exact alarms not permitted) and a closing or
     * opening that did not verify. Status only; a pass is not failed by it.
     */
    static List<String> schoolHoursStatus(Context context) {
        KioskConfigStore.Settings settings = KioskConfigStore.read(context);
        // A FAULT kiosk is applied too: its tiles stay closed, and an opening
        // it holds back keeps its retry armed rather than waiting for the next
        // school-hours change.
        if (!KioskConfigStore.isContainmentState(settings.state()) || settings.config().mode() != KioskMode.MULTI_SITE
                || !ClassroomStore.readSchoolHours(context).enabled()) {
            return List.of();
        }
        return SchoolHoursScheduler.statusProblems(context);
    }

    /** The {@link KioskReadback} mismatches between the device and the stored profile. */
    static List<String> readBack(Context context, DevicePolicyManager dpm, ComponentName admin) {
        KioskConfigStore.Settings settings = KioskConfigStore.read(context);
        KioskConfigValidator.Validation validation = validate(context, settings.config());
        PackageManager pm = context.getPackageManager();
        ComponentName host = new ComponentName(context.getPackageName(), HOST_ACTIVITY);
        String[] lockTask;
        try {
            lockTask = dpm.getLockTaskPackages(admin);
        } catch (RuntimeException unreadable) {
            lockTask = null;
        }
        boolean hostEnabled = pm.getComponentEnabledSetting(host)
                == PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
        ResolveInfo home = pm.resolveActivity(
                new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
                PackageManager.MATCH_DEFAULT_ONLY);
        boolean homeIsHost = home != null && home.activityInfo != null
                && context.getPackageName().equals(home.activityInfo.packageName)
                && HOST_ACTIVITY.equals(home.activityInfo.name);
        int actualFeatures = KioskReadback.Observed.FEATURES_UNCHECKED;
        int expectedFeatures = KioskReadback.Observed.FEATURES_UNCHECKED;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                && KioskConfigStore.isContainmentState(settings.state())) {
            try {
                actualFeatures = dpm.getLockTaskFeatures(admin);
                expectedFeatures = KioskConfigStore.readPresentation(context).lockTaskFeatures(
                        settings.config().mode(),
                        KioskRecoveryPolicy.allowHomeKeyFor(settings.state(), settings.config(),
                                KioskConfigStore.isHomeRegistered(context)));
            } catch (RuntimeException unreadable) {
                // Unreadable is never a match.
                actualFeatures = Integer.MIN_VALUE;
                expectedFeatures = DevicePolicyManager.LOCK_TASK_FEATURE_NONE;
            }
        }
        boolean tilesClosed = KioskSchoolHours.tilesClosed(settings.config().mode(),
                ClassroomStore.readSchoolHours(context), SchoolClock.now(), ClassroomStore.readOverrideUntil(context));
        return KioskReadback.check(settings.state(), settings.config(), validation.valid(),
                context.getPackageName(), new KioskReadback.Observed(
                        lockTask, hostEnabled, homeIsHost, actualFeatures, expectedFeatures), tilesClosed);
    }

    /**
     * The remote pass's kiosk step: brings lock task, its features and HOME in line
     * with the kiosk the journal projected, then proves it with {@link KioskReadback}
     * (lock task packages, features, HOME resolution and the host component).
     *
     * <p>The kiosk in the store is the committed fleet policy's, or OFF under the
     * {@code kiosk-off} recovery override, which the kiosk administrator gesture
     * reaches from inside lock task. A contained kiosk whose host is not in front
     * is brought forward, so a device that just entered kiosk shows it.
     *
     * @return {@code true} when persistent preferred activities were cleared, so
     *         the caller can re-register the managed-filtering link handlers
     */
    public static boolean reconcileRemote(Context context, DevicePolicyManager dpm, ComponentName admin,
                                          List<String> errors) {
        if (KioskConfigStore.requiresContainment(context) && !remoteKioskRecoverable(context)) {
            return releaseUnrecoverable(context, dpm, admin, errors);
        }
        boolean cleared = reconcile(context, dpm, admin, errors);
        errors.addAll(readBack(context, dpm, admin));
        startHostIfIdle(context);
        return cleared;
    }

    /**
     * Enters a contained kiosk early in a remote pass, before the steps that may
     * fail, so a committed kiosk never waits for the network read-back. Leaving a
     * kiosk is {@link #reconcileRemote}'s job.
     */
    public static boolean enterRemote(Context context, DevicePolicyManager dpm, ComponentName admin,
                                      List<String> errors) {
        if (holdsKioskToRelease(context)) {
            // kiosk-off, or a policy without a kiosk: release now, so a pass that
            // stops early never leaves HOME on a host that has nothing to show.
            return reconcile(context, dpm, admin, errors);
        }
        if (!KioskConfigStore.requiresContainment(context)) {
            return false;
        }
        if (!remoteKioskRecoverable(context)) {
            return releaseUnrecoverable(context, dpm, admin, errors);
        }
        reconcile(context, dpm, admin, errors);
        startHostIfIdle(context);
        return false;
    }

    /** Why a remote kiosk is not held: kiosk-off could not run on this device now. */
    public static final String REMOTE_RECOVERY_UNAVAILABLE = "remote-kiosk-recovery-unavailable";

    /**
     * Whether a stored kiosk may hold this device. Locally always; in remote mode
     * only while the runtime can offer kiosk-off (gate on, journal healthy and
     * converged, a recovery verifier held). Policy thread.
     */
    static boolean remoteKioskRecoverable(Context context) {
        Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
        if (!ManagementModeStore.hasCommittedRemoteIntent(app)) {
            return true;
        }
        if (!PolicyReconciliationCoordinator.isPolicyThread()) {
            // Never wait for the policy thread here: callers may hold this class's monitor
            // (which a queued policy-thread restore also takes) or be the main thread. Only
            // a cached yes counts; the queued restore and the next pass settle the rest.
            return Boolean.TRUE.equals(com.example.lockdowndpc.policy.RemotePolicyRuntime.cachedKioskRecovery());
        }
        return com.example.lockdowndpc.policy.RemotePolicyRuntime.kioskRecoveryAvailable(app);
    }

    /** Releases lock task, the kiosk HOME preference and the host, and reports why. */
    private static boolean releaseUnrecoverable(Context context, DevicePolicyManager dpm, ComponentName admin,
                                                List<String> errors) {
        errors.add(REMOTE_RECOVERY_UNAVAILABLE);
        return disableKiosk(context, dpm, admin, false, errors);
    }

    /**
     * Part of the strict local floor of a remote device that still owes the restore
     * of its committed policy after an offline administrator window that released
     * the kiosk (remote-management.md 8.4): the kiosk host is allowlisted for lock
     * task and is the persistent HOME again. Only Device Owner and package manager
     * calls are made before the first unlock; the stored HOME flag and the host
     * start wait for {@code storageUnlocked}. The host shows its unavailable screen
     * until a verified pass replaces the floor.
     *
     * @param recordHold records that the floor holds the host; runs before the HOME
     *                   preference, the lock-task allowlist and the host. A failed record
     *                   still publishes both (the host also holds while a restore is
     *                   owed), but does not start the host.
     */
    public static void holdForAdminRelock(Context context, DevicePolicyManager dpm, ComponentName admin,
                                          boolean storageUnlocked, BooleanSupplier recordHold,
                                          List<String> errors) {
        // Recorded first: a host that becomes HOME or starts reads the hold and stays contained.
        boolean held;
        try {
            held = recordHold.getAsBoolean();
        } catch (RuntimeException exception) {
            held = false;
        }
        if (!held) {
            errors.add("relock-kiosk-marker-save-failed");
        }
        setHostComponentEnabled(context, true, errors);
        String self = context.getPackageName();
        try {
            String[] current = dpm.getLockTaskPackages(admin);
            boolean allowlisted = false;
            if (current != null) {
                for (String packageName : current) {
                    allowlisted |= self.equals(packageName);
                }
            }
            // A list that already holds the host is kept: it is at least as strict.
            if (!allowlisted) {
                dpm.setLockTaskPackages(admin, new String[] {self});
            }
            if (!dpm.isLockTaskPermitted(self)) {
                errors.add("kiosk-relock-lock-task-unverified");
            }
        } catch (RuntimeException exception) {
            errors.add("kiosk-relock-lock-task:" + exception.getClass().getSimpleName());
        }
        try {
            IntentFilter filter = new IntentFilter(Intent.ACTION_MAIN);
            filter.addCategory(Intent.CATEGORY_HOME);
            filter.addCategory(Intent.CATEGORY_DEFAULT);
            dpm.addPersistentPreferredActivity(admin, filter, new ComponentName(self, HOST_ACTIVITY));
        } catch (RuntimeException exception) {
            errors.add("kiosk-relock-home:" + exception.getClass().getSimpleName());
        }
        if (!storageUnlocked) {
            return;
        }
        // Recorded so the next verified pass releases this HOME when the committed policy has no kiosk.
        if (!KioskConfigStore.isHomeRegistered(context) && !KioskConfigStore.setHomeRegistered(context, true)) {
            errors.add("kiosk-home-state-save-failed");
        }
        ActivityManager activities = context.getSystemService(ActivityManager.class);
        if (held && activities != null && activities.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE) {
            startHost(context);
        }
    }

    /** Whether a kiosk is no longer wanted but its HOME preference is still installed. */
    public static boolean holdsKioskToRelease(Context context) {
        return !KioskConfigStore.requiresContainment(context) && KioskConfigStore.isHomeRegistered(context);
    }

    /**
     * Stores the committed fleet policy's kiosk, validated beforehand by
     * {@code LocalPolicyDocument.kioskPlan} with the console's rules.
     *
     * <p>A fleet policy states the whole target, so there is no "keep the current
     * lock state": a kiosk profile is entered ({@code ACTIVE}) unless the policy says
     * {@code locked: false}, which only arms it. Written with the
     * {@code CommittedPolicy} authority on the policy thread. Every pass
     * re-projects, and only a change is audited.
     */
    public static boolean projectRemote(Context context, AdminAuthority authority, KioskConfig config,
                                        KioskPresentation presentation, boolean locked) {
        KioskState state = config.mode() == KioskMode.OFF ? KioskState.OFF
                : locked ? KioskState.ACTIVE : KioskState.ARMED;
        String siteUrl = config.mode() == KioskMode.SINGLE_SITE ? config.siteUrl() : "";
        KioskConfigStore.Settings before = KioskConfigStore.read(context);
        KioskPresentation previous = KioskConfigStore.readPresentation(context);
        if (!AuthorizedPolicyWriter.commitRemoteKioskChange(context, authority,
                () -> KioskConfigStore.writePresentation(context, presentation)
                        && KioskConfigStore.writeConfig(context, config, siteUrl, state))) {
            return false;
        }
        if (!before.config().equals(config) || before.state() != state || !previous.equals(presentation)) {
            auditConfigured(context, config,
                    validate(context, config));
        }
        return true;
    }

    /**
     * Brings the kiosk host forward when kiosk must contain the device and nothing
     * holds lock task yet. A device owner may start an activity from the background.
     */
    private static void startHostIfIdle(Context context) {
        if (KioskConfigStore.readState(context) != KioskState.ACTIVE) {
            return;
        }
        ActivityManager activities = context.getSystemService(ActivityManager.class);
        if (activities == null || activities.getLockTaskModeState() != ActivityManager.LOCK_TASK_MODE_NONE) {
            return;
        }
        startHost(context);
    }

    /**
     * Applies school hours to an active multi-site kiosk's app tiles now: the
     * school-hours alarm, a change of the hours, or an override. Run it on the
     * policy thread. Only the lock task allowlist is re-applied; the rest of
     * the kiosk waits for the next full policy pass.
     */
    public static void reconcileSchoolHours(Context context) {
        // One instant for the allowlist and the next alarm.
        Instant now = SchoolClock.now();
        KioskConfigStore.Settings settings = KioskConfigStore.read(context);
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        // ACTIVE or FAULT, as in reconcile(): a faulted kiosk still holds lock
        // task, and its held-back opening is reported and retried there.
        if (!KioskConfigStore.isContainmentState(settings.state())
                || settings.config().mode() != KioskMode.MULTI_SITE
                || dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            SchoolHoursScheduler.armAfterPass(context, now);
            return;
        }
        List<String> errors = new ArrayList<>();
        applyLockTaskPackages(context, dpm, LockdownAdminReceiver.componentName(context), settings, now, errors);
        if (!errors.isEmpty()) {
            Log.w(TAG, "School hours lock task: " + String.join(", ", errors));
        }
    }

    /** Brings the kiosk host to the front. A device owner may start an activity from the background. */
    /** @return false when Android refused the start (HOME still resolves to the host) */
    private static boolean startHost(Context context) {
        try {
            context.startActivity(new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_HOME)
                    .setComponent(new ComponentName(context.getPackageName(), HOST_ACTIVITY))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED));
            return true;
        } catch (RuntimeException refused) {
            // HOME already resolves to the host, so the next HOME press or boot shows it.
            Log.w(TAG, "Kiosk host start refused: " + refused.getClass().getSimpleName());
            return false;
        }
    }

    /** Records the last visibility pass for later kiosk cleanup. */
    public static boolean recordEscapeSurfaceState(Context context, boolean hidden) {
        return KioskConfigStore.setEscapeSurfaceHidingApplied(context, hidden);
    }

    private static boolean disableKiosk(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            boolean kioskOff,
            List<String> errors
    ) {
        boolean cleared = false;
        KioskDeviceControls.forget(context);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                // Drop the feature set first, while the lock-task allowlist and the
                // kiosk HOME preference are both still in place. Single-app kiosk
                // may have HOME enabled, and HOME must never outlive the launcher
                // registration it depends on.
                dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
            } catch (RuntimeException ignored) {
                // Features are only meaningful while packages are allowlisted.
            }
        }
        if (KioskConfigStore.isHomeRegistered(context)) {
            try {
                // Persistent preferred activities can only be cleared per package,
                // so the caller re-registers the managed-filtering link handlers.
                dpm.clearPackagePersistentPreferredActivities(admin, context.getPackageName());
                if (!KioskConfigStore.setHomeRegistered(context, false)) {
                    errors.add("kiosk-home-state-save-failed");
                }
                cleared = true;
            } catch (RuntimeException exception) {
                errors.add("kiosk-home-clear:" + exception.getClass().getSimpleName());
            }
        }
        releaseLockTask(context, dpm, admin, kioskOff, errors);
        setHostComponentEnabled(context, false, errors);
        return cleared;
    }

    private static void releaseLockTask(Context context, DevicePolicyManager dpm,
                                        ComponentName admin, boolean kioskOff, List<String> errors) {
        boolean alreadyEmpty = false;
        if (kioskOff) {
            try {
                alreadyEmpty = lockTaskListIsEmpty(dpm, admin);
            } catch (RuntimeException ignored) {
                // A failed pre-read cannot justify accepting a refused write.
            }
        }
        boolean clearRefused = false;
        try {
            dpm.setLockTaskPackages(admin, new String[0]);
        } catch (RuntimeException exception) {
            if (!alreadyEmpty) {
                errors.add("kiosk-lock-task-release:" + exception.getClass().getSimpleName());
                return;
            }
            // Some platforms refuse a redundant clear. Verify the full list below.
            clearRefused = true;
        }
        try {
            if ((clearRefused && !lockTaskListIsEmpty(dpm, admin))
                    || dpm.isLockTaskPermitted(context.getPackageName())) {
                errors.add("kiosk-lock-task-release-unverified");
            }
        } catch (RuntimeException exception) {
            errors.add("kiosk-lock-task-release:" + exception.getClass().getSimpleName());
        }
    }

    private static boolean lockTaskListIsEmpty(DevicePolicyManager dpm, ComponentName admin) {
        String[] packages = dpm.getLockTaskPackages(admin);
        return packages != null && packages.length == 0;
    }

    private static void applyLockTaskPackages(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            KioskConfigStore.Settings settings,
            Instant now,
            List<String> errors
    ) {
        LinkedHashSet<String> packages = new LinkedHashSet<>();
        // The DPC host stays allowlisted so the kiosk host, its safe error state
        // and the administrator PIN screen remain reachable for recovery.
        packages.add(context.getPackageName());
        // An active single-app target, or the app tiles of an active multi-site
        // kiosk. Lock task refuses any other package as a new task; within an
        // app tile's own task, reconcileTileContainment is what keeps browsers,
        // stores and social apps out. Tiles are permitted only once that holds.
        // Outside school hours the app tiles are closed: lock task stops
        // permitting them, which ends a tile that is open in its own task.
        // The allowlist and the next school-hours alarm come from the same
        // instant, so a pass that straddles closing time cannot leave the
        // tiles open while its alarm moves on to the next opening.
        boolean tilesClosed = KioskSchoolHours.tilesClosed(settings.config().mode(),
                ClassroomStore.readSchoolHours(context), now, ClassroomStore.readOverrideUntil(context));
        List<String> apps = allowedLockTaskApps(context, settings);
        if (settings.config().mode() != KioskMode.MULTI_SITE
                || KioskConfigStore.isTileContainmentVerified(context)) {
            packages.addAll(KioskSchoolHours.permittedTiles(apps, tilesClosed));
        } else if (!apps.isEmpty()) {
            errors.add("kiosk-app-tiles-withheld:containment-unverified");
        }
        String[] allowlist = packages.toArray(new String[0]);
        String[] before = null;
        try {
            before = dpm.getLockTaskPackages(admin);
        } catch (RuntimeException unreadable) {
            // Unknown: every configured tile is still read back as withdrawn below,
            // and the host's return is confirmed as if a tile had been open.
        }
        boolean multiSite = settings.config().mode() == KioskMode.MULTI_SITE;
        // The first school-hours problem of this pass; null only when the
        // allowlist reads back exactly as written and, at a closing, the host
        // and its resting screen are confirmed in front.
        String problem = null;
        boolean written = false;
        try {
            dpm.setLockTaskPackages(admin, allowlist);
            written = true;
        } catch (RuntimeException exception) {
            errors.add("kiosk-lock-task-packages:" + exception.getClass().getSimpleName());
            problem = tilesClosed ? "close-failed" : "lock-task-write-failed";
        }
        if (written) {
            problem = verifyLockTaskPackages(context, dpm, admin, settings, packages, before, tilesClosed, errors);
        }
        if (multiSite && !tilesClosed && problem == null) {
            // Open (school hours or an administrator override): every configured
            // tile must be back, not only the ones that survived filtering. The
            // status readback expects the configured list, so a tile withheld
            // (containment unverified) or refused before the write is reported
            // and the retry stays armed rather than recorded as applied.
            List<String> notOpened = KioskSchoolHours.notOpened(
                    settings.config().pinnedPackages(), packages, tilesClosed);
            if (!notOpened.isEmpty()) {
                for (String packageName : notOpened) {
                    errors.add("kiosk-school-hours-tile-not-opened:" + packageName);
                }
                problem = "open-withheld";
            }
        }
        if (multiSite && !tilesClosed && settings.state() == KioskState.FAULT
                && (problem == null || "open-withheld".equals(problem))) {
            // The kiosk is in its safe error state (a configured tile failed
            // validation, such as after an app update): the opening is held
            // back, and the reason is what the status readback reports.
            problem = openFaultProblem(settings.faultReason());
        }
        // A closing that may have ended an open tile counts only once the host
        // reports its resting (or safe error) screen shown. Nothing else
        // confirms it: another Device Guard screen in front, the host still on
        // the sites, or a screen that is off all keep the retry armed.
        boolean tileMayHaveBeenOpen = !settings.config().apps().isEmpty() || before == null
                || KioskSchoolHours.withdrawsTile(before, packages, context.getPackageName());
        if (tilesClosed && tileMayHaveBeenOpen && problem == null && !KioskHostActivity.closedScreenInFront()) {
            problem = CLOSE_HOST_UNCONFIRMED;
        }
        boolean startHostNow = tilesClosed && problem != null && !KioskHostActivity.closedScreenInFront()
                && !(CLOSE_HOST_UNCONFIRMED.equals(problem) && hostStartDeferred(context, dpm, admin, packages));
        if (multiSite) {
            // A problem is reported in the status readback and retried shortly.
            // Recorded before the host is started, so the host's resume sees it
            // pending and confirms the closing at once.
            if (problem != null && problem.startsWith(OPEN_FAULT)) {
                SchoolHoursScheduler.recordOpeningFaulted(context, now, problem);
            } else {
                SchoolHoursScheduler.recordApplied(context, now, problem);
            }
            if (CLOSE_HOST_UNCONFIRMED.equals(problem) && KioskHostActivity.closedScreenInFront()) {
                // The host showed its resting screen while this pass ran, and its
                // resume may have looked before the problem above was recorded.
                startHostNow = false;
                SchoolHoursScheduler.recordApplied(context, now, null);
            }
        }
        if (startHostNow) {
            // An app tile may still be open, or the resting screen is not yet
            // confirmed shown: bring the host and its resting screen forward.
            // Its resume re-runs this check, and the retry alarm runs it again.
            if (!startHost(context)) {
                errors.add("kiosk-school-hours-host-start-refused");
            }
        }
        // Every kiosk pass re-arms the next opening or closing, from the same instant.
        SchoolHoursScheduler.armAfterPass(context, now);
    }

    /**
     * The packages to suspend, with the active WebView provider last: when it
     * is a browser (Chrome on many Android 8/9 builds) its suspension
     * force-stops it and Android kills this process too if it has loaded the
     * WebView, so everything else is contained (and recorded) first. The
     * restarted kiosk host runs the pass again and finds it suspended.
     */
    private static List<String> suspendOrder(Set<String> suspend) {
        List<String> order = new ArrayList<>(new java.util.TreeSet<>(suspend));
        String provider = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                android.content.pm.PackageInfo current = android.webkit.WebView.getCurrentWebViewPackage();
                provider = current == null ? null : current.packageName;
            } catch (RuntimeException unknown) {
                // Unknown provider: the plain order.
            }
        }
        if (provider != null && order.remove(provider)) {
            order.add(provider);
        }
        return order;
    }

    private static boolean isSuspendedQuietly(DevicePolicyManager dpm, ComponentName admin, String packageName) {
        try {
            return dpm.isPackageSuspended(admin, packageName);
        } catch (PackageManager.NameNotFoundException | RuntimeException unknown) {
            return false;
        }
    }

    /**
     * Reads the lock task allowlist back after it was written: it must equal
     * {@code expected} exactly (nothing missing, nothing extra) and lock task
     * must permit each entry; at a closing, every tile and every package of
     * the previous allowlist must no longer be permitted.
     *
     * @return the school-hours problem, or null when it all verified
     */
    private static String verifyLockTaskPackages(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            KioskConfigStore.Settings settings,
            Set<String> expected,
            String[] before,
            boolean tilesClosed,
            List<String> errors
    ) {
        String failure = tilesClosed ? "close-unverified" : "open-unverified";
        String problem = null;
        try {
            String[] after = dpm.getLockTaskPackages(admin);
            Set<String> actual = new LinkedHashSet<>(after == null ? List.of() : List.of(after));
            if (!actual.equals(expected)) {
                Set<String> missing = new LinkedHashSet<>(expected);
                missing.removeAll(actual);
                Set<String> extra = new LinkedHashSet<>(actual);
                extra.removeAll(expected);
                for (String packageName : missing) {
                    errors.add("kiosk-lock-task-missing:" + packageName);
                }
                for (String packageName : extra) {
                    errors.add("kiosk-lock-task-extra:" + packageName);
                }
                problem = failure;
            }
            for (String packageName : expected) {
                if (!dpm.isLockTaskPermitted(packageName)) {
                    errors.add("kiosk-lock-task-not-permitted:" + packageName);
                    problem = problem == null ? failure : problem;
                }
            }
            if (tilesClosed) {
                // A closing is read back too: every tile must really be gone from lock task.
                for (String packageName : KioskSchoolHours.withdrawn(before,
                        settings.config().pinnedPackages(), expected, context.getPackageName())) {
                    if (dpm.isLockTaskPermitted(packageName)) {
                        errors.add("kiosk-school-hours-tile-still-permitted:" + packageName);
                        problem = problem == null ? failure : problem;
                    }
                }
            }
        } catch (RuntimeException unreadable) {
            errors.add("kiosk-lock-task-readback:" + unreadable.getClass().getSimpleName());
            problem = "readback-failed";
        }
        return problem;
    }

    /**
     * Whether, at a closing that is not yet confirmed, starting the host is
     * held back: lock task is LOCKED to an allowlist that holds this app
     * alone, so no other app's task can be in front, and either the screen is
     * off (the host renders the resting screen when it comes on, and its
     * resume confirms the closing) or another Device Guard screen, not the
     * kiosk host, is resumed (an administrator opened the console from the
     * resting screen; it is not pulled away). The closing is still not
     * recorded as applied: its retry stays armed until the resting screen is
     * shown.
     */
    private static boolean hostStartDeferred(
            Context context, DevicePolicyManager dpm, ComponentName admin, Set<String> allowlist) {
        if (!allowlist.equals(Set.of(context.getPackageName()))) {
            return false;
        }
        try {
            android.os.PowerManager power = context.getSystemService(android.os.PowerManager.class);
            ActivityManager activities = context.getSystemService(ActivityManager.class);
            return power != null && activities != null
                    && KioskSchoolHours.hostStartDeferred(
                            activities.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_LOCKED
                                    && Set.of(context.getPackageName()).equals(
                                            Set.of(dpm.getLockTaskPackages(admin))),
                            power.isInteractive(),
                            KioskHostActivity.ownScreenInFront(),
                            KioskHostActivity.hostInFront());
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * Applies the minimal lock-task feature set, plus HOME where
     * {@link KioskRecoveryPolicy#allowHomeKey} says the recovery route needs it.
     *
     * <p>Never leaves the device on an unknown feature set. If the platform
     * refuses HOME — the documented outcome when it sees no launcher it can use —
     * the minimal set is reapplied and the refusal is reported, so the console
     * says the profile was recorded but not fully confirmed rather than implying
     * a recovery route that is not there.
     */
    private static void applyLockTaskFeatures(
            DevicePolicyManager dpm,
            ComponentName admin,
            int desired,
            List<String> errors
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            // Android 8.0/8.1 have no feature selector; lock task uses the legacy
            // behaviour (no Home, no Overview, no notification shade expansion).
            // Single-app recovery there is only reachable once the pinned app is
            // closed, which is what kiosk_recovery_single_app says in as many words.
            return;
        }
        if (setLockTaskFeaturesVerified(dpm, admin, desired, errors)) {
            return;
        }
        if ((desired & DevicePolicyManager.LOCK_TASK_FEATURE_HOME) == 0) {
            return;
        }
        // HOME refused: keep the status bar and power menu, drop only HOME.
        errors.add("kiosk-lock-task-home-unavailable");
        if (!setLockTaskFeaturesVerified(dpm, admin,
                desired & ~DevicePolicyManager.LOCK_TASK_FEATURE_HOME, errors)) {
            try {
                dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
            } catch (RuntimeException exception) {
                errors.add("kiosk-lock-task-features:" + exception.getClass().getSimpleName());
            }
        }
    }

    /** Sets {@code features} and reads the bitmask back; reports a mismatch. */
    @androidx.annotation.RequiresApi(Build.VERSION_CODES.P)
    private static boolean setLockTaskFeaturesVerified(
            DevicePolicyManager dpm, ComponentName admin, int features, List<String> errors) {
        try {
            dpm.setLockTaskFeatures(admin, features);
            int actual = dpm.getLockTaskFeatures(admin);
            if (actual == features) {
                return true;
            }
            errors.add("kiosk-lock-task-features-unverified:" + features + "!=" + actual);
        } catch (RuntimeException exception) {
            errors.add("kiosk-lock-task-features:" + exception.getClass().getSimpleName());
        }
        return false;
    }

    /**
     * Stores how the kiosk looks and which system surfaces stay available
     * (status bar, power menu). Requires the same authority as a kiosk change
     * and is validated against the stored sites; an active kiosk is updated in
     * place, without re-arming.
     */
    public static synchronized Result requestPresentation(
            Context context,
            KioskPresentation presentation,
            AdminAuthority authority,
            Consumer<Boolean> onPolicyReconciled
    ) {
        Context app = context.getApplicationContext();
        KioskConfigStore.Settings settings = KioskConfigStore.read(app);
        if (!AdminAuthority.permitsKiosk(app, authority)) {
            return settle(Result.denied(settings.state(), "admin-authentication-required"), onPolicyReconciled);
        }
        List<String> problems = presentationProblems(app, settings.config(), presentation);
        if (!problems.isEmpty()) {
            return settle(new Result(false, settings.state(), "invalid-presentation", problems),
                    onPolicyReconciled);
        }
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority,
                () -> KioskConfigStore.writePresentation(app, presentation))) {
            return settle(Result.denied(settings.state(), "kiosk-save-failed"), onPolicyReconciled);
        }
        AuditLog.append(app, AuditEvent.KIOSK_CONFIGURED, app.getString(
                R.string.audit_kiosk_presentation,
                app.getString(presentation.statusBarEnabled(settings.config().mode()) ? R.string.audit_value_on : R.string.audit_value_off),
                app.getString(presentation.powerMenuEnabled(settings.config().mode()) ? R.string.audit_value_on : R.string.audit_value_off),
                app.getString(switch (presentation.siteHeader()) {
                    case COMPACT -> R.string.audit_header_compact;
                    case HIDDEN -> R.string.audit_header_hidden;
                    default -> R.string.audit_header_auto_hide;
                })));
        return applyNow(app, settings.state(), "presented", onPolicyReconciled);
    }

    /**
     * Changes the administrator sheet's settings (brightness, media volume) from
     * inside a running kiosk: stores them as the kiosk's {@code kiosk.brightness}
     * and {@code kiosk.volume}, exactly the fields a policy document sets, and
     * applies them to the device now. Needs the same authority as any kiosk
     * change; never re-arms, leaves lock task or runs a policy pass.
     *
     * @return the stored result; {@code errors} names a device refusal
     */
    public static synchronized Result requestControls(
            Context context,
            java.util.function.UnaryOperator<KioskPresentation.Controls> change,
            AdminAuthority authority
    ) {
        Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
        KioskConfigStore.Settings settings = KioskConfigStore.read(app);
        if (!AdminAuthority.permitsKiosk(app, authority)) {
            return Result.denied(settings.state(), "admin-authentication-required");
        }
        if (!KioskConfigStore.isContainmentState(settings.state())) {
            return Result.denied(settings.state(), "kiosk-not-active");
        }
        // The one field the sheet changed is merged into what is stored now, so a
        // policy written since the sheet opened is not overwritten.
        KioskPresentation next = KioskConfigStore.readPresentation(app).withControls(
                change.apply(KioskConfigStore.readPresentation(app).controls()));
        List<String> problems = presentationProblems(app, settings.config(), next);
        if (!problems.isEmpty()) {
            return new Result(false, settings.state(), "invalid-presentation", problems);
        }
        if (!AuthorizedPolicyWriter.commitKioskChange(app, authority,
                () -> KioskConfigStore.writePresentation(app, next))) {
            return Result.denied(settings.state(), "kiosk-save-failed");
        }
        List<String> errors = new ArrayList<>();
        DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())) {
            errors.add("not-device-owner");
        } else {
            errors.addAll(KioskDeviceControls.reconcile(app, dpm, LockdownAdminReceiver.componentName(app)));
        }
        return new Result(errors.isEmpty(), settings.state(), errors.isEmpty() ? "controls" : "controls-not-applied",
                errors);
    }

    /** Validation of a presentation against a configuration's sites and origins. */
    public static List<String> presentationProblems(
            Context context, KioskConfig config, KioskPresentation presentation) {
        if (presentation == null) {
            return List.of("presentation:missing");
        }
        KioskConfigValidator.Validation validation = validate(context, config);
        int siteCount = config.mode() == KioskMode.MULTI_SITE ? config.sites().size()
                : config.mode() == KioskMode.SINGLE_SITE ? 1 : 0;
        return presentation.validate(siteCount, validation.allowedOrigins());
    }

    /**
     * Installs the kiosk HOME preference.
     *
     * @return {@code true} when this DPC is now the persistent HOME host, which is
     *         the precondition {@link KioskRecoveryPolicy#allowHomeKey} checks
     *         before the HOME key is handed back to a single-app kiosk
     */
    private static boolean registerHome(
            Context context,
            DevicePolicyManager dpm,
            ComponentName admin,
            List<String> errors
    ) {
        ComponentName host = new ComponentName(context.getPackageName(), HOST_ACTIVITY);
        try {
            IntentFilter filter = new IntentFilter(Intent.ACTION_MAIN);
            filter.addCategory(Intent.CATEGORY_HOME);
            filter.addCategory(Intent.CATEGORY_DEFAULT);
            dpm.addPersistentPreferredActivity(admin, filter, host);
            if (!KioskConfigStore.setHomeRegistered(context, true)) {
                errors.add("kiosk-home-state-save-failed");
                return false;
            }
            return true;
        } catch (RuntimeException exception) {
            errors.add("kiosk-home-register:" + exception.getClass().getSimpleName());
            return false;
        }
    }

    private static void setHostComponentEnabled(
            Context context,
            boolean enabled,
            List<String> errors
    ) {
        ComponentName component = new ComponentName(context.getPackageName(), HOST_ACTIVITY);
        int state = enabled
                ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
        try {
            context.getPackageManager().setComponentEnabledSetting(
                    component, state, PackageManager.DONT_KILL_APP
            );
            if (context.getPackageManager().getComponentEnabledSetting(component) != state) {
                errors.add("kiosk-host-component-unverified");
            }
        } catch (RuntimeException exception) {
            Log.e(TAG, "Kiosk host component update failed", exception);
            errors.add("kiosk-host-component:" + exception.getClass().getSimpleName());
        }
    }

    private static String faultReason(KioskConfigValidator.Validation validation) {
        return validation.valid() ? "" : String.join(", ", validation.errors());
    }
}
