package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.security.AdminSession;

import java.util.function.UnaryOperator;

/**
 * Saves night and work hours changes and enforces them at once.
 *
 * <p>Everything runs on the single policy thread, so a change can never
 * interleave with a reconciliation pass that is reading the schedule. The
 * session rule lives in {@link ScheduleChange}: tightening is saved without a
 * session, loosening only while {@link AdminSession#isUnlocked()} is true at the
 * write itself. A saved change is followed by a full policy pass when protection
 * is active; while protection is paused nothing is enforced, so no pass runs.
 */
public final class ScheduleController {

    /**
     * @param outcome what the write boundary decided
     * @param pass    the policy pass that enforced the change, or {@code null}
     *                when nothing was saved or protection is paused
     */
    public record Result(ScheduleChange.Outcome outcome, LockdownPolicyController.PolicyResult pass) {}

    private ScheduleController() {}

    /** The console's single switch: both windows on, or both off. */
    public static Result setEnabled(Context context, boolean enabled) {
        return update(context, current -> current.withWindowsEnabled(enabled, ScheduleStore.deviceZone()));
    }

    /** The same switch from a PIN-proven shell call ({@code localPolicy.schedule}). */
    public static Result setEnabled(Context context, AdminAuthority shell, boolean enabled) {
        return update(context, shell, current -> current.withWindowsEnabled(enabled, ScheduleStore.deviceZone()));
    }

    /** Applies {@code change} to the stored settings, read on the policy thread. */
    public static Result update(Context context, UnaryOperator<ScheduleSettings> change) {
        return update(context, null, change);
    }

    /**
     * The same change under an explicit authority: {@code null} means the console's
     * own session, a {@link AdminAuthority.ShellPin} a PIN-proven shell call
     * ({@code localPolicy.schedule}), which may loosen like an open session.
     */
    public static Result update(Context context, AdminAuthority shell, UnaryOperator<ScheduleSettings> change) {
        Context app = context.getApplicationContext();
        java.util.function.Supplier<Result> work = () -> {
            if (ManagementModeStore.read(app) != ManagementMode.LOCAL_PIN) {
                return new Result(new ScheduleChange.Outcome(
                        ScheduleChange.Status.NOT_SAVED, SchedulePolicy.Change.UNCHANGED), null);
            }
            ScheduleSettings next = change.apply(ScheduleStore.read(app));
            ScheduleChange.Outcome outcome = ScheduleChange.apply(next, new ScheduleChange.Gateway() {
                @Override
                public ScheduleSettings current() {
                    return ScheduleStore.read(app);
                }

                @Override
                public boolean sessionUnlocked() {
                    return shell != null ? AdminAuthority.permitsLocalOrShell(app, shell)
                            : AdminAuthority.localSession(app) != null;
                }

                @Override
                public boolean clockLocked() {
                    DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
                    return dpm != null && ScheduleClock.lock(app, dpm, LockdownAdminReceiver.componentName(app));
                }

                @Override
                public boolean commit(ScheduleSettings settings) {
                    return AuthorizedPolicyWriter.setSchedule(
                            app, shell != null ? shell : AdminAuthority.localSession(app), settings);
                }

                @Override
                public void audit(String line) {
                    AuditLog.append(app, AuditEvent.SCHEDULE_CHANGED, line);
                }
            });
            if (outcome.status() != ScheduleChange.Status.SAVED) {
                return new Result(outcome, null);
            }
            if (shell == null) {
                AdminSession.extend();
            }
            LockdownPolicyController.PolicyResult pass = AllowedAppsStore.isProtectionEnabled(app)
                    ? LockdownPolicyController.apply(app)
                    : null;
            return new Result(outcome, pass);
        };
        return shell instanceof AdminAuthority.ShellPin pin ? pin.onPolicyThread(work)
                : PolicyReconciliationCoordinator.callOnPolicyThread(work);
    }
}
