package com.example.lockdowndpc.classroom;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Log;

import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The school-hours alarm: a wall-clock alarm at the next opening, closing or
 * end of an administrator override. When it fires, the kiosk's app tiles are
 * re-checked against the hours on the policy thread, so an app tile that is
 * open at closing time is closed then and the resting screen is in front.
 *
 * <p>It shares {@link SessionResetScheduler.SessionResetReceiver} (not
 * exported) and is re-armed in the same places as the nightly clear: a
 * setting change, a reboot, an app update, a clock or time zone change, and
 * every kiosk policy pass.
 *
 * <p><b>Exact when allowed.</b> The alarm is {@code setExactAndAllowWhileIdle}
 * whenever exact alarms are permitted (always below Android 12, otherwise when
 * {@link AlarmManager#canScheduleExactAlarms()} is true), so closing happens at
 * closing time, in Doze too. Without that permission it falls back to
 * {@code setWindow}, which Android may deliver several minutes late; that
 * fallback is recorded and reported by the kiosk status readback
 * ({@link #statusProblems}) so an administrator can grant "Alarms and
 * reminders". Android cancels an exact alarm when that permission is revoked
 * without telling the app, so the permission is re-checked on every policy
 * pass and kiosk restore ({@link #recheckExactAlarm}) and the readback never
 * trusts a recorded EXACT alone.
 *
 * <p><b>One snapshot.</b> A kiosk pass computes the lock task allowlist and the
 * next alarm from the same instant ({@link #armAfterPass}). A re-arm that does
 * not apply the hours ({@link #schedule}) starts from the last applied instant,
 * so a closing that passed since then fires at once instead of being replaced
 * by the next opening.
 */
public final class SchoolHoursScheduler {
    public static final String ACTION_BOUNDARY = "com.example.lockdowndpc.action.SCHOOL_HOURS_BOUNDARY";

    /** The fallback window when exact alarms are not permitted. */
    static final long WINDOW_MILLIS = 60L * 1_000L;
    /** How soon a closing or opening that did not verify is tried again. */
    public static final long RETRY_MILLIS = 60L * 1_000L;
    /** The longest wait between retries of an opening held back by a kiosk fault. */
    public static final long MAX_FAULT_RETRY_MILLIS = 15L * 60L * 1_000L;
    private static final int REQUEST_CODE = 0x53484253;
    private static final int RETRY_REQUEST_CODE = 0x53484254;
    private static final String TAG = "SchoolHours";

    private static final String PREFS = "school_hours_alarm";
    private static final String KEY_MODE = "mode";
    private static final String KEY_TRIGGER = "trigger";
    private static final String KEY_EVALUATED_AT = "evaluated_at";
    private static final String KEY_APPLY_ERROR = "apply_error";
    private static final String KEY_RETRY_ATTEMPTS = "retry_attempts";
    private static final String KEY_RETRY_AT = "retry_at";

    /** How the last school-hours alarm was armed. */
    public enum AlarmMode {
        /** No alarm: the switch is off. */
        OFF,
        EXACT,
        /** {@code setWindow}: exact alarms are not permitted, so it may fire late. */
        INEXACT,
        /** Android refused the alarm. */
        REFUSED;

        String wire() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** The last armed alarm: its trigger (wall clock millis, -1 for none) and how it was armed. */
    public record Armed(long triggerMillis, AlarmMode mode) {}

    private SchoolHoursScheduler() {}

    /**
     * Re-arms the next school-hours change without applying the hours (a
     * reboot, an update, a clock change, an exact-alarm permission change).
     * Counts from the last instant the hours were applied, never later, so a
     * boundary that passed since is not skipped: its alarm fires at once and
     * the kiosk pass it triggers applies it.
     */
    public static void schedule(Context context) {
        Context app = context.getApplicationContext();
        Instant now = SchoolClock.now();
        long evaluated = prefs(app).getLong(KEY_EVALUATED_AT, -1L);
        Instant from = evaluated >= 0L && evaluated < now.toEpochMilli() ? Instant.ofEpochMilli(evaluated) : now;
        arm(app, from);
    }

    /**
     * Arms the next change after {@code now}, the same instant the kiosk pass
     * computed its lock task allowlist from, and records it as applied.
     */
    public static AlarmMode armAfterPass(Context context, Instant now) {
        Context app = context.getApplicationContext();
        prefs(app).edit().putLong(KEY_EVALUATED_AT, now.toEpochMilli()).apply();
        return arm(app, now);
    }

    private static AlarmMode arm(Context app, Instant from) {
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        if (alarms == null) {
            record(app, -1L, AlarmMode.REFUSED);
            return AlarmMode.REFUSED;
        }
        PendingIntent operation = operation(app, REQUEST_CODE);
        ZonedDateTime next = ClassroomStore.readSchoolHours(app)
                .nextChange(from, ClassroomStore.readOverrideUntil(app));
        if (next == null) {
            alarms.cancel(operation);
            record(app, -1L, AlarmMode.OFF);
            return AlarmMode.OFF;
        }
        long trigger = next.toInstant().toEpochMilli();
        AlarmMode mode = set(alarms, trigger, operation);
        record(app, trigger, mode);
        return mode;
    }

    /** Exact when permitted, the window otherwise. */
    private static AlarmMode set(AlarmManager alarms, long trigger, PendingIntent operation) {
        if (exactPermitted(alarms)) {
            try {
                alarms.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, trigger, operation);
                return AlarmMode.EXACT;
            } catch (SecurityException revoked) {
                // Revoked since the check: the window below.
            }
        }
        try {
            alarms.setWindow(AlarmManager.RTC_WAKEUP, trigger, WINDOW_MILLIS, operation);
            return AlarmMode.INEXACT;
        } catch (RuntimeException refused) {
            Log.w(TAG, "School hours alarm refused: " + refused.getClass().getSimpleName());
            return AlarmMode.REFUSED;
        }
    }

    private static boolean exactPermitted(AlarmManager alarms) {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.S || alarms.canScheduleExactAlarms();
    }

    /**
     * Re-checks the exact-alarm permission against how the alarm was last
     * armed, and re-arms when they differ. Android cancels exact alarms when
     * "Alarms and reminders" is revoked without sending the permission-change
     * broadcast, so a recorded {@link AlarmMode#EXACT} is never trusted on its
     * own: every policy pass and kiosk restore calls this, and a revoked
     * permission re-arms the {@code setWindow} fallback (reported by
     * {@link #statusProblems}). A permission granted since an inexact arm
     * re-arms exact.
     *
     * @return true when the alarm was re-armed
     */
    public static boolean recheckExactAlarm(Context context) {
        Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
        AlarmMode recorded = lastArmed(app).mode();
        if (recorded != AlarmMode.EXACT && recorded != AlarmMode.INEXACT) {
            return false;
        }
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        boolean exact;
        try {
            exact = alarms != null && exactPermitted(alarms);
        } catch (RuntimeException unreadable) {
            exact = false;
        }
        if (exact == (recorded == AlarmMode.EXACT)) {
            return false;
        }
        Log.w(TAG, "Exact alarm permission changed (recorded " + recorded.wire() + "): re-arming");
        schedule(app);
        return true;
    }

    /**
     * The mode the alarm effectively has now: a recorded EXACT whose permission
     * has since been revoked has been cancelled by Android and counts as
     * inexact until it is re-armed.
     */
    static AlarmMode effectiveMode(Context context) {
        AlarmMode recorded = lastArmed(context).mode();
        if (recorded != AlarmMode.EXACT) {
            return recorded;
        }
        AlarmManager alarms = context.getApplicationContext().getSystemService(AlarmManager.class);
        try {
            return alarms != null && exactPermitted(alarms) ? AlarmMode.EXACT : AlarmMode.INEXACT;
        } catch (RuntimeException unreadable) {
            return AlarmMode.INEXACT;
        }
    }

    /**
     * Records how the hours were last applied to the app tiles: null when the
     * write verified, otherwise the first problem. A problem arms a retry in
     * {@link #RETRY_MILLIS}; success cancels a pending one.
     */
    public static void recordApplied(Context context, Instant now, String problem) {
        Context app = context.getApplicationContext();
        SharedPreferences.Editor editor = prefs(app).edit().remove(KEY_RETRY_ATTEMPTS);
        if (problem == null) {
            editor.remove(KEY_APPLY_ERROR).remove(KEY_RETRY_AT).apply();
            AlarmManager alarms = app.getSystemService(AlarmManager.class);
            if (alarms != null) {
                alarms.cancel(operation(app, RETRY_REQUEST_CODE));
            }
            return;
        }
        armRetry(app, editor, problem, now.toEpochMilli() + RETRY_MILLIS);
    }

    /**
     * Records an opening held back because the kiosk is in its safe error
     * state (a configured tile no longer validates, such as after an app
     * update). The retry stays armed, backing off from {@link #RETRY_MILLIS}
     * up to {@link #MAX_FAULT_RETRY_MILLIS}, rather than waiting for the next
     * school-hours change; a pass without this problem resets the backoff.
     */
    public static void recordOpeningFaulted(Context context, Instant now, String problem) {
        Context app = context.getApplicationContext();
        int attempts = prefs(app).getInt(KEY_RETRY_ATTEMPTS, 0);
        SharedPreferences.Editor editor = prefs(app).edit()
                .putInt(KEY_RETRY_ATTEMPTS, Math.min(attempts + 1, 30));
        armRetry(app, editor, problem, now.toEpochMilli() + faultRetryDelayMillis(attempts));
    }

    /** The wait before fault retry number {@code attempts} (0 first): doubling, bounded. */
    public static long faultRetryDelayMillis(int attempts) {
        long delay = RETRY_MILLIS;
        for (int i = 0; i < attempts && delay < MAX_FAULT_RETRY_MILLIS; i++) {
            delay *= 2L;
        }
        return Math.min(delay, MAX_FAULT_RETRY_MILLIS);
    }

    private static void armRetry(Context app, SharedPreferences.Editor editor, String problem, long trigger) {
        editor.putString(KEY_APPLY_ERROR, problem).putLong(KEY_RETRY_AT, trigger).apply();
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        if (alarms != null) {
            set(alarms, trigger, operation(app, RETRY_REQUEST_CODE));
        }
    }

    /** When the pending retry is due (wall clock millis), or -1 when none is pending. */
    public static long pendingRetryMillis(Context context) {
        SharedPreferences preferences = prefs(context.getApplicationContext());
        return preferences.getString(KEY_APPLY_ERROR, null) == null ? -1L : preferences.getLong(KEY_RETRY_AT, -1L);
    }

    /** The problem of the last closing or opening that did not verify (a retry is armed), or null. */
    public static String pendingProblem(Context context) {
        return prefs(context.getApplicationContext()).getString(KEY_APPLY_ERROR, null);
    }

    /** Whether the last closing or opening did not verify (a retry is armed). */
    public static boolean applyProblemPending(Context context) {
        return pendingProblem(context) != null;
    }

    /** The last armed alarm, as recorded. */
    public static Armed lastArmed(Context context) {
        SharedPreferences preferences = prefs(context.getApplicationContext());
        AlarmMode mode;
        try {
            mode = AlarmMode.valueOf(preferences.getString(KEY_MODE, AlarmMode.OFF.name()));
        } catch (IllegalArgumentException unknown) {
            mode = AlarmMode.REFUSED;
        }
        return new Armed(preferences.getLong(KEY_TRIGGER, -1L), mode);
    }

    /**
     * Status readback for a kiosk whose app tiles follow school hours: an alarm
     * that is not exact (closing may be late), and a closing or opening that
     * did not verify. Empty when neither.
     */
    public static List<String> statusProblems(Context context) {
        List<String> problems = new ArrayList<>();
        AlarmMode mode = effectiveMode(context);
        if (mode == AlarmMode.INEXACT || mode == AlarmMode.REFUSED) {
            problems.add("kiosk-school-hours:alarm-" + mode.wire());
        }
        String error = prefs(context.getApplicationContext()).getString(KEY_APPLY_ERROR, null);
        if (error != null) {
            problems.add("kiosk-school-hours:" + error);
        }
        return problems;
    }

    /**
     * The hours or an override changed, the clock moved, or the alarm fired:
     * apply the hours to the kiosk's app tiles on the policy thread, which also
     * re-arms the alarm from the same instant.
     */
    public static void onChange(Context context, Runnable completion) {
        Context app = context.getApplicationContext();
        PolicyReconciliationCoordinator.runOnPolicyThread(() -> {
            try {
                KioskController.reconcileSchoolHours(app);
            } catch (RuntimeException failed) {
                Log.w(TAG, "School hours not applied: " + failed.getClass().getSimpleName());
                schedule(app);
            } finally {
                if (completion != null) {
                    completion.run();
                }
            }
        });
    }

    private static void record(Context app, long trigger, AlarmMode mode) {
        prefs(app).edit().putLong(KEY_TRIGGER, trigger).putString(KEY_MODE, mode.name()).apply();
    }

    private static PendingIntent operation(Context app, int requestCode) {
        return PendingIntent.getBroadcast(app, requestCode,
                new Intent(app, SessionResetScheduler.SessionResetReceiver.class).setAction(ACTION_BOUNDARY),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private static SharedPreferences prefs(Context app) {
        return app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
