package com.example.lockdowndpc.classroom;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;
import android.util.Log;

import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;

import java.time.ZonedDateTime;

/**
 * The nightly clear: an inexact wall-clock alarm at the configured local time
 * (default 02:30), re-armed after every run, every setting change, a reboot,
 * an app update and a clock or time zone change. A missed clear is caught up
 * at boot or app replacement. Pending clears get a limited number of retries.
 * A screen restart or app replacement respects the stored retry deadline.
 *
 * <p><b>The OS update window.</b> The default time sits inside the default
 * 02:00-04:00 window in which Android installs system updates. The clear
 * respects it: it only deletes WebView data, holds no wake lock beyond the
 * alarm's broadcast, starts no activity, never reboots and changes no system
 * update policy, so an OTA installing in the window is neither delayed nor
 * interrupted. If the OTA reboots the tablet before the clear ran, the boot
 * catch-up runs it. {@code setWindow} needs no exact-alarm permission; in Doze
 * Android may deliver it late, which only moves a 02:30 clear later in the night.
 */
public final class SessionResetScheduler {
    public static final String ACTION_NIGHTLY = "com.example.lockdowndpc.action.SESSION_RESET_NIGHTLY";
    public static final String ACTION_CATCH_UP = "com.example.lockdowndpc.action.SESSION_RESET_CATCH_UP";

    static final String ACTION_RETRY = "com.example.lockdowndpc.action.SESSION_RESET_RETRY";

    private static final long RETRY_BASE_MILLIS = 2L * 60L * 1_000L;
    private static final long RETRY_MAX_MILLIS = 15L * 60L * 1_000L;
    private static final int RETRY_MAX_DOUBLINGS = 3;
    private static final int MAX_RETRIES = 6;
    static final long WINDOW_MILLIS = 10L * 60L * 1_000L;
    private static final int REQUEST_CODE = 0x53525354;
    private static final String TAG = "SessionReset";

    private SessionResetScheduler() {}

    /** Arms the next nightly clear, or cancels it when nightly clears are off. */
    public static void schedule(Context context) {
        Context app = context.getApplicationContext();
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        if (alarms == null) {
            return;
        }
        PendingIntent operation = PendingIntent.getBroadcast(app, REQUEST_CODE,
                new Intent(app, SessionResetReceiver.class).setAction(ACTION_NIGHTLY),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        SessionReset reset = ClassroomStore.readSessionReset(app);
        if (!reset.nightly() || !ManagementModeStore.read(app).usesLocalPolicy()) {
            alarms.cancel(operation);
            return;
        }
        long trigger = reset.nextAfter(ZonedDateTime.now()).toInstant().toEpochMilli();
        try {
            alarms.setWindow(AlarmManager.RTC_WAKEUP, trigger, WINDOW_MILLIS, operation);
        } catch (RuntimeException refused) {
            Log.w(TAG, "Nightly reset alarm refused: " + refused.getClass().getSimpleName());
        }
    }

    static long retryDeadline(long attempt) {
        int doublings = (int) Math.min(attempt - 1L, RETRY_MAX_DOUBLINGS);
        long delay = Math.min(RETRY_MAX_MILLIS, RETRY_BASE_MILLIS << doublings);
        return SystemClock.elapsedRealtime() + delay;
    }

    /**
     * Arms one fallback as soon as the pending mark is written, so a process death
     * during the clear still leaves a retry. A successful clear cancels it.
     */
    static void schedulePendingRetry(Context app) {
        try {
            AlarmManager alarms = app.getSystemService(AlarmManager.class);
            if (alarms == null) {
                return;
            }
            long attempt = ClassroomStore.readSessionClearAttempt(app);
            long retryAt = ClassroomStore.readSessionClearRetryAt(app);
            PendingIntent operation = PendingIntent.getBroadcast(app, REQUEST_CODE,
                    new Intent(app, SessionResetReceiver.class).setAction(ACTION_RETRY),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            if (attempt > 0L && attempt <= MAX_RETRIES && retryAt != 0L) {
                alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, retryAt, operation);
            } else {
                alarms.cancel(operation);
            }
        } catch (RuntimeException refused) {
            Log.w(TAG, "Session reset retry alarm refused: " + refused.getClass().getSimpleName());
        }
    }

    /** Re-arms the wall-clock alarms and catches up after a reboot or app replacement. */
    public static void onSystemEvent(Context context, String action) {
        schedule(context);
        // The school-hours alarm moves with the same clock and survives the same events.
        SchoolHoursScheduler.schedule(context);
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            // A reboot starts a new run. Elapsed times from the previous boot no longer apply.
            send(context, ACTION_CATCH_UP);
        } else if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            if (ClassroomStore.isSessionClearPending(context)) {
                catchUpPending(context);
            } else {
                send(context, ACTION_CATCH_UP);
            }
        }
    }

    /** Restores the fallback after a screen restart, respecting the existing run's retry limit. */
    public static void catchUpPending(Context context) {
        if (ClassroomStore.isSessionClearPending(context)) {
            send(context, ACTION_RETRY);
        }
    }

    private static void send(Context context, String action) {
        Context app = context.getApplicationContext();
        app.sendBroadcast(new Intent(app, SessionResetReceiver.class).setAction(action));
    }

    /** A pending clear has already started, independent of the current time or schedule. */
    static boolean owed(Context context) {
        return ClassroomStore.isSessionClearPending(context)
                || (ManagementModeStore.read(context).usesLocalPolicy()
                        && ClassroomStore.readSessionReset(context)
                                .missed(ZonedDateTime.now(), ClassroomStore.readLastSessionClear(context)));
    }

    /**
     * The nightly alarm, retries, catch-up and the school-hours alarm
     * ({@link SchoolHoursScheduler}). Not exported: only this app can send it.
     */
    public static final class SessionResetReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent == null ? null : intent.getAction();
            if (SchoolHoursScheduler.ACTION_BOUNDARY.equals(action)) {
                PendingResult pending = goAsync();
                SchoolHoursScheduler.onChange(context, pending::finish);
                return;
            }
            String trigger;
            if (ACTION_NIGHTLY.equals(action)) {
                schedule(context);
                if (!owed(context)) {
                    return;
                }
                trigger = SessionClear.TRIGGER_NIGHTLY;
            } else if (ACTION_RETRY.equals(action)) {
                if (!ClassroomStore.isSessionClearPending(context)) {
                    return;
                }
                long retryAt = ClassroomStore.readSessionClearRetryAt(context);
                // Older pending marks have no deadline. Resume them once with the new retry state.
                if (retryAt != 0L && ClassroomStore.readSessionClearAttempt(context) > MAX_RETRIES) {
                    return;
                }
                if (retryAt > SystemClock.elapsedRealtime()) {
                    schedulePendingRetry(context);
                    return;
                }
                trigger = SessionClear.TRIGGER_RETRY;
            } else if (ACTION_CATCH_UP.equals(action) && owed(context)) {
                trigger = SessionClear.TRIGGER_CATCH_UP;
            } else {
                return;
            }
            PendingResult pending = goAsync();
            SessionClear.clear(context, trigger, cleared -> {
                if (pending != null) {
                    pending.finish();
                }
            });
        }
    }
}
