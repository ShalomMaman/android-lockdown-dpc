package com.example.lockdowndpc.classroom;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;

import java.time.ZonedDateTime;

/**
 * The nightly clear: an inexact wall-clock alarm at the configured local time
 * (default 02:30), re-armed after every run, every setting change, a reboot,
 * an app update and a clock or time zone change. A clear the tablet slept or
 * was switched off through is caught up at the next boot, before a student
 * can sign in.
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

    /**
     * A reboot, an app update, or a clock or time zone change: re-arm, and after a
     * boot catch up a missed clear. The catch-up runs in {@link SessionResetReceiver}
     * so it holds its own broadcast rather than the caller's.
     */
    public static void onSystemEvent(Context context, String action) {
        schedule(context);
        // The school-hours alarm moves with the same clock and survives the same events.
        SchoolHoursScheduler.schedule(context);
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            Context app = context.getApplicationContext();
            app.sendBroadcast(new Intent(app, SessionResetReceiver.class).setAction(ACTION_CATCH_UP));
        }
    }

    /** Whether a nightly clear is owed right now. */
    static boolean owed(Context context) {
        return ManagementModeStore.read(context).usesLocalPolicy()
                && ClassroomStore.readSessionReset(context)
                        .missed(ZonedDateTime.now(), ClassroomStore.readLastSessionClear(context));
    }

    /**
     * The nightly alarm, the boot catch-up and the school-hours alarm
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
            boolean nightly = ACTION_NIGHTLY.equals(action);
            if (!nightly && !ACTION_CATCH_UP.equals(action)) {
                return;
            }
            if (!owed(context)) {
                schedule(context);
                return;
            }
            PendingResult pending = goAsync();
            try {
                SessionClear.clear(context, nightly ? SessionClear.TRIGGER_NIGHTLY : SessionClear.TRIGGER_CATCH_UP,
                        () -> {
                            schedule(context);
                            pending.finish();
                        });
            } catch (RuntimeException failed) {
                Log.w(TAG, "Nightly reset failed: " + failed.getClass().getSimpleName());
                schedule(context);
                pending.finish();
            }
        }
    }
}
