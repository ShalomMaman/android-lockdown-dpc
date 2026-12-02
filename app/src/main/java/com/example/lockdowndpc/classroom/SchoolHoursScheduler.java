package com.example.lockdowndpc.classroom;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;

import java.time.Instant;
import java.time.ZonedDateTime;

/**
 * The school-hours alarm: a wall-clock alarm at the next opening, closing or
 * end of an administrator override. When it fires, the kiosk's app tiles are
 * re-checked against the hours on the policy thread, so an app tile that is
 * open at closing time is closed then and the resting screen is in front.
 *
 * <p>It shares {@link SessionResetScheduler.SessionResetReceiver} (not
 * exported) and is re-armed in the same places as the nightly clear: a
 * setting change, a reboot, an app update, a clock or time zone change, and
 * every kiosk policy pass. {@code setWindow} needs no exact-alarm permission;
 * in Doze Android may deliver it late, and the next policy pass or the host
 * coming to the front applies the hours in the meantime.
 */
public final class SchoolHoursScheduler {
    public static final String ACTION_BOUNDARY = "com.example.lockdowndpc.action.SCHOOL_HOURS_BOUNDARY";

    static final long WINDOW_MILLIS = 60L * 1_000L;
    private static final int REQUEST_CODE = 0x53484253;
    private static final String TAG = "SchoolHours";

    private SchoolHoursScheduler() {}

    /** Arms the next school-hours change, or cancels the alarm while the switch is off. */
    public static void schedule(Context context) {
        Context app = context.getApplicationContext();
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        if (alarms == null) {
            return;
        }
        PendingIntent operation = PendingIntent.getBroadcast(app, REQUEST_CODE,
                new Intent(app, SessionResetScheduler.SessionResetReceiver.class).setAction(ACTION_BOUNDARY),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        ZonedDateTime next = ClassroomStore.readSchoolHours(app)
                .nextChange(Instant.now(), ClassroomStore.readOverrideUntil(app));
        if (next == null) {
            alarms.cancel(operation);
            return;
        }
        try {
            alarms.setWindow(AlarmManager.RTC_WAKEUP, next.toInstant().toEpochMilli(), WINDOW_MILLIS, operation);
        } catch (RuntimeException refused) {
            Log.w(TAG, "School hours alarm refused: " + refused.getClass().getSimpleName());
        }
    }

    /**
     * The hours or an override changed, or the alarm fired: re-arm, then apply
     * the hours to the kiosk's app tiles on the policy thread.
     */
    public static void onChange(Context context, Runnable completion) {
        Context app = context.getApplicationContext();
        schedule(app);
        PolicyReconciliationCoordinator.runOnPolicyThread(() -> {
            try {
                KioskController.reconcileSchoolHours(app);
            } catch (RuntimeException failed) {
                Log.w(TAG, "School hours not applied: " + failed.getClass().getSimpleName());
            } finally {
                if (completion != null) {
                    completion.run();
                }
            }
        });
    }
}
