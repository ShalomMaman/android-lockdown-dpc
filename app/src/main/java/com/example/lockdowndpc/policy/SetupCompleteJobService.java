package com.example.lockdowndpc.policy;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

/**
 * Runs one policy pass as soon as Android reports setup complete.
 *
 * <p>A pass leaves the setup wizard alone while setup is incomplete
 * ({@link LockdownPackages#leftAloneDuringSetup}). Nothing else announces the end of
 * setup, so without this the wizard would stay visible until the next reboot or
 * policy change. A content-trigger job on {@code user_setup_complete} wakes when the
 * value changes; the pass then hides the wizard like any kiosk escape surface.
 *
 * <p>A second, one-shot job is a checkpoint for the setup deferral: while the
 * deferral holds, one is requested {@link SetupPolicyStore#DEFERRAL_CHECKPOINT_MILLIS}
 * ahead (or sooner, when less of the cap is left). Each checkpoint counts the
 * deferral from saved values and, once it has ended, runs a pass, so the deferred
 * hides apply even if Android never reports setup complete. Android may run a
 * checkpoint late; that only delays when the hides apply, never what is counted.
 *
 * <p>Because Android may run that job late, an alarm is set as well, independent
 * of the job, for the time the cap falls due ({@link #scheduleCapAlarm}): exact
 * while idle when exact alarms are permitted, otherwise allowed while idle. It wakes
 * {@link SetupDeferralAlarmReceiver}, which counts the deferral the same way and runs
 * a pass once it has ended. Only when neither the checkpoint job nor the alarm can
 * be scheduled does the deferral end at once (fail closed). The alarm is cancelled
 * once the deferral no longer holds.
 */
public final class SetupCompleteJobService extends JobService {
    static final int JOB_ID = 0x53555743;
    static final int CAP_JOB_ID = 0x53554350;
    /** The broadcast the cap alarm sends to {@link SetupDeferralAlarmReceiver}. */
    static final String ACTION_CAP_ALARM = "com.example.lockdowndpc.action.SETUP_DEFERRAL_CAP";
    private static final int CAP_ALARM_REQUEST_CODE = 0x53554341;
    /** The deadline requested for a checkpoint after its delay; Android may still run it later. */
    static final long CAP_JOB_SLACK_MILLIS = SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS;
    private static final String TAG = "SetupCompleteJob";
    private static final String USER_SETUP_COMPLETE = "user_setup_complete";

    /** Arms the job unless it is already armed. Safe to call from every pass. */
    static void schedule(Context context) {
        try {
            JobScheduler scheduler = context.getSystemService(JobScheduler.class);
            if (scheduler == null || scheduler.getPendingJob(JOB_ID) != null) {
                return;
            }
            scheduler.schedule(new JobInfo.Builder(JOB_ID,
                    new ComponentName(context, SetupCompleteJobService.class))
                    .addTriggerContentUri(new JobInfo.TriggerContentUri(
                            Settings.Secure.getUriFor(USER_SETUP_COMPLETE), 0))
                    .build());
        } catch (RuntimeException refused) {
            Log.w(TAG, "setup-complete-job-not-scheduled:" + refused.getClass().getSimpleName());
        }
    }

    /**
     * Arms the one-shot cap job {@code delayMillis} from now. Unless {@code replace},
     * an armed job is kept. Returns whether a checkpoint is armed: false when there is
     * no scheduler, the scheduler refused the job or threw.
     */
    static boolean scheduleCap(Context context, long delayMillis, boolean replace) {
        try {
            JobScheduler scheduler = context.getSystemService(JobScheduler.class);
            if (scheduler == null) {
                Log.w(TAG, "setup-cap-job-not-scheduled:no-scheduler");
                return false;
            }
            if (!replace && scheduler.getPendingJob(CAP_JOB_ID) != null) {
                return true;
            }
            long delay = Math.max(0L, delayMillis);
            int result = scheduler.schedule(new JobInfo.Builder(CAP_JOB_ID,
                    new ComponentName(context, SetupCompleteJobService.class))
                    .setMinimumLatency(delay)
                    .setOverrideDeadline(delay + CAP_JOB_SLACK_MILLIS)
                    .build());
            if (result != JobScheduler.RESULT_SUCCESS) {
                Log.w(TAG, "setup-cap-job-not-scheduled:refused");
                return false;
            }
            return true;
        } catch (RuntimeException refused) {
            Log.w(TAG, "setup-cap-job-not-scheduled:" + refused.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Sets the cap alarm for {@code atElapsedRealtime} (the {@code elapsedRealtime}
     * at which the cap falls due), replacing an earlier one. Exact while idle when
     * exact alarms are permitted, else allowed while idle (Android may still batch
     * it, but it fires in Doze). Returns whether an alarm is set: false when there is
     * no alarm service or setting it threw.
     */
    static boolean scheduleCapAlarm(Context context, long atElapsedRealtime) {
        try {
            AlarmManager alarms = context.getSystemService(AlarmManager.class);
            if (alarms == null) {
                Log.w(TAG, "setup-cap-alarm-not-scheduled:no-alarm-service");
                return false;
            }
            long at = Math.max(0L, atElapsedRealtime);
            PendingIntent operation = capAlarmOperation(context, PendingIntent.FLAG_UPDATE_CURRENT);
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || alarms.canScheduleExactAlarms()) {
                try {
                    alarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, operation);
                    return true;
                } catch (SecurityException revoked) {
                    // Revoked since the check: the inexact alarm below.
                }
            }
            alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, operation);
            return true;
        } catch (RuntimeException refused) {
            Log.w(TAG, "setup-cap-alarm-not-scheduled:" + refused.getClass().getSimpleName());
            return false;
        }
    }

    /** Cancels the cap alarm; a device that never set one is left untouched. */
    static void cancelCapAlarm(Context context) {
        try {
            PendingIntent existing = capAlarmOperation(context, PendingIntent.FLAG_NO_CREATE);
            if (existing == null) {
                return;
            }
            AlarmManager alarms = context.getSystemService(AlarmManager.class);
            if (alarms != null) {
                alarms.cancel(existing);
            }
            existing.cancel();
        } catch (RuntimeException refused) {
            Log.w(TAG, "setup-cap-alarm-not-cancelled:" + refused.getClass().getSimpleName());
        }
    }

    private static PendingIntent capAlarmOperation(Context context, int flags) {
        Intent intent = new Intent(context, SetupDeferralAlarmReceiver.class).setAction(ACTION_CAP_ALARM);
        return PendingIntent.getBroadcast(context, CAP_ALARM_REQUEST_CODE, intent,
                flags | PendingIntent.FLAG_IMMUTABLE);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        Context context = getApplicationContext();
        if (params.getJobId() == CAP_JOB_ID) {
            // A checkpoint: count the deferral. While it still holds, the check has
            // armed the next checkpoint and nothing else changes. Once it has ended
            // (the cap, or setup complete), a pass applies the hides.
            if (LockdownPolicyController.checkpointSetupDeferral(context)) {
                // This job is still the armed one while it runs: replace it. If the
                // next checkpoint cannot be armed and the cap alarm cannot be set
                // either, end the deferral and run the pass.
                SetupPolicyStore.Deferral deferral = SetupPolicyStore.readDeferral(context);
                long remaining = deferral == null ? 0L : deferral.remainingMillis();
                boolean job = scheduleCap(context, Math.min(remaining, SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS), true);
                if (job || scheduleCapAlarm(context, android.os.SystemClock.elapsedRealtime() + remaining)) {
                    return false;
                }
                SetupPolicyStore.markCapReached(context, SetupPolicyStore.END_NOT_SCHEDULED);
            }
            return runPass(context, params, "setup-deferral-cap");
        }
        if (!LockdownPolicyController.isUserSetupComplete(context)) {
            // A content trigger fires once; wait for the next change.
            schedule(context);
            return false;
        }
        return runPass(context, params, "user-setup-complete");
    }

    private boolean runPass(Context context, JobParameters params, String trigger) {
        runPass(context, trigger, () -> jobFinished(params, false));
        return true;
    }

    /** Queues the pass that applies what the deferral held back; {@code done} runs when it ends. */
    static void runPass(Context context, String trigger, Runnable done) {
        if (!ManagementModeStore.read(context).usesLocalPolicy() || AllowedAppsStore.isProtectionEnabled(context)) {
            PolicyReconciliationCoordinator.reconcileAsync(context, trigger, done);
        } else {
            PolicyReconciliationCoordinator.pauseAsync(context, trigger, done);
        }
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}
