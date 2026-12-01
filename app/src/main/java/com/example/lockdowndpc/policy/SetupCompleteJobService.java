package com.example.lockdowndpc.policy;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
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
 */
public final class SetupCompleteJobService extends JobService {
    static final int JOB_ID = 0x53555743;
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

    @Override
    public boolean onStartJob(JobParameters params) {
        Context context = getApplicationContext();
        if (!LockdownPolicyController.isUserSetupComplete(context)) {
            // A content trigger fires once; wait for the next change.
            schedule(context);
            return false;
        }
        Runnable done = () -> jobFinished(params, false);
        if (!ManagementModeStore.read(context).usesLocalPolicy() || AllowedAppsStore.isProtectionEnabled(context)) {
            PolicyReconciliationCoordinator.reconcileAsync(context, "user-setup-complete", done);
        } else {
            PolicyReconciliationCoordinator.pauseAsync(context, "user-setup-complete", done);
        }
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}
