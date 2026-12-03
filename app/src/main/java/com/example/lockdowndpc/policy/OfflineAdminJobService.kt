package com.example.lockdowndpc.policy

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.PersistableBundle
import android.os.SystemClock
import android.util.Log

/**
 * Re-locks a remotely managed device when its offline administrator window runs
 * out. Failed read-back keeps the job eligible for retry with scheduler backoff.
 */
class OfflineAdminJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        PolicyReconciliationCoordinator.runOnPolicyThread {
            val retry = try {
                RemotePolicyRuntime.settleAdminWindow(applicationContext)
            } catch (failure: RuntimeException) {
                Log.e(TAG, "offline-admin-settle-failed", failure)
                true
            }
            jobFinished(params, retry)
        }
        return true
    }

    // Reschedule: the next run reaches the same conclusion from the stored window.
    override fun onStopJob(params: JobParameters): Boolean = true

    companion object {
        private const val TAG = "OfflineAdminJob"
        internal const val JOB_ID = 0x4F41444D
        private const val SLACK_MILLIS = 60_000L
        private const val RETRY_MILLIS = 30_000L
        private const val DUE = "due_elapsed"

        @JvmStatic
        fun schedule(context: Context, delayMillis: Long): Boolean =
            try {
                val scheduler = requireNotNull(context.getSystemService(JobScheduler::class.java))
                val delay = delayMillis.coerceAtLeast(0)
                scheduler.schedule(JobInfo.Builder(JOB_ID,
                    ComponentName(context, OfflineAdminJobService::class.java))
                    .setMinimumLatency(delay)
                    .setOverrideDeadline(delay + SLACK_MILLIS)
                    .setBackoffCriteria(RETRY_MILLIS, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                    .setPersisted(true)
                    .setExtras(PersistableBundle().apply { putLong(DUE, SystemClock.elapsedRealtime() + delay) })
                    .build()) == JobScheduler.RESULT_SUCCESS
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-job-not-scheduled:" + refused.javaClass.simpleName)
                false
            }

        fun scheduleRetry(context: Context) {
            try {
                val due = SystemClock.elapsedRealtime() + RETRY_MILLIS
                val job = context.getSystemService(JobScheduler::class.java)?.getPendingJob(JOB_ID)
                if ((job == null || job.extras.getLong(DUE) > due) && !schedule(context, RETRY_MILLIS)) {
                    Log.w(TAG, "offline-admin-retry-not-scheduled")
                }
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-retry-not-scheduled:" + refused.javaClass.simpleName)
            }
        }
    }
}
