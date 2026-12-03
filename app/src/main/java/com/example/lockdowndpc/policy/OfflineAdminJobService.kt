package com.example.lockdowndpc.policy

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.util.Log

/**
 * Re-locks a remotely managed device when its offline administrator window runs
 * out, whether or not anything else is running. It carries no rules of its own:
 * [RemotePolicyRuntime.settleAdminWindow] closes a lapsed window and re-projects
 * the committed policy, or re-arms this job for a window that still holds. Every
 * remote entry point and every policy pass makes the same check, so a late job
 * only delays, and never skips, the re-lock.
 */
class OfflineAdminJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        PolicyReconciliationCoordinator.runOnPolicyThread {
            try {
                RemotePolicyRuntime.settleAdminWindow(applicationContext)
            } catch (failure: RuntimeException) {
                Log.e(TAG, "offline-admin-settle-failed", failure)
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    // Reschedule: the next run reaches the same conclusion from the stored window.
    override fun onStopJob(params: JobParameters): Boolean = true

    companion object {
        private const val TAG = "OfflineAdminJob"
        internal const val JOB_ID = 0x4F41444D
        private const val SLACK_MILLIS = 60_000L

        @JvmStatic
        fun schedule(context: Context, delayMillis: Long) {
            try {
                val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
                val delay = delayMillis.coerceAtLeast(0)
                scheduler.schedule(JobInfo.Builder(JOB_ID,
                    ComponentName(context, OfflineAdminJobService::class.java))
                    .setMinimumLatency(delay)
                    .setOverrideDeadline(delay + SLACK_MILLIS)
                    .build())
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-job-not-scheduled:" + refused.javaClass.simpleName)
            }
        }

        @JvmStatic
        fun cancel(context: Context) {
            try {
                context.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
            } catch (_: RuntimeException) {
            }
        }
    }
}
