package com.example.lockdowndpc.policy

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.util.Log
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteFailure

/**
 * Re-locks a remotely managed device when its offline administrator window runs
 * out. Failed read-back keeps the job eligible for retry with scheduler backoff.
 */
class OfflineAdminJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        PolicyReconciliationCoordinator.runOnPolicyThread {
            val retry = try {
                RemotePolicyRuntime.settleAdminWindow(applicationContext, fromJob = true)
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
        internal const val RETRY_MILLIS = 30_000L
        private const val DUE = "due_elapsed"
        // Accessed on the policy thread.
        private var retryPosted = false

        /**
         * Arms the deadline of a window about to open: the persisted job and an exact
         * alarm. Returns null when both are armed, otherwise why not; then neither
         * stays armed and no window may open. An inexact alarm is not enough, since it
         * can fire long after the deadline while the device idles.
         */
        @JvmStatic
        internal fun schedule(context: Context, delayMillis: Long): RemoteFailure? {
            val delay = delayMillis.coerceAtLeast(0)
            val due = SystemClock.elapsedRealtime() + delay
            if (!scheduleJob(context, delay)) return RemoteEngine.ADMIN_SCHEDULE_FAILED
            if (armAlarm(context, due, inexactFallback = false)) return null
            try {
                context.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-job-not-cancelled:" + refused.javaClass.simpleName)
            }
            return RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE
        }

        private fun scheduleJob(context: Context, delay: Long): Boolean =
            try {
                val scheduler = requireNotNull(context.getSystemService(JobScheduler::class.java))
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

        internal fun scheduleRetry(context: Context) {
            val due = SystemClock.elapsedRealtime() + RETRY_MILLIS
            val jobArmed = try {
                val job = context.getSystemService(JobScheduler::class.java)?.getPendingJob(JOB_ID)
                // An already-due job may be in scheduler backoff. Keep it intact.
                (job != null && job.extras.getLong(DUE) <= due) || scheduleJob(context, RETRY_MILLIS)
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-retry-not-scheduled:" + refused.javaClass.simpleName)
                false
            }
            if (jobArmed) return
            // The alarm retries both restoration and the refused job schedule.
            if (!armAlarm(context, due, inexactFallback = true) && !retryPosted) {
                retryPosted = true
                val app = context.applicationContext
                retryPosted = Handler(Looper.getMainLooper()).postDelayed({
                    PolicyReconciliationCoordinator.runOnPolicyThread {
                        retryPosted = false
                        settleFromAlarm(app)
                    }
                }, RETRY_MILLIS)
            }
        }

        internal fun settleFromAlarm(context: Context) {
            if (RemotePolicyRuntime.settleAdminWindow(context, fromJob = false)) scheduleRetry(context)
        }

        /** Whether an alarm is armed: exact when allowed, else inexact only when [inexactFallback]. */
        private fun armAlarm(context: Context, due: Long, inexactFallback: Boolean): Boolean {
            return try {
                val alarms = requireNotNull(context.getSystemService(AlarmManager::class.java))
                val operation = PendingIntent.getBroadcast(context, JOB_ID,
                    Intent(context, OfflineAdminAlarmReceiver::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || alarms.canScheduleExactAlarms()) {
                    try {
                        alarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, due, operation)
                        return true
                    } catch (_: SecurityException) {
                        // Access can change between the check and the call.
                    }
                }
                if (!inexactFallback) return false
                alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, due, operation)
                true
            } catch (refused: RuntimeException) {
                Log.w(TAG, "offline-admin-alarm-not-scheduled:" + refused.javaClass.simpleName)
                false
            }
        }
    }
}

class OfflineAdminAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        val app = context.applicationContext
        PolicyReconciliationCoordinator.runOnPolicyThread {
            try {
                OfflineAdminJobService.settleFromAlarm(app)
            } finally {
                pending.finish()
            }
        }
    }
}
