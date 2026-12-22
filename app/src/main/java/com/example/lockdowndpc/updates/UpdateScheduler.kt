package com.example.lockdowndpc.updates

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import com.example.lockdowndpc.policy.ClassroomStore

object UpdateScheduler {
    private const val PERIODIC_JOB_ID = 0x44555044
    private const val INITIAL_JOB_ID = 0x44555045
    private const val ROLLOUT_JOB_ID = 0x44555046
    private const val PERIOD_MS = 24L * 60L * 60L * 1_000L
    private const val FLEX_MS = 6L * 60L * 60L * 1_000L

    @JvmStatic
    fun schedule(context: Context) = schedule(context, UpdateConfig.isConfigured)

    /** [configured] is a parameter because unit-test builds compile no update channel. */
    internal fun schedule(context: Context, configured: Boolean) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        if (!configured) {
            scheduler.cancel(PERIODIC_JOB_ID)
            scheduler.cancel(INITIAL_JOB_ID)
            return
        }
        val component = ComponentName(context, UpdateCheckJobService::class.java)
        // A job persisted by an older build may still wait for a validated network; it is
        // replaced once. A good pending job is left alone, so a boot never restarts its wait.
        val periodic = scheduler.getPendingJob(PERIODIC_JOB_ID)
        if (periodic == null || JobNetwork.demandsValidation(periodic)) {
            val periodicJob = JobNetwork.require(JobInfo.Builder(PERIODIC_JOB_ID, component))
                .setPersisted(true)
                .setPeriodic(PERIOD_MS, FLEX_MS)
                .setBackoffCriteria(30L * 60L * 1_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .build()
            scheduler.schedule(periodicJob)
        }

        // A newly bootstrapped build should verify its channel as soon as a
        // network is available instead of waiting for the first daily window.
        val initial = scheduler.getPendingJob(INITIAL_JOB_ID)
        val initialNeeded = if (initial == null) {
            UpdateStateStore.read(context).lastCheckedAt == 0L
        } else {
            JobNetwork.demandsValidation(initial)
        }
        if (initialNeeded) {
            val initialJob = JobNetwork.require(JobInfo.Builder(INITIAL_JOB_ID, component))
                .setBackoffCriteria(30L * 60L * 1_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .build()
            scheduler.schedule(initialJob)
        }

        val rollout = scheduler.getPendingJob(ROLLOUT_JOB_ID)
        if (rollout != null && JobNetwork.demandsValidation(rollout)) {
            // The planned time, worked out again from what it came from: the stored
            // sighting and this tablet's ring. The check itself still enforces the ring.
            val eligibleAt = ClassroomStore.readUpdateRollout(context)
                .eligibleAtSeconds(UpdateStateStore.readRolloutPublishedAt(context))
            scheduleAt(context, eligibleAt * 1_000L)
        }
    }

    /**
     * One check as soon as a deferred version may install, rather than at the
     * next daily check. It re-verifies everything from the start.
     */
    @JvmStatic
    fun scheduleAt(context: Context, atMillis: Long) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        val component = ComponentName(context, UpdateCheckJobService::class.java)
        val job = JobNetwork.require(JobInfo.Builder(ROLLOUT_JOB_ID, component))
            .setMinimumLatency((atMillis - System.currentTimeMillis()).coerceAtLeast(0L) + 60_000L)
            .setPersisted(true)
            .setBackoffCriteria(30L * 60L * 1_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
            .build()
        scheduler.schedule(job)
    }
}
