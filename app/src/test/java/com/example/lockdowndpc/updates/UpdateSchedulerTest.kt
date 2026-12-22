package com.example.lockdowndpc.updates

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.net.NetworkCapabilities
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32], manifest = Config.NONE)
class UpdateSchedulerTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val scheduler = requireNotNull(context.getSystemService(JobScheduler::class.java))

    @Test fun everyUpdateJobAcceptsAnUnvalidatedNetworkAndVpn() {
        UpdateScheduler.schedule(context, configured = true)
        UpdateScheduler.scheduleAt(context, System.currentTimeMillis() + HOUR_MS)

        for (id in listOf(PERIODIC, INITIAL, ROLLOUT)) assertRunsUnvalidated(pending(id))
        assertTrue(pending(PERIODIC).isPeriodic)
        assertTrue(pending(PERIODIC).isPersisted)
        assertTrue(pending(ROLLOUT).isPersisted)
    }

    @Test fun goodPendingJobsAreLeftAlone() {
        UpdateScheduler.schedule(context, configured = true)
        UpdateScheduler.scheduleAt(context, System.currentTimeMillis() + HOUR_MS)
        val before = listOf(PERIODIC, INITIAL, ROLLOUT).map { pending(it) }

        UpdateScheduler.schedule(context, configured = true)

        listOf(PERIODIC, INITIAL, ROLLOUT).forEachIndexed { index, id -> assertSame(before[index], pending(id)) }
    }

    @Test fun jobsPersistedByAnOlderBuildAreReplacedOnce() {
        // A check has already run, so only the pending job calls for the initial one.
        UpdateStateStore.recordFailure(context, "update-check-failed:IOException")
        scheduleOld(PERIODIC) { setPeriodic(24 * HOUR_MS, 6 * HOUR_MS).setPersisted(true) }
        scheduleOld(INITIAL) { this }

        UpdateScheduler.schedule(context, configured = true)
        val periodic = pending(PERIODIC)
        val initial = pending(INITIAL)
        assertRunsUnvalidated(periodic)
        assertRunsUnvalidated(initial)
        assertEquals(24 * HOUR_MS, periodic.intervalMillis)
        assertNull(scheduler.getPendingJob(ROLLOUT))

        UpdateScheduler.schedule(context, configured = true)
        assertSame(periodic, pending(PERIODIC))
        assertSame(initial, pending(INITIAL))
    }

    @Test fun noInitialJobIsAddedAfterACheckHasRun() {
        UpdateStateStore.recordFailure(context, "update-check-failed:IOException")

        UpdateScheduler.schedule(context, configured = true)

        assertNull(scheduler.getPendingJob(INITIAL))
    }

    @Test fun replacedRolloutJobKeepsItsPlannedTime() {
        // General ring by default: eligible 24 hours after publication, so 23 hours from now.
        val publishedAt = System.currentTimeMillis() / 1_000L - 3_600L
        UpdateStateStore.recordRolloutSighting(context, 100L, publishedAt)
        scheduleOld(ROLLOUT) { setMinimumLatency(HOUR_MS).setPersisted(true) }
        val eligibleAt = (publishedAt + 24 * 3_600L) * 1_000L

        val before = System.currentTimeMillis()
        UpdateScheduler.schedule(context, configured = true)

        val rollout = pending(ROLLOUT)
        assertRunsUnvalidated(rollout)
        // Never before the ring allows, and no later than the usual minute after it.
        assertTrue(before + rollout.minLatencyMillis >= eligibleAt)
        assertTrue(System.currentTimeMillis() + rollout.minLatencyMillis <= eligibleAt + 62_000L)

        UpdateScheduler.schedule(context, configured = true)
        assertSame(rollout, pending(ROLLOUT))
    }

    private fun pending(id: Int): JobInfo = requireNotNull(scheduler.getPendingJob(id))

    /** A job as builds before this rule submitted it. */
    private fun scheduleOld(id: Int, configure: JobInfo.Builder.() -> JobInfo.Builder) {
        val job = JobInfo.Builder(id, ComponentName(context, UpdateCheckJobService::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .configure()
            .build()
        assertEquals(JobScheduler.RESULT_SUCCESS, scheduler.schedule(job))
    }

    private fun assertRunsUnvalidated(job: JobInfo) {
        val network = requireNotNull(job.requiredNetwork)
        assertTrue(network.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
        assertFalse(network.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
        assertFalse(network.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
    }

    private companion object {
        const val PERIODIC = 0x44555044
        const val INITIAL = 0x44555045
        const val ROLLOUT = 0x44555046
        const val HOUR_MS = 3_600_000L
    }
}
