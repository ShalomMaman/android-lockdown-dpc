package com.example.lockdowndpc.policy

import android.app.AlarmManager
import android.app.job.JobScheduler
import android.os.SystemClock
import com.example.lockdowndpc.remote.RemoteEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlarmManager

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32])
class OfflineAdminJobServiceTest {
    private val context = RuntimeEnvironment.getApplication()
    private val jobs = context.getSystemService(JobScheduler::class.java)
    private val alarms = shadowOf(context.getSystemService(AlarmManager::class.java))

    @Test fun armingThePersistedJobAlsoArmsAnExactElapsedAlarm() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
        val delay = 60_000L
        val due = SystemClock.elapsedRealtime() + delay
        assertNull(OfflineAdminJobService.schedule(context, delay))

        val job = requireNotNull(jobs.getPendingJob(OfflineAdminJobService.JOB_ID))
        assertTrue(job.isPersisted)
        assertEquals(delay, job.minLatencyMillis)
        val alarm = requireNotNull(alarms.peekNextScheduledAlarm())
        assertEquals(due, alarm.triggerAtMs)
        assertEquals(AlarmManager.ELAPSED_REALTIME_WAKEUP, alarm.type)
        assertEquals(ShadowAlarmManager.WINDOW_EXACT, alarm.windowLengthMs)
        assertTrue(alarm.isAllowWhileIdle)
    }

    /** A window deadline never falls back to an inexact alarm: nothing stays armed and the code is refused. */
    @Test fun aWindowDeadlineWithoutExactAccessArmsNothing() {
        ShadowAlarmManager.setCanScheduleExactAlarms(false)
        assertEquals(RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE, OfflineAdminJobService.schedule(context, 60_000L))
        assertNull(jobs.getPendingJob(OfflineAdminJobService.JOB_ID))
        assertNull(alarms.peekNextScheduledAlarm())
    }

    @Test fun aRefusedWindowJobIsReportedAsASchedulingFailure() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
        shadowOf(jobs).failOnJob(OfflineAdminJobService.JOB_ID)
        assertEquals(RemoteEngine.ADMIN_SCHEDULE_FAILED, OfflineAdminJobService.schedule(context, 60_000L))
        assertNull(alarms.peekNextScheduledAlarm())
    }

    @Test fun aRefusedRetryJobStillArmsAnAlarmWithoutExactAccess() {
        ShadowAlarmManager.setCanScheduleExactAlarms(false)
        shadowOf(jobs).failOnJob(OfflineAdminJobService.JOB_ID)
        val due = SystemClock.elapsedRealtime() + OfflineAdminJobService.RETRY_MILLIS

        OfflineAdminJobService.scheduleRetry(context)

        assertNull(jobs.getPendingJob(OfflineAdminJobService.JOB_ID))
        val alarm = requireNotNull(alarms.peekNextScheduledAlarm())
        assertNotNull(alarm.operation)
        assertEquals(due, alarm.triggerAtMs)
        assertEquals(ShadowAlarmManager.WINDOW_HEURISTIC, alarm.windowLengthMs)
        assertTrue(alarm.isAllowWhileIdle)
    }
}
