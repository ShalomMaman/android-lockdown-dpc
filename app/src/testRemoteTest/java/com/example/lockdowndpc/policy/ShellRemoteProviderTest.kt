package com.example.lockdowndpc.policy

import android.app.job.JobInfo
import android.net.NetworkCapabilities
import android.os.PersistableBundle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** USB enrolment without a QR code: the same gates and the same parser as QR provisioning. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32], manifest = Config.NONE)
class ShellRemoteProviderTest {
    private val root = "A".repeat(43)
    private val ticket = "B".repeat(32)
    private val good = mapOf("dg.remote.v" to "1", "dg.remote.server" to "https://dg.example.test",
        "dg.remote.root" to root, "dg.remote.ticket" to ticket)

    private class Fake(
        var build: Boolean = true, var owner: Boolean = true, var unlocked: Boolean = true,
        var mode: ManagementMode = ManagementMode.UNDECIDED, var accept: Boolean = true,
        var scheduled: Boolean = true, var pin: Boolean? = false,
    ) : ShellRemoteProvider.Backend {
        var enrolled: PersistableBundle? = null
        var scheduleCalls = 0
        override fun remoteBuild() = build
        override fun deviceOwner() = owner
        override fun unlocked() = unlocked
        override fun mode() = mode
        override fun hasLocalPin() = pin ?: throw IllegalStateException("unreadable")
        override fun store(extras: PersistableBundle): Boolean { enrolled = extras; return accept }
        override fun schedule(): Boolean { scheduleCalls++; return scheduled }
        override fun diagnostics() = RemoteSyncDiagnostics.Snapshot(5L, 4L, "tls")
    }

    private fun call(backend: Fake, fields: Map<String, String?> = good, uid: Int = ShellRemoteProvider.SHELL_UID) =
        ShellRemoteProvider.handle(uid, ShellRemoteProvider.METHOD_ENROL, fields, backend)

    @Test fun onlyTheShellMayCall() {
        val backend = Fake()
        assertEquals("refused-caller", call(backend, uid = 0).status)
        assertEquals("refused-caller", call(backend, uid = 10_123).status)
        assertNull(backend.enrolled)
    }

    @Test fun anUndecidedDeviceOwnerEnrolsWithTheQrFields() {
        val backend = Fake()
        val result = call(backend)
        assertEquals("ok", result.status)
        assertEquals("enrolment-started", result.code)
        assertEquals(ticket, backend.enrolled?.getString("dg.remote.ticket"))
        // Nothing secret comes back.
        assertFalse(result.values.values.any { it.contains(ticket) || it.contains(root) })
    }

    @Test fun everyQrGateStillApplies() {
        val cases = listOf(
            Fake(build = false) to "remote-disabled",
            Fake(owner = false) to "not-device-owner",
            Fake(unlocked = false) to "locked",
            Fake(mode = ManagementMode.LOCAL_PIN) to "local-mode",
            Fake(mode = ManagementMode.REMOTE) to "already-remote",
            // UNDECIDED but a PIN exists, or the PIN store cannot be read: refuse.
            Fake(pin = true) to "local-mode",
            Fake(pin = null) to "pin-store-unreadable",
            Fake(accept = false) to "store-failed",
        )
        for ((backend, code) in cases) {
            val result = call(backend)
            assertEquals(code, "error", result.status)
            assertEquals(code, result.code)
        }
        assertNull(cases.first().first.enrolled)
    }

    @Test fun startedOnlyOnceASyncJobIsPending() {
        val unscheduled = Fake(scheduled = false)
        assertEquals("schedule-failed", call(unscheduled).code)
        assertEquals(1, unscheduled.scheduleCalls)
        // A failed store never schedules.
        val refused = Fake(accept = false)
        call(refused)
        assertEquals(0, refused.scheduleCalls)
    }

    @Test fun aDeviceLeftEnrollingResumesWithTheSameFieldsOnly() {
        val resumed = Fake(mode = ManagementMode.ENROLLING)
        val result = call(resumed)
        assertEquals("ok", result.status)
        assertEquals("enrolment-resumed", result.code)
        assertEquals(1, resumed.scheduleCalls)
        // The stored config refuses other fields (RemoteClientStore.initialise): no re-pointing.
        val other = Fake(mode = ManagementMode.ENROLLING, accept = false)
        assertEquals("enrolment-mismatch", call(other).code)
        assertEquals(0, other.scheduleCalls)
    }

    @Test fun anOldPendingPeriodicJobIsReplaced() {
        val context = RuntimeEnvironment.getApplication()
        val scheduler = context.getSystemService(android.app.job.JobScheduler::class.java)!!
        val current = RemoteTestScheduler.job(context, periodic = true)
        val old = JobInfo.Builder(current.id, current.service)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
            .setPeriodic(current.intervalMillis).build()
        scheduler.schedule(old)
        assertTrue(RemoteTestScheduler.demandsValidation(scheduler.getPendingJob(current.id)!!))
        RemoteTestScheduler.updatePeriodic(context, scheduler, null)
        assertFalse(RemoteTestScheduler.demandsValidation(scheduler.getPendingJob(current.id)!!))
        assertTrue(RemoteTestScheduler.hasPendingJob(context))
    }

    @Test fun fieldsGoThroughTheQrParser() {
        for (fields in listOf(
            emptyMap(),
            good - "dg.remote.ticket",
            good + ("dg.remote.unknown" to "x"),
            good + ("dg.remote.server" to "http://dg.example.test"),
            good + ("dg.remote.v" to "2"),
            good + ("dg.remote.root" to "short"),
            good + ("dg.remote.ticket" to null),
        )) {
            val backend = Fake()
            assertEquals(fields.toString(), "fields-invalid", call(backend, fields).code)
            assertNull(backend.enrolled)
        }
        // Keys outside dg.remote.* are not forwarded.
        val backend = Fake()
        call(backend, good + ("pin" to "123456"))
        assertFalse(backend.enrolled!!.containsKey("pin"))
    }

    @Test fun statusReportsModeAndDiagnosticsOnly() {
        val result = ShellRemoteProvider.handle(ShellRemoteProvider.SHELL_UID, ShellRemoteProvider.METHOD_STATUS,
            emptyMap(), Fake(mode = ManagementMode.REMOTE))
        assertEquals("ok", result.status)
        assertEquals(mapOf("mode" to "remote", "last-success" to "4", "last-attempt" to "5", "last-code" to "tls"),
            result.values)
        assertEquals("unknown-method",
            ShellRemoteProvider.handle(ShellRemoteProvider.SHELL_UID, "set-pin", emptyMap(), Fake()).code)
    }

    @Test fun syncJobsRunOnAnUnvalidatedNetworkAndOldJobsAreReplaced() {
        val context = RuntimeEnvironment.getApplication()
        for (periodic in listOf(false, true)) {
            val network = RemoteTestScheduler.job(context, periodic).requiredNetwork!!
            assertTrue(network.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
            assertFalse(network.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
            assertFalse(RemoteTestScheduler.demandsValidation(RemoteTestScheduler.job(context, periodic)))
        }
        val old = JobInfo.Builder(1, android.content.ComponentName(context, RemoteTestJobService::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build()
        assertTrue(RemoteTestScheduler.demandsValidation(old))
    }
}
