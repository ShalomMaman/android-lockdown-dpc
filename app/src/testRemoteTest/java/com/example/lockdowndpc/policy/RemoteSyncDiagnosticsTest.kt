package com.example.lockdowndpc.policy

import com.example.lockdowndpc.remote.RemoteHttpRefusal
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** #233: a tablet that stops syncing says why on its console. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32])
class RemoteSyncDiagnosticsTest {
    private val context = RuntimeEnvironment.getApplication()

    @Test fun failuresMapToFixedBoundedCodes() {
        assertEquals("http-403", RemoteClientCycle.failureCode(RemoteHttpRefusal(403, null)))
        assertEquals("http-409-sync-response-stale",
            RemoteClientCycle.failureCode(RemoteHttpRefusal(409, "sync-response-stale")))
        assertEquals("dns", RemoteClientCycle.failureCode(UnknownHostException("dg1.example.net")))
        assertEquals("tls", RemoteClientCycle.failureCode(SSLHandshakeException("x")))
        assertEquals("timeout", RemoteClientCycle.failureCode(SocketTimeoutException()))
        assertEquals("network", RemoteClientCycle.failureCode(IOException("secret detail")))
        // Never a class name: R8 renames them in remoteTest.
        assertEquals("sync-error", RemoteClientCycle.failureCode(IllegalStateException("x")))
        val hostile = RemoteClientCycle.failureCode(RemoteHttpRefusal(400, "<script>" + "a".repeat(500)))
        assertEquals(hostile, RemoteSyncDiagnostics.normalise(hostile))
        assertEquals(true, hostile.length <= 64)
    }

    @Test fun attemptsAndSuccessesArePersisted() {
        assertEquals(RemoteSyncDiagnostics.Snapshot(0L, 0L, null), RemoteSyncDiagnostics.read(context))
        RemoteSyncDiagnostics.attempt(context, "engine-journal-guard-mismatch")
        val failed = RemoteSyncDiagnostics.read(context)
        assertEquals("engine-journal-guard-mismatch", failed.code)
        assertEquals(0L, failed.lastSuccessMillis)
        RemoteSyncDiagnostics.success(context)
        val ok = RemoteSyncDiagnostics.read(context)
        assertNull(ok.code)
        assertEquals(ok.lastAttemptMillis, ok.lastSuccessMillis)
    }

    @Test fun aRunThatNeverReturnsIsReportedOnceAndForgotten() {
        val run = RemoteJobWatchdog.start(1_000L)
        assertNull(RemoteJobWatchdog.check(1_000L + RemoteJobWatchdog.STUCK_AFTER_MS))
        assertEquals("job-stuck", RemoteJobWatchdog.check(1_001L + RemoteJobWatchdog.STUCK_AFTER_MS))
        assertNull(RemoteJobWatchdog.check(10 * RemoteJobWatchdog.STUCK_AFTER_MS))
        // The old run finishing late must not clear a newer run.
        val newer = RemoteJobWatchdog.start(5_000_000L)
        RemoteJobWatchdog.finish(run)
        assertEquals("job-stuck", RemoteJobWatchdog.check(5_000_001L + RemoteJobWatchdog.STUCK_AFTER_MS))
        RemoteJobWatchdog.finish(newer)
    }

    @Test fun aFinishedRunIsNeverStuck() {
        RemoteJobWatchdog.finish(RemoteJobWatchdog.start(7L))
        assertNull(RemoteJobWatchdog.check(Long.MAX_VALUE / 2))
    }

    @Test fun ineligibleJobsNameTheFirstFailingCheckOnly() {
        val evaluated = mutableListOf<String>()
        fun check(code: String, ok: Boolean) = code to { evaluated += code; ok }
        assertNull(RemoteTestScheduler.firstFailing(check("build", true), check("locked", true)))
        evaluated.clear()
        assertEquals("locked", RemoteTestScheduler.firstFailing(
            check("build", true), check("locked", false), check("not-device-owner", false)))
        assertEquals(listOf("build", "locked"), evaluated)
    }

    @Test fun robolectricIsNotTheDeviceOwner() {
        // Robolectric's app is not the device owner, so that is the reason when the earlier checks pass.
        val reason = RemoteTestScheduler.ineligibleReason(context)
        assertEquals(true, reason in setOf("artifact", "locked", "not-device-owner"))
        assertEquals(false, RemoteTestScheduler.eligible(context))
    }

    @Test fun aBusyPolicyThreadTimesOutWithAFixedCodeAndTheQueuedWorkNeverRuns() {
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        PolicyReconciliationCoordinator.runOnPolicyThread { started.countDown(); release.await() }
        assertTrue(started.await(5, TimeUnit.SECONDS))
        val ran = AtomicBoolean(false)
        val error = try {
            PolicyReconciliationCoordinator.callOnPolicyThread({ ran.set(true) }, 100L)
            null
        } catch (timeout: PolicyReconciliationCoordinator.PolicyThreadTimeoutException) {
            timeout
        } finally {
            release.countDown()
        }
        assertEquals("policy-thread-timeout", RemoteClientCycle.failureCode(requireNotNull(error)))
        // Drain the queue: the cancelled work must not have run.
        PolicyReconciliationCoordinator.callOnPolicyThread { Unit }
        assertFalse(ran.get())
    }

    @Test fun everyPolicyThreadCallTheJobMakesIsBounded() {
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        val saved = RemotePolicyRuntime.syncPolicyWaitMs
        RemotePolicyRuntime.syncPolicyWaitMs = 100L
        PolicyReconciliationCoordinator.runOnPolicyThread { started.countDown(); release.await() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            // Before every sync, and in the sync's own finally/error paths.
            for (call in listOf<() -> Unit>(
                { RemotePolicyRuntime.keySetServers(context) },
                { RemotePolicyRuntime.recordSyncError(context, "x") },
                { RemotePolicyRuntime.prepareSync(context) },
            )) {
                val error = runCatching(call).exceptionOrNull()
                assertTrue(error is PolicyReconciliationCoordinator.PolicyThreadTimeoutException)
                assertEquals("policy-thread-timeout", RemoteClientCycle.failureCode(error as Exception))
            }
        } finally {
            release.countDown()
            RemotePolicyRuntime.syncPolicyWaitMs = saved
            PolicyReconciliationCoordinator.callOnPolicyThread { Unit }
        }
    }

    @Test fun anIdlePolicyThreadAnswersWithinTheBound() {
        assertEquals(7, PolicyReconciliationCoordinator.callOnPolicyThread({ 7 }, 5_000L))
    }
}
