package com.example.lockdowndpc.policy

import com.example.lockdowndpc.remote.RemoteHttpRefusal
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.assertEquals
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
        assertEquals("sync-illegalstateexception", RemoteClientCycle.failureCode(IllegalStateException("x")))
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

    @Test fun ineligibleJobsNameTheReason() {
        // Robolectric: not the device owner and no committed remote intent.
        assertEquals(false, RemoteTestScheduler.eligible(context))
        assertEquals(true, RemoteTestScheduler.ineligibleReason(context) != null)
    }
}
