package com.example.lockdowndpc.policy

import android.app.admin.DevicePolicyManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.SystemClock
import android.os.UserManager
import android.util.Log
import com.example.lockdowndpc.BuildConfig
import com.example.lockdowndpc.remote.RemoteClientWire
import com.example.lockdowndpc.remote.RemoteClockSample
import com.example.lockdowndpc.remote.RemoteHttpRefusal
import com.example.lockdowndpc.remote.RemoteHttps
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.updates.SecureUpdateManager
import com.example.lockdowndpc.updates.UpdateScheduler
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class RemoteTestJobService : JobService() {
    private val cancellations = ConcurrentHashMap<Int, AtomicBoolean>()

    override fun onStartJob(params: JobParameters): Boolean {
        RemoteTestScheduler.ineligibleReason(this)?.let {
            RemoteSyncDiagnostics.attempt(this, "not-eligible-$it")
            return false
        }
        // Report only: a run blocked this long is waiting on the shared policy thread, which a
        // second executor would wait on too. Every policy-thread call a job makes is bounded
        // (RemotePolicyRuntime.syncPolicyWaitMs), so a run ends with policy-thread-timeout.
        RemoteJobWatchdog.check(SystemClock.elapsedRealtime())?.let { RemoteSyncDiagnostics.attempt(this, it) }
        val cancelled = AtomicBoolean(false)
        cancellations.put(params.jobId, cancelled)?.set(true)
        executor.execute {
            val run = RemoteJobWatchdog.start(SystemClock.elapsedRealtime())
            try {
                val retry = RemoteClientCycle.run(
                    ready = { !cancelled.get() && RemoteTestScheduler.eligible(applicationContext) },
                    attempt = {
                        val active = client ?: RemoteTestClient(applicationContext).also { client = it }
                        active.run(cancelled::get)
                    },
                    failed = { RemoteSyncDiagnostics.attempt(applicationContext, RemoteClientCycle.failureCode(it)) },
                )
                if (cancellations.remove(params.jobId, cancelled) && !cancelled.get()) {
                    jobFinished(params, retry)
                }
                RemoteTestScheduler.refreshPeriodic(applicationContext)
            } finally {
                RemoteJobWatchdog.finish(run)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        cancellations.remove(params.jobId)?.set(true)
        return true
    }

    private companion object {
        // Only the single job executor accesses the client and its clock offset.
        var client: RemoteTestClient? = null
        val executor: ExecutorService = Executors.newSingleThreadExecutor { task ->
            Thread(task, "device-guard-remote-test").apply { isDaemon = true }
        }
    }
}

/** Notices a job run that never returned (#233). One run at a time; times are elapsed realtime. */
internal object RemoteJobWatchdog {
    const val STUCK_AFTER_MS = 20 * 60_000L
    private val running = AtomicLong(0L)

    fun start(now: Long): Long = now.coerceAtLeast(1L).also { running.set(it) }

    fun finish(run: Long) {
        running.compareAndSet(run, 0L)
    }

    /** "job-stuck" once a run has been going for longer than [STUCK_AFTER_MS]; reported once per run. */
    fun check(now: Long): String? {
        val since = running.get()
        if (since == 0L || now - since <= STUCK_AFTER_MS) return null
        return if (running.compareAndSet(since, 0L)) "job-stuck" else null
    }
}

class RemoteTestLifecycleReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            val pending = goAsync()
            PolicyReconciliationCoordinator.runOnPolicyThread {
                try {
                    val appContext = context.applicationContext
                    RemoteTestScheduler.schedule(appContext)
                    // PolicyRefreshReceiver finishes a self-update only in local mode;
                    // remote mode records it here (docs/secure-updates.md#remote-test-channel).
                    if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED &&
                        RemoteTestScheduler.eligible(appContext)
                    ) {
                        SecureUpdateManager.onPackageReplaced(appContext)
                    }
                } finally {
                    pending?.finish()
                }
            }
        }
    }
}

internal object RemoteTestScheduler {
    private const val PERIODIC = 0x44475201
    private const val IMMEDIATE = 0x44475202
    private const val DEFAULT_PULL_MINUTES = 15L

    fun eligible(context: Context): Boolean = ineligibleReason(context) == null

    /** The first reason a job may not run, as a fixed code for the console, or null. */
    fun ineligibleReason(context: Context): String? = firstFailing(
        "build" to { BuildConfig.REMOTE_ENROLMENT_ENABLED },
        "artifact" to { RemoteTransport.supportsArtifact(context) },
        "locked" to { unlocked(context) },
        "not-device-owner" to { deviceOwner(context) },
        "no-remote-intent" to { ManagementModeStore.hasCommittedRemoteIntent(context) },
    )

    /** The code of the first check that fails, in order; later checks are not evaluated. */
    internal fun firstFailing(vararg checks: Pair<String, () -> Boolean>): String? =
        checks.firstOrNull { !it.second() }?.first

    fun unlocked(context: Context): Boolean =
        context.getSystemService(UserManager::class.java)?.isUserUnlocked == true

    fun deviceOwner(context: Context): Boolean =
        context.getSystemService(DevicePolicyManager::class.java)?.isDeviceOwnerApp(context.packageName) == true

    /**
     * Schedules the signed self-update check for a remote-managed device. The main
     * source schedules it only in local mode, so without this a kiosk tablet whose
     * console is never opened would never check. A build without an update channel
     * makes UpdateScheduler cancel its jobs instead. Replaceable in tests only.
     */
    @Volatile
    internal var updateScheduling: (Context) -> Unit = { UpdateScheduler.schedule(it) }

    fun schedule(context: Context) = schedule(context, includeImmediate = true)

    /** From the job: bounded, and a busy policy thread only skips this refresh (the next job retries). */
    fun refreshPeriodic(context: Context) {
        try {
            schedule(context, includeImmediate = false, timeoutMillis = RemotePolicyRuntime.syncPolicyWaitMs)
        } catch (_: PolicyReconciliationCoordinator.PolicyThreadTimeoutException) {
            RemoteSyncDiagnostics.attempt(context, "policy-thread-timeout")
        }
    }

    private fun schedule(context: Context, includeImmediate: Boolean, timeoutMillis: Long = 0L) {
        if (!eligible(context)) return
        PolicyReconciliationCoordinator.callOnPolicyThread({
            if (!eligible(context)) return@callOnPolicyThread
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return@callOnPolicyThread
            updatePeriodic(context, scheduler, RemotePolicyRuntime.committedPullMinutes(context))
            val immediate = scheduler.getPendingJob(IMMEDIATE)
            if (includeImmediate && (immediate == null || demandsValidation(immediate))) {
                submit(scheduler, job(context, periodic = false))
            }
            updateScheduling(context)
        }, timeoutMillis)
    }

    internal fun updatePeriodic(context: Context, scheduler: JobScheduler, pullMinutes: Long?) {
        val interval = intervalMillis(pullMinutes)
        val pending = scheduler.getPendingJob(PERIODIC)
        // Also replaces a job persisted by an older build that still demands a validated network.
        if (pending?.intervalMillis != interval || demandsValidation(pending)) {
            submit(scheduler, job(context, periodic = true, pullMinutes = pullMinutes))
        }
    }

    private fun submit(scheduler: JobScheduler, job: JobInfo) {
        if (scheduler.schedule(job) != JobScheduler.RESULT_SUCCESS) {
            Log.w("RemoteTestScheduler", "remote-job-schedule-failed")
        }
    }

    /**
     * Any network with internet, validated or not. NETWORK_TYPE_ANY also requires
     * NET_CAPABILITY_VALIDATED, and a school filter that intercepts the platform's connectivity
     * probe leaves the network unvalidated forever: JobScheduler then never starts the job and
     * the device goes silent without a trace (#233). The pinned HTTPS call proves reachability.
     */
    internal fun network(): NetworkRequest = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    /** Whether a sync job (periodic or immediate) is pending. */
    fun hasPendingJob(context: Context): Boolean {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return false
        return scheduler.getPendingJob(PERIODIC) != null || scheduler.getPendingJob(IMMEDIATE) != null
    }

    internal fun demandsValidation(job: JobInfo): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            job.requiredNetwork?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true

    private fun intervalMillis(pullMinutes: Long?) = (pullMinutes ?: DEFAULT_PULL_MINUTES) * 60_000L

    internal fun job(context: Context, periodic: Boolean, pullMinutes: Long? = null): JobInfo =
        JobInfo.Builder(if (periodic) PERIODIC else IMMEDIATE, ComponentName(context, RemoteTestJobService::class.java))
            .apply {
                // Remote enrolment needs SDK 29+ (RemoteEngine.MIN_SDK), so jobs exist only there.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setRequiredNetwork(network())
                else setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            }
            .setPersisted(true)
            .setBackoffCriteria(30_000, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
            .apply { if (periodic) setPeriodic(intervalMillis(pullMinutes)) }
            .build()
}

/** JobService delegates delays and process-death retry to JobScheduler. */
internal object RemoteClientCycle {
    private const val STALE = "sync-response-stale"

    fun run(ready: () -> Boolean, failed: (Exception) -> Unit = {}, attempt: () -> Boolean): Boolean {
        if (!ready()) return false
        return try {
            attempt()
        } catch (error: RemoteHttpRefusal) {
            failed(error)
            // The caller explicitly restarts an expired challenge. Other permanent
            // refusals can be inspected on the server and retried on a later period.
            error.status == 408 || error.status == 429 || error.status >= 500
        } catch (error: Exception) {
            failed(error)
            true
        }
    }

    /** A fixed code for the console. Never an exception's class name, which R8 renames. */
    fun failureCode(error: Exception): String = when (error) {
        is RemoteHttpRefusal -> "http-${error.status}" + (error.code?.let { "-$it" } ?: "")
        is PolicyReconciliationCoordinator.PolicyThreadTimeoutException -> "policy-thread-timeout"
        is java.net.UnknownHostException -> "dns"
        is javax.net.ssl.SSLException, is java.security.cert.CertificateException -> "tls"
        is java.net.SocketTimeoutException -> "timeout"
        is java.io.IOException -> "network"
        else -> "sync-error"
    }.let(RemoteSyncDiagnostics::normalise)

    fun sync(
        clock: RemoteSyncClock,
        cancelled: () -> Boolean,
        prepare: () -> RemotePolicyRuntime.SyncRequest?,
        send: (RemotePolicyRuntime.SyncRequest, Long) -> ByteArray?,
        apply: (RemotePolicyRuntime.SyncRequest, ByteArray) -> RemotePolicyRuntime.SyncResult,
        discard: (RemotePolicyRuntime.SyncRequest) -> Unit,
        reportError: (String) -> Unit,
    ): Boolean {
        var clockRetryAvailable = true
        var replies = 0
        // Report applied changes promptly, with at most four replies per job.
        while (replies < 4 && !cancelled()) {
            val request = prepare() ?: return true
            try {
                if (cancelled()) return true
                val bytes = send(request, clock.timestamp()) ?: return true
                // A received reply still belongs to this exchange after onStopJob.
                val result = apply(request, bytes)
                if (result.retry) return true
                if (!result.followUp) return false
                replies++
            } catch (error: RemoteHttpRefusal) {
                if (error.status != 409 || error.code != STALE) throw error
                reportError(STALE)
                if (!clockRetryAvailable || !clock.correct(error.clockSample)) throw error
                clockRetryAvailable = false
            } finally {
                discard(request)
            }
        }
        return true
    }
}

/**
 * Ordered failover over the signed server list (C1). Every job tries the list in order, primary
 * first, so a tablet goes back to the primary (the only server that signs commands) as soon as
 * it answers. A server counts as reachable only after a reply that passed verification; after
 * that the job stays with it. A newly signed list replaces the confirmed one only after such a
 * reply from a server on the new list, so a wrong or unreachable URL cannot strand the tablet.
 */
internal object RemoteServerFailover {
    const val MAX_SERVERS = 6

    class Attempt {
        var replied = false
        var accepted = false
    }

    fun candidates(listed: List<String>, confirmed: List<String>): List<String> =
        (listed + confirmed).mapNotNull { runCatching { RemoteClientWire.serverUrl(it) }.getOrNull() }
            .distinct().take(MAX_SERVERS)

    /** The list to keep after [server] answered: the signed list once one of its servers answered. */
    fun confirmed(server: String, listed: List<String>, confirmed: List<String>): List<String> {
        val normalised = listed.mapNotNull { runCatching { RemoteClientWire.serverUrl(it) }.getOrNull() }
        return if (server in normalised) normalised else confirmed
    }

    fun <T> run(
        candidates: List<String>, cancelled: () -> Boolean, verified: (String) -> Unit,
        attempt: (String, Attempt) -> T, idle: T,
    ): T {
        var outcome: Result<T> = Result.success(idle)
        for (server in candidates) {
            if (cancelled()) break
            val state = Attempt()
            outcome = runCatching { attempt(server, state) }
            if (state.accepted) verified(server)
            // A later failure on a server that answered stays on that server for this job.
            if (state.accepted || (outcome.isSuccess && !state.replied)) break
        }
        return outcome.getOrThrow()
    }
}

internal class RemoteSyncClock(private val wallMillis: () -> Long = System::currentTimeMillis) {
    private var offsetMillis = 0L

    fun timestamp(): Long = (wallMillis() + offsetMillis) / 1000

    fun correct(sample: RemoteClockSample?): Boolean {
        if (sample == null || sample.serverMillis <= 0 || sample.receivedMillis <= 0) return false
        val estimate = sample.serverMillis - sample.receivedMillis
        if (estimate !in -MAX_OFFSET_MS..MAX_OFFSET_MS) return false
        offsetMillis = estimate
        return true
    }

    private companion object {
        // Small: a wider bound would let an HTTPS interceptor obtain future-dated signed reports to replay later.
        const val MAX_OFFSET_MS = 10 * 60_000L
    }
}

private class RemoteTestClient(private val context: Context) {
    private val store = RemoteClientStore(context)
    private val identity = AndroidRemoteIdentity(context)
    private val clock = RemoteSyncClock()
    // Only the job executor runs this client.
    private var firstPrepare = true

    fun run(cancelled: () -> Boolean): Boolean {
        val config = store.config() ?: return false
        // Enrolment always uses the QR's server.
        if (config.ticket != null && !enrol(RemoteHttps(config.server, config.pins), config, config.ticket, cancelled)) {
            return true
        }
        val key = store.identity() ?: return true.also {
            RemoteSyncDiagnostics.attempt(context, "not-enrolled")
        }
        val listed = RemotePolicyRuntime.keySetServers(context)
        val confirmed = store.servers(config)
        firstPrepare = true

        return RemoteServerFailover.run(
            RemoteServerFailover.candidates(listed, confirmed), cancelled,
            verified = { server ->
                val next = RemoteServerFailover.confirmed(server, listed, confirmed)
                if (next != confirmed) store.confirmServers(next)
            },
            attempt = { server, state -> sync(RemoteHttps(server, config.pins), key, cancelled, state) },
            idle = true,
        )
    }

    private fun sync(api: RemoteHttps, key: String, cancelled: () -> Boolean, state: RemoteServerFailover.Attempt) =
        RemoteClientCycle.sync(
            clock, cancelled,
            prepare = {
                var blocker: String? = null
                RemotePolicyRuntime.prepareSync(context) { blocker = it }.also {
                    // A job always has something to send; nothing on its first request is a blocker (#233).
                    if (it == null && firstPrepare) {
                        RemoteSyncDiagnostics.attempt(context, blocker ?: "prepare-blocked")
                    }
                    firstPrepare = false
                }
            },
            send = { request, timestamp ->
                val signature = identity.sign(key, RemoteClientWire.syncTranscript(timestamp, request.body))
                if (cancelled()) null else api.request(RemoteClientWire.SYNC, request.body, mapOf(
                    RemoteClientWire.TIMESTAMP_HEADER to timestamp.toString(),
                    RemoteClientWire.SIGNATURE_HEADER to signature,
                ))
            },
            apply = { request, bytes ->
                state.replied = true
                RemotePolicyRuntime.receiveAndApply(context, request.exchange, RemoteClientWire.syncReply(bytes)).also {
                    if (it.accepted) {
                        state.accepted = true
                        RemoteSyncDiagnostics.success(context)
                    } else {
                        RemoteSyncDiagnostics.attempt(context, "reply-refused")
                    }
                }
            },
            discard = { RemotePolicyRuntime.discardExchange(context, it.exchange) },
            reportError = { RemotePolicyRuntime.recordSyncError(context, it) },
        )

    private fun enrol(api: RemoteHttps, config: RemoteClientConfig, ticket: String, cancelled: () -> Boolean): Boolean {
        var pending = store.pending()
        val bound = RemotePolicyRuntime.boundDevice(context)
        if (bound != null) return pending != null && pending.deviceId == bound && store.complete(config, pending)
        if (cancelled() || !RemotePolicyRuntime.baselineVerified(context) || cancelled()) return false
        if (pending == null) {
            val body = WireJson.canonical(mapOf("ticket" to ticket))
            if (cancelled()) return false
            val challenge = RemoteClientWire.challenge(api.request(RemoteClientWire.START, body))
            pending = RemoteClientStore.Pending(challenge)
            if (!store.savePending(pending)) return false
        }
        if (cancelled()) return false
        val proof = if (pending.finish != null) pending else {
            identity.prepare(pending.challenge, ticket, config.root).also {
                if (!store.savePending(it)) return false
            }
        }
        if (cancelled()) return false
        val device = try {
            RemoteClientWire.enrolled(api.request(RemoteClientWire.FINISH, requireNotNull(proof.finish).toByteArray()))
        } catch (failure: RemoteHttpRefusal) {
            if (failure.status != 410 || failure.code != "challenge-expired") throw failure
            if (store.savePending(null)) identity.forgetExpired(proof.challenge)
            return false
        }
        require(device.deviceId == proof.deviceId)
        val fleet = URLEncoder.encode(device.fleetId, Charsets.UTF_8.name())
        if (cancelled()) return false
        val root = RemoteClientWire.root(api.request(RemoteClientWire.KEY_SET + "?fleetId=" + fleet), device.fleetId)
        if (cancelled() || RemotePolicyRuntime.finishEnrolment(context, device, config.root, root) != null) return false
        return store.complete(config, proof)
    }
}
