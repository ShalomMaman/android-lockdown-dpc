package com.example.lockdowndpc.policy

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyPermanentlyInvalidatedException
import com.example.lockdowndpc.BuildConfig
import com.example.lockdowndpc.health.DeviceHealthCollector
import com.example.lockdowndpc.health.DeviceHealthRedaction
import com.example.lockdowndpc.remote.DocumentType
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.RecoveryPinFile
import com.example.lockdowndpc.remote.RemoteReanchor
import com.example.lockdowndpc.remote.RemoteBinding
import com.example.lockdowndpc.remote.RemoteClientWire
import com.example.lockdowndpc.remote.RemoteClientWire.fields
import com.example.lockdowndpc.remote.RemoteCrypto
import com.example.lockdowndpc.remote.RemoteDocument
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteFailure
import com.example.lockdowndpc.remote.RemoteJournal
import com.example.lockdowndpc.remote.RemoteJournalGuardFile
import com.example.lockdowndpc.remote.OfflineAdmin
import com.example.lockdowndpc.remote.OfflineAdminWindow
import com.example.lockdowndpc.remote.PreferencesOfflineAdminWindows
import com.example.lockdowndpc.remote.RemoteOverride
import com.example.lockdowndpc.remote.RemoteRefusalStore
import com.example.lockdowndpc.remote.RemoteRefusals
import com.example.lockdowndpc.remote.RemoteSchema
import com.example.lockdowndpc.remote.RemoteSync
import com.example.lockdowndpc.remote.RemoteTime
import com.example.lockdowndpc.remote.RemoteVerifier
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.KeyStore
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Policy-thread owner of the journal. Provisioning and sync entry points are gated separately. */
internal object RemotePolicyRuntime {
    private data class Open(
        val projection: RemotePolicyProjection, val engine: RemoteEngine, val verifier: RemoteVerifier,
        val refusals: RemoteRefusalStore,
        var sync: RemoteSync? = null, var syncErrors: List<String> = emptyList(),
        var lastAdminRelock: Long? = null,
    )

    private var open: Open? = null
    private var guardMac: (ByteArray, Boolean) -> ByteArray = ::keystoreGuardMac
    private var pinMac: (ByteArray, Boolean) -> ByteArray = ::keystorePinMac
    private var recoveryMac: (ByteArray, Boolean) -> ByteArray = ::keystoreRecoveryMac
    private val policyRefusal = MutableStateFlow<String?>(null)
    val policyRefusals = policyRefusal.asStateFlow()

    @JvmStatic
    fun reconcile(context: Context): LockdownPolicyController.PolicyResult {
        if (!remoteEnabled(context)) {
            return RemotePolicyApplier.refusedLegacyPass()
        }
        return try {
            val current = open(context.applicationContext)
            val storeFailure = current.engine.checkStores()
            val relock = attemptAdminRelock(context, current)
            storeFailure?.let { return failed(it) }
            if (!commitRemoteMode(context, current.engine)) {
                current.engine.revokeReleases()
                return failed(WRITE_FAILED)
            }
            // Before enrolment commits the baseline there is no generation to project.
            // The stores are still untouched, so the marker's containment pass applies.
            if (current.engine.state.policy == null) {
                // After a re-anchor, keep the live restrictions until a replacement arrives.
                if (current.engine.state.reanchored) return failed(DISABLED)
                if (!BuildConfig.REMOTE_ENROLMENT_ENABLED) return LockdownPolicyController.applyRemoteContainment(context)
                current.engine.commitBaseline(RemoteProvisioning.baseline())?.let { return failed(it) }
            }
            val pass = relock ?: current.engine.reconcile().also { finishAdminPass(context, current.engine, it) }
            if (pass.failure != null) {
                if (isInlinePolicyRefusal(pass.failure.code)) policyRefusal.value = pass.failure.code
                return failed(pass.failure)
            }
            val result = current.projection.lastResult
            if (pass.verified && current.engine.state.reanchored && !ManagementModeStore.commitRemote(context)) {
                return failed(WRITE_FAILED)
            }
            if (pass.applied && result != null) result
            else if (result != null && !result.applied()) result
            else failed(RemoteFailure("remote-policy-unverified"))
        } catch (_: Exception) {
            failed(RemoteFailure("journal-write-failed"))
        }
    }

    fun baselineVerified(context: Context): Boolean = onRemoteThread(context, false) {
        if (engine.state.reanchored || engine.state.policy?.version?.let { it != 0L } == true) {
            return@onRemoteThread false
        }
        if (engine.state.policy == null && engine.commitBaseline(RemoteProvisioning.baseline()) != null) {
            return@onRemoteThread false
        }
        val generation = engine.state.generation()
        engine.failure == null && generation != null &&
            (engine.state.verified == generation || engine.reconcile()
                .also { finishAdminPass(context, engine, it) }.verified)
    }

    fun boundDevice(context: Context): String? = onRemoteThread(context, null, revoke = false) {
        if (engine.failure != null || (engine.state.trust?.version ?: 0L) == 0L) null
        else engine.state.binding?.deviceId
    }

    /** The verified key set's ordered server list, primary first; empty before enrolment. */
    fun keySetServers(context: Context): List<String> =
        onRemoteThread(context, emptyList(), revoke = false, timeoutMillis = syncPolicyWaitMs) {
        if (engine.failure != null) emptyList() else engine.state.trust?.servers().orEmpty()
    }

    fun finishEnrolment(
        context: Context, device: RemoteClientWire.Enrolled, pin: String, root: String,
    ): RemoteFailure? = onRemoteThread(context, DISABLED, WRITE_FAILED, resumeMode = false) {
        engine.installEnrolmentKeySet(verifier, RemoteBinding(device.fleetId, device.deviceId), pin, root,
            device.keySet, Build.VERSION.SDK_INT)?.let { return@onRemoteThread it }
        refusals.clear()
        WRITE_FAILED.takeUnless { ManagementModeStore.commitRemote(context) }
    }

    fun bindFleet(context: Context, binding: RemoteBinding, pinnedId: String, rootSpki: String): RemoteFailure? =
        onRemoteThread(context, DISABLED, WRITE_FAILED, resumeMode = false) {
            val app = context.applicationContext
            val sdk = Build.VERSION.SDK_INT
            val trust = engine.state.trust
            val interrupted = !engine.lost && !engine.state.reanchored && sdk >= RemoteEngine.MIN_SDK && engine.state.binding == binding &&
                trust != null && trust.version == 0L && trust.root == rootSpki && RemoteCrypto.keyId(rootSpki) == pinnedId &&
                ManagementModeStore.read(app) == ManagementMode.ENROLLING
            if (!interrupted) {
                engine.bindFleet(verifier, binding, pinnedId, rootSpki, sdk)?.let { return@onRemoteThread it }
                refusals.clear()
            }
            WRITE_FAILED.takeUnless { ManagementModeStore.commitRemote(app) }
        }

    /** Read status on the writer's thread so an in-progress two-store write is never reported as damage. */
    fun journalFailure(context: Context): RemoteFailure? = try {
        PolicyReconciliationCoordinator.callOnPolicyThread {
            val app = context.applicationContext
            if (!remoteEnabled(app)) return@callOnPolicyThread null
            open?.let { return@callOnPolicyThread it.engine.checkStores() }
            openJournal(app).failure
        }
    } catch (_: Exception) {
        RemoteJournal.JOURNAL_LOST
    }

    fun reanchorStatus(context: Context): RemoteReanchor.Status =
        onRemoteThread(context, RemoteReanchor.Status(), RemoteReanchor.Status(RemoteJournal.JOURNAL_LOST,
            error = WRITE_FAILED), resumeMode = false, revoke = false) {
            engine.reanchorStatus(now(context))
        }

    fun reanchor(context: Context, envelope: ByteArray, rootFingerprint: String?): RemoteFailure? =
        onRemoteThread(context, DISABLED, WRITE_FAILED, resumeMode = false, revoke = false) {
            val result = engine.reanchor(verifier, envelope, rootFingerprint, now(context)) {
                ManagementModeStore.commitReanchorEnrolling(context.applicationContext)
            }
            if (result == null) {
                // Re-anchor intentionally discards the previous committed policy.
                if (engine.needsAdminRelock(now(context))) projection.containAdminRelock()
                sync = null
                policyRefusal.value = null
                refusals.clear()
            }
            result
        }

    fun beginExchange(context: Context): RemoteSync.Exchange? = onRemoteThread(context, null) {
        val binding = engine.state.binding ?: return@onRemoteThread null
        if (engine.settleInterruptedCommands() != null) return@onRemoteThread null
        val sync = this.sync ?: RemoteSync(verifier, binding).also { this.sync = it }
        val nonce = ByteArray(32).also { SecureRandom().nextBytes(it) }
        sync.begin(RemoteCrypto.encode(nonce), now(context))
    }

    data class SyncRequest(val exchange: RemoteSync.Exchange, val body: ByteArray)

    /**
     * [blocked] receives a fixed code for every way out without a request (#233). A policy
     * thread that stays busy past [syncPolicyWaitMs] throws PolicyThreadTimeoutException.
     */
    fun prepareSync(context: Context, blocked: (String) -> Unit = {}): SyncRequest? =
        onRemoteThread(context, null, timeoutMillis = syncPolicyWaitMs, blockedBy = blocked) {
            val generation = engine.state.generation()
            if (!engine.needsAdminRelock(now(context)) &&
                (generation == null || engine.state.verified != generation)
            ) {
                finishAdminPass(context, engine, engine.reconcile())
            }
            engine.failure?.let {
                blocked(RemoteSyncDiagnostics.normalise("engine-${it.code}"))
                return@onRemoteThread null
            }
            if (engine.state.generation() == null && !engine.state.awaitingReplacementPolicy) {
                blocked("no-policy")
                return@onRemoteThread null
            }
            val report = report(context, this)
            val exchange = beginExchange(context) ?: run {
                blocked("exchange-unavailable")
                return@onRemoteThread null
            }
            SyncRequest(exchange, RemoteClientWire.syncBody(exchange, engine.state, report))
        }

    /**
     * How long each policy-thread call on the sync path waits before giving up with
     * policy-thread-timeout. Every call the job makes is bounded, so a wedged policy thread
     * cannot hold the job executor (#233). Tests shorten it.
     */
    @Volatile internal var syncPolicyWaitMs = 3 * 60_000L

    fun discardExchange(context: Context, exchange: RemoteSync.Exchange) {
        onRemoteThread(context, Unit, revoke = false, timeoutMillis = syncPolicyWaitMs) { sync?.discard(exchange) }
    }

    fun committedPullMinutes(context: Context): Long? =
        onRemoteThread(context, null, resumeMode = false, revoke = false) { engine.committedPullMinutes() }

    fun recordSyncError(context: Context, code: String) {
        onRemoteThread(context, Unit, resumeMode = false, revoke = false, timeoutMillis = syncPolicyWaitMs) {
            syncErrors = (syncErrors + code).distinct()
        }
    }

    /** Apply an arrived response through the live exchange and its journal, even if the job stopped. */
    fun receiveAndApply(
        context: Context, exchange: RemoteSync.Exchange, reply: RemoteClientWire.SyncReply,
    ): SyncResult = onRemoteThread(context, SyncResult(retry = true), timeoutMillis = syncPolicyWaitMs) {
        val previous = engine.state
        val response = receive(context, exchange, reply.nonce, reply.documents)
        syncErrors = listOfNotNull(response.failure?.code) +
            response.decisions.mapNotNull { it.failure?.code }.distinct()
        if (response.failure != null) return@onRemoteThread SyncResult(retry = true)
        // The reply matched the exchange. It counts as a real answer for failover unless it carried
        // a document that failed authentication: then another listed server gets its turn.
        val authentic = authentic(response.decisions.map { it.failure?.code })
        val accepted = engine.state
        (accepted.commands.keys - previous.commands.keys).sorted().forEach { dispatch(context, it) }
        val changed = accepted.generation() != previous.generation()
        val target = engine.state.generation()
        val pass = attemptAdminRelock(context, this) ?: when {
            target == null -> RemoteEngine.Pass(false)
            engine.state.verified == target -> RemoteEngine.Pass(true)
            else -> engine.ensureProjected().also { finishAdminPass(context, engine, it) }
        }
        val verified = pass.verified
        if (verified && engine.state.reanchored && !ManagementModeStore.commitRemote(context)) {
            return@onRemoteThread SyncResult(retry = true, accepted = authentic)
        }
        SyncResult(retry = !pass.applied || WRITE_FAILED.code in syncErrors, accepted = authentic,
            followUp = changed || accepted.trust != previous.trust || accepted.recoveryVersion != previous.recoveryVersion ||
                accepted.commandFloor != previous.commandFloor)
    }

    private val FORGED = setOf("doc-signature-invalid", "doc-key-unknown")

    /** No document in the reply failed its signature or key check (other refusals are ordinary). */
    internal fun authentic(decisionCodes: List<String?>): Boolean = decisionCodes.none { it in FORGED }

    /** [accepted]: the reply matched the exchange and no document in it failed authentication. */
    data class SyncResult(val retry: Boolean, val followUp: Boolean = false, val accepted: Boolean = false)

    private fun report(context: Context, current: Open): JsonObject {
        val health = DeviceHealthRedaction.redact(DeviceHealthCollector.read(context))
        val policy = health.policy()
        val counts = policy.packages()
        val state = current.engine.state
        val kept = current.refusals.read()
        return mapOf(
            "mode" to ManagementModeStore.read(context).name,
            "health" to mapOf("verification" to policy.verification().name, "ownership" to policy.ownership().name,
                "packages" to mapOf("allowed" to counts.allowed().toLong(), "blocked" to counts.blocked().toLong()),
                "familyFilter" to RemoteHealthReport.familyFilter(health.familyFilter(),
                    RemoteHealthReport.macDownMode(context)),
                "homeFilter" to RemoteHealthReport.homeFilter(context)),
            "passErrors" to policy.verificationErrors(),
            // Older servers read the codes here; lastRefusals adds the type, version and time (#206).
            "syncErrors" to (current.syncErrors + kept.values.map { it.code }).distinct(),
            "lastRefusals" to RemoteRefusals.report(kept),
            "commands" to state.commands.values.filter { it.state.finished }.sortedBy { it.sequence }.map {
                mapOf("sequence" to it.sequence, "kind" to it.kind, "state" to it.state.name, "code" to it.code,
                    "secureLock" to it.secureLock, "reapplyVerified" to it.reapplyVerified,
                    "verifiedGeneration" to it.verified?.fields("verifiedSha256"))
            },
            "recoveryUses" to state.recoveryUses,
            "auditCodes" to health.audit().map { it.eventCode() },
        )
    }

    fun receive(context: Context, exchange: RemoteSync.Exchange, nonce: String, documents: List<RemoteDocument>):
        RemoteSync.Response = onRemoteThread(context, RemoteSync.Response(DISABLED), RemoteSync.Response(WRITE_FAILED)) {
        engine.failure?.let { return@onRemoteThread RemoteSync.Response(it) }
        val pendingSync = sync ?: return@onRemoteThread RemoteSync.Response(RemoteFailure("sync-response-stale"))
        engine.receive(pendingSync, exchange, nonce, now(context), documents).also { response ->
            // The record is a report only: failing to keep it never changes the response.
            if (response.failure == null) try {
                refusals.write(RemoteRefusals.afterResponse(refusals.read(), documents, response, engine.state,
                    System.currentTimeMillis() / 1000))
            } catch (_: RuntimeException) {
            }
            val policies = response.decisions.filter { documents[it.index].type == DocumentType.POLICY }
            val reason = policies.firstNotNullOfOrNull { it.failure?.code?.takeIf(::isInlinePolicyRefusal) }
            if (reason != null || policies.any { it.failure == null }) policyRefusal.value = reason
        }
    }

    private fun isInlinePolicyRefusal(code: String) =
        code == RemotePolicyProjection.LOCALE_UNSUPPORTED || code == RemotePolicyProjection.FILTER_CLEANUP_LIMIT ||
            code == RemotePolicyProjection.LIGHT_UNSUPPORTED ||
            code == RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE

    @Volatile private var kioskRecovery: Boolean? = null
    private var kioskRecoveryForTests: ((Context) -> Boolean)? = null

    /**
     * Whether a remote kiosk may hold this device: the build gate is on, the journal
     * has no failure, it has converged after any re-anchor, and it holds a recovery
     * verifier, so the kiosk administrator gesture can reach a working kiosk-off.
     * Runs on the policy thread (inline when already there) and refreshes the cache.
     */
    @JvmStatic
    fun kioskRecoveryAvailable(context: Context): Boolean {
        val available = kioskRecoveryForTests?.invoke(context)
            ?: onRemoteThread(context, false, resumeMode = false, revoke = false, retryAdminRelock = false) {
                engine.kioskRecoveryAvailable
            }
        kioskRecovery = available
        return available
    }

    /** The last answer of [kioskRecoveryAvailable], or null before one; safe on the main thread. */
    @JvmStatic
    fun cachedKioskRecovery(): Boolean? = kioskRecovery

    internal fun setKioskRecoveryForTests(available: ((Context) -> Boolean)?) {
        kioskRecoveryForTests = available
        kioskRecovery = null
    }

    fun recover(context: Context, choices: Set<RemoteOverride>, code: String): RemoteEngine.RecoveryResult =
        onRemoteThread(context, RemoteEngine.RecoveryResult(RemoteEngine.RecoveryOutcome.REFUSED, DISABLED),
            RemoteEngine.RecoveryResult(RemoteEngine.RecoveryOutcome.REFUSED, RemoteFailure("recovery-commit-failed"))) {
            val result = engine.recover(choices, code, now(context))
            if (result.outcome == RemoteEngine.RecoveryOutcome.COMMITTED) {
                RemoteTransport.schedule(context)
                result.copy(projection = engine.ensureProjected().also { finishAdminPass(context, engine, it) })
            } else result
        }

    /** The offline administrator challenge to show, or the open window (remote-management.md 8.4). */
    fun adminStatus(context: Context): RemoteEngine.AdminStatus =
        onRemoteThread(context, RemoteEngine.AdminStatus(failure = DISABLED),
            RemoteEngine.AdminStatus(failure = WRITE_FAILED), revoke = false, retryAdminRelock = false) {
            engine.adminStatus(now(context))
        }

    /**
     * Checks an offline administrator code. An opened window is audited (and so
     * reported in the next sync's `auditCodes`) and projected once the deadline
     * job is armed. A refused code is
     * counted in the PIN-less buffer, which never displaces a security log entry.
     */
    fun redeemAdminCode(context: Context, code: String): RemoteEngine.AdminResult =
        onRemoteThread(context,
            RemoteEngine.AdminResult(RemoteEngine.AdminOutcome.REFUSED, failure = DISABLED),
            RemoteEngine.AdminResult(RemoteEngine.AdminOutcome.REFUSED, failure = RemoteEngine.ADMIN_WRITE_FAILED_RESULT)) {
            val result = engine.redeemAdmin(code, now(context)) { window ->
                OfflineAdminJobService.schedule(context, window.remainingMillis(now(context)))
            }
            val window = result.window
            if (result.outcome == RemoteEngine.AdminOutcome.OPENED && window != null) {
                AuditLog.append(context, AuditEvent.OFFLINE_ADMIN_OPENED, context.getString(
                    com.example.lockdowndpc.R.string.audit_offline_admin_opened, window.minutes, scopeCodes(window)))
                finishAdminPass(context, engine, result.projection)
            } else {
                AuditLog.recordPinless(context, AuditEvent.OFFLINE_ADMIN_REFUSED, when {
                    result.failure != null -> result.failure.code
                    result.codeChecked == true -> "wrong-code"
                    result.remainingMillis > 0 -> "locked"
                    else -> result.failure?.code ?: "refused"
                })
            }
            result
        }

    /** Ends an open offline administrator window now; the kiosk and the relaxed controls come back. */
    fun endAdminWindow(context: Context): RemoteEngine.Pass? =
        onRemoteThread(context, null, revoke = false, retryAdminRelock = false) {
            if (engine.needsAdminRelock(now(context))) return@onRemoteThread attemptAdminRelock(context, this)
            val pass = engine.endAdminWindow() ?: return@onRemoteThread null
            lastAdminRelock = SystemClock.elapsedRealtime().takeUnless { pass.verified }
            finishAdminPass(context, engine, pass, ended = true)
            pass
        }

    /**
     * Returns whether the scheduled re-lock still needs another attempt. When the
     * remote runtime cannot be reached (for example an unreadable management-mode
     * marker) while a restore is owed, the strict local floor holds and another
     * attempt is asked for.
     */
    fun settleAdminWindow(context: Context, fromJob: Boolean): Boolean {
        var reached = false
        val retry = onRemoteThread(context, false, true, resumeMode = false, revoke = false, retryAdminRelock = false) {
            reached = true
            val pass = attemptAdminRelock(context, this, deadline = true, fromJob = fromJob)
            pass?.let { !it.verified } ?: (fromJob && engine.liveAdminWindow(now(context)) != null)
        }
        if (reached) return retry
        val app = context.applicationContext ?: context
        if (!AdminRelockFloor.pending(app)) return retry
        PolicyReconciliationCoordinator.callOnPolicyThread { LockdownPolicyController.applyStrictLocalFloor(app) }
        return true
    }

    /**
     * At process start and after boot, once storage is unlocked: when an offline
     * administrator window still owes its restore, the strict local floor holds
     * first and the restore is attempted. Without the device-protected marker
     * nothing is queued, so an ordinary start never opens the journal.
     */
    @JvmStatic
    fun retryAdminRelockOnStart(context: Context) {
        val app = context.applicationContext ?: context
        if (!AdminRelockFloor.pending(app) || !AdminRelockFloor.storageUnlocked(app)) return
        PolicyReconciliationCoordinator.runOnPolicyThread {
            val reached = onRemoteThread(app, false, resumeMode = false, revoke = false, retryAdminRelock = false) {
                if (engine.needsAdminRelock(now(app))) {
                    projection.containAdminRelock()
                    attemptAdminRelock(app, this)
                }
                true
            }
            // Without a runtime the restore cannot run; the floor still holds.
            if (!reached && AdminRelockBootReceiver.owesRestore(app)) {
                LockdownPolicyController.applyStrictLocalFloor(app)
            }
        }
    }

    private fun attemptAdminRelock(context: Context, current: Open, deadline: Boolean = false,
                                   fromJob: Boolean = false): RemoteEngine.Pass? {
        val now = now(context)
        val engine = current.engine
        if (!engine.needsAdminRelock(now, deadline)) return null
        if (!fromJob && current.lastAdminRelock?.let { now.elapsed - it < OfflineAdminJobService.RETRY_MILLIS } == true) {
            return RemoteEngine.Pass(false, RemoteEngine.ADMIN_RELOCK_PENDING)
        }
        current.lastAdminRelock = now.elapsed
        val pass = engine.ensureProjected(deadline)
        if (pass.verified) current.lastAdminRelock = null
        finishAdminPass(context, engine, pass, fromJob = fromJob || deadline)
        return pass
    }

    private fun finishAdminPass(context: Context, engine: RemoteEngine, pass: RemoteEngine.Pass?,
                                ended: Boolean = false, fromJob: Boolean = false) {
        pass?.closedAdminWindow?.let { auditAdminClosed(context, it, ended) }
        if (!fromJob && pass?.verified != true && engine.needsAdminRelock(now(context))) {
            OfflineAdminJobService.scheduleRetry(context)
        }
    }

    private fun scopeCodes(window: OfflineAdminWindow) =
        OfflineAdmin.Scope.entries.filter { it in window.scopes }.joinToString(",") { it.code }

    private fun auditAdminClosed(context: Context, window: OfflineAdminWindow, ended: Boolean) {
        AuditLog.append(context, AuditEvent.OFFLINE_ADMIN_CLOSED, context.getString(
            if (ended) com.example.lockdowndpc.R.string.audit_offline_admin_ended
            else com.example.lockdowndpc.R.string.audit_offline_admin_expired, scopeCodes(window)))
    }

    fun dispatch(context: Context, sequence: Long): RemoteFailure? = onRemoteThread(context, DISABLED, WRITE_FAILED) {
        engine.dispatch(sequence, { now(context) }, object : RemoteEngine.CommandPlatform {
            override fun isDeviceSecure(): Boolean =
                requireNotNull(context.getSystemService(KeyguardManager::class.java)).isDeviceSecure

            override fun lockNow() {
                val dpm = requireNotNull(context.getSystemService(DevicePolicyManager::class.java))
                check(dpm.isDeviceOwnerApp(context.packageName))
                dpm.lockNow()
            }
        })
    }

    /**
     * [blockedBy] receives a fixed code when the work does not run or fails: gate-closed,
     * intent-missing, local-mode, open-failed, checkstores-failed, relock-failed,
     * revoke-failed, commit-mode-failed or work-failed. Never an exception's class name,
     * which R8 renames. [timeoutMillis] bounds the wait for the shared policy thread (0: none).
     */
    private fun <T> onRemoteThread(
        context: Context, blocked: T, failed: T = blocked, resumeMode: Boolean = true,
        revoke: Boolean = true, retryAdminRelock: Boolean = true, timeoutMillis: Long = 0L,
        blockedBy: (String) -> Unit = {}, work: Open.() -> T
    ): T =
        PolicyReconciliationCoordinator.callOnPolicyThread({
            val app = context.applicationContext
            var stage = "gate-closed"
            try {
                remoteDisabledReason(app)?.let {
                    blockedBy(it)
                    return@callOnPolicyThread blocked
                }
                stage = "open-failed"
                val current = open(app)
                stage = "checkstores-failed"
                current.engine.checkStores()
                stage = "relock-failed"
                if (retryAdminRelock) attemptAdminRelock(app, current)
                stage = "revoke-failed"
                if (revoke) current.engine.revokeReleases()
                stage = "commit-mode-failed"
                if (resumeMode && !commitRemoteMode(app, current.engine)) {
                    blockedBy(stage)
                    return@callOnPolicyThread failed
                }
                stage = "work-failed"
                current.work()
            } catch (_: Exception) {
                blockedBy(stage)
                failed
            }
        }, timeoutMillis)

    /** Why remote management is off, as a fixed code, or null when it is on. */
    private fun remoteDisabledReason(context: Context): String? = when {
        !RemoteEnrolmentGate.permits() -> "gate-closed"
        !ManagementModeStore.hasCommittedRemoteIntent(context) -> "intent-missing"
        ManagementModeStore.read(context).usesLocalPolicy() -> "local-mode"
        else -> null
    }

    private fun remoteEnabled(context: Context): Boolean =
        RemoteEnrolmentGate.permits() && ManagementModeStore.hasCommittedRemoteIntent(context) &&
            !ManagementModeStore.read(context).usesLocalPolicy()

    /** A restart between the journal commit and the mode commit can finish the transition. */
    private fun commitRemoteMode(context: Context, engine: RemoteEngine): Boolean =
        engine.lost || engine.state.binding == null || engine.state.trust == null ||
            engine.state.reanchored || engine.state.trust?.version == 0L ||
            ManagementModeStore.commitRemote(context)

    private fun now(context: Context) = RemoteTime(
        try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1).toLong()
        } catch (_: RuntimeException) {
            -1L
        },
        SystemClock.elapsedRealtime()
    )

    private val DISABLED = RemoteFailure(RemotePolicyApplier.UNAVAILABLE)
    private val WRITE_FAILED = RemoteFailure("journal-write-failed")

    private fun open(context: Context): Open = open ?: run {
        val schema = context.assets.open("v1.schema.json").use { RemoteSchema(it.readBytes()) }
        val projection = RemotePolicyProjection(context)
        val journal = openJournal(context).also { it.preserveLegacyPin() }
        val engine = RemoteEngine(journal, schema, projection, { data, create -> recoveryMac(data, create) },
            recoveredModeReady = { ManagementModeStore.read(context) == ManagementMode.REMOTE },
            adminWindows = PreferencesOfflineAdminWindows(
                context.getSharedPreferences(PreferencesOfflineAdminWindows.PREFS, Context.MODE_PRIVATE),
                { preferencesFilesAbsent(context, PreferencesOfflineAdminWindows.PREFS) },
                // Device-protected, so the locked-boot receiver can read it (AdminRelockFloor).
                AdminRelockFloor.markerPrefs(context)),
            clock = { now(context) },
            exactAlarms = { ScheduleAlarm.exactPermitted(context) })
        // Store writes are authorized only for the generation this journal holds.
        AdminAuthority.CommittedPolicy.bindJournal { if (engine.lost) null else engine.state.generation()?.sha256 }
        val refusals = RemoteRefusalStore(context.getSharedPreferences(RemoteRefusalStore.PREFS, Context.MODE_PRIVATE))
        Open(projection, engine, RemoteVerifier(schema), refusals).also { open = it }
    }

    private fun openJournal(context: Context): RemoteJournal {
        return RemoteJournal(
            context.getSharedPreferences(JOURNAL_PREFS, Context.MODE_PRIVATE),
            context.getSharedPreferences(JOURNAL_MARKER_PREFS, Context.MODE_PRIVATE),
            RemoteJournalGuardFile(File(context.noBackupFilesDir, JOURNAL_GUARD_FILE), guardMac),
            journalFileAbsent = { preferencesFilesAbsent(context, JOURNAL_PREFS) },
            markerFileAbsent = { preferencesFilesAbsent(context, JOURNAL_MARKER_PREFS) },
            remoteCommitted = { ManagementModeStore.hasPreviouslyBound(context) },
            recoveryPinFile = RecoveryPinFile(File(context.noBackupFilesDir, RECOVERY_PIN_FILE), pinMac)
        )
    }

    private fun preferencesFilesAbsent(context: Context, name: String): Boolean {
        val base = File(context.dataDir, "shared_prefs/$name.xml")
        return Files.notExists(base.toPath(), NOFOLLOW_LINKS) &&
            Files.notExists(File(base.path + ".bak").toPath(), NOFOLLOW_LINKS)
    }

    /** JVM tests build a new application for every test. The opened journal belongs to the previous one. */
    internal fun closeForTests() {
        open = null
        policyRefusal.value = null
    }

    internal fun setGuardMacForTests(mac: ((ByteArray, Boolean) -> ByteArray)?) {
        guardMac = mac ?: ::keystoreGuardMac
    }

    internal fun setPinMacForTests(mac: ((ByteArray, Boolean) -> ByteArray)?) {
        pinMac = mac ?: ::keystorePinMac
    }

    internal fun setRecoveryMacForTests(mac: ((ByteArray, Boolean) -> ByteArray)?) {
        recoveryMac = mac ?: ::keystoreRecoveryMac
    }

    const val RECOVERY_PIN_FILE = "remote-recovery-pin"
    const val JOURNAL_PREFS = "remote_policy_journal"
    const val JOURNAL_MARKER_PREFS = "remote_policy_journal_marker"
    const val JOURNAL_GUARD_FILE = "remote-policy-guard"

    private fun failed(failure: RemoteFailure) =
        LockdownPolicyController.PolicyResult(false, false, 0, 0, listOf(failure.code))

    private fun keystoreRecoveryMac(data: ByteArray, create: Boolean): ByteArray =
        keystoreMac("remote_recovery_hmac", data, create)

    private fun keystoreGuardMac(data: ByteArray, create: Boolean): ByteArray =
        keystoreMac("remote_journal_guard_hmac", data, create, replaceInvalidated = true)

    private fun keystorePinMac(data: ByteArray, create: Boolean): ByteArray =
        keystoreMac("remote_reanchor_pin_hmac", data, create, replaceInvalidated = true)

    private fun keystoreMac(
        alias: String, data: ByteArray, create: Boolean, replaceInvalidated: Boolean = false
    ): ByteArray {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        fun generate(): SecretKey {
            check(create)
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256).build())
                generateKey()
            }
        }
        fun sign(key: SecretKey): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(key)
            doFinal(data)
        }
        try {
            return sign((store.getKey(alias, null) as SecretKey?) ?: generate())
        } catch (failure: Exception) {
            if (!create || !replaceInvalidated ||
                (failure !is KeyPermanentlyInvalidatedException && failure !is UnrecoverableKeyException)) throw failure
            store.deleteEntry(alias)
            return sign(generate())
        }
    }
}
