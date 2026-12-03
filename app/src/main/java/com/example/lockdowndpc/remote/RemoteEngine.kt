package com.example.lockdowndpc.remote

import com.example.lockdowndpc.security.PinLockoutPolicy

/** The journal's record of what a pass is about to make visible, written before the first such call. */
internal fun interface ReleaseLedger {
    fun record(packages: Set<String>): Boolean
}

internal interface RemoteProjection {
    /** Throws when the device stores cannot hold a schema-valid policy. Runs before the journal commit. */
    fun validate(policy: JsonObject) {}

    /** Persist the full effective policy. A refused write aborts the current pass. */
    fun project(policy: JsonObject, target: Generation): Boolean
    fun apply(target: Generation, stillCurrent: () -> Boolean): Boolean = false

    /** A pass that makes a hidden package visible records it in [releases] first. */
    fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger): Boolean =
        apply(target, stillCurrent)

    fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger,
              allowKioskWifiConfiguration: Boolean): Boolean = apply(target, stillCurrent, releases)

    /** Hides again what an unverified pass made visible. Returns the packages not proven hidden. */
    fun revoke(packages: Set<String>): Set<String> = emptySet()

    /** Enforces local restrictions while the committed policy cannot be restored. */
    fun containAdminRelock() {}
}

/** All entry points, including recovery and dispatch, run on the same policy thread. */
internal class RemoteEngine(
    private val journal: RemoteJournal,
    private val schema: RemoteSchema,
    private val projection: RemoteProjection,
    private val recoveryMac: (ByteArray, Boolean) -> ByteArray,
    private val commandProcess: CommandProcess = CommandProcess(),
    private val recoveredModeReady: (() -> Boolean)? = null,
    private val adminWindows: OfflineAdminWindows = MemoryOfflineAdminWindows(),
    private val clock: () -> RemoteTime = { RemoteTime(-1, -1) },
    /** Whether a window's deadline alarm can be exact; no window opens without it. */
    private val exactAlarms: () -> Boolean = { true },
) {
    internal class CommandProcess {
        val liveDispatches = mutableSetOf<Long>()
        val callsStarted = mutableSetOf<Long>()
        /** Outcomes this process knows and could not store yet. */
        val unsaved = mutableMapOf<Long, CommandEntry>()
    }

    private val liveDispatches get() = commandProcess.liveDispatches
    private val callsStarted get() = commandProcess.callsStarted
    private val unsaved get() = commandProcess.unsaved
    private val ledger = ReleaseLedger { packages -> save(state.copy(releases = state.releases + packages)) == null }
    private var reconciling = false
    private var reanchorChallenge: RemoteReanchor.Challenge? = null
    private var adminChallenge: OfflineAdmin.Challenge? = null
    private var adminRelockRequired = false
    val state: JournalState get() = journal.state
    val failure: RemoteFailure? get() = journal.failure
    val lost: Boolean get() = journal.lost
    private val recoveryConverged: Boolean
        get() {
            if (!state.reanchored) return true
            val modeReady = recoveredModeReady?.invoke()
            if (modeReady == false) return false
            if (state.reanchorPolicyVerified || state.verified != null) return true
            // A legacy window may have cleared verification after the device
            // durably returned to REMOTE. That mode is committed after read-back.
            if (modeReady != true || state.policy == null || state.recovery == null) return false
            val record = adminWindowRecord()
            return record.isFailure || record.getOrNull() != null
        }

    fun checkStores(): RemoteFailure? = journal.checkStores()

    fun committedPullMinutes(): Long? =
        state.policy?.body(schema)?.get("sync")?.asObject()?.get("pullMinutes") as Long?

    data class Pass(
        val verified: Boolean, val failure: RemoteFailure? = null, val applied: Boolean = verified,
        val closedAdminWindow: OfflineAdminWindow? = null,
    )
    enum class RecoveryOutcome { UNCHANGED, REFUSED, COMMITTED }
    data class RecoveryResult(
        val outcome: RecoveryOutcome, val failure: RemoteFailure? = null,
        val codeChecked: Boolean? = null, val remainingMillis: Long = 0,
        val projection: Pass? = null
    )

    fun bindFleet(
        verifier: RemoteVerifier, binding: RemoteBinding, pinnedId: String, rootSpki: String, sdk: Int
    ): RemoteFailure? {
        failure?.let { return it }
        // Below Android 10 the default controls cannot all be enforced, so no generation could verify.
        if (sdk < MIN_SDK) return RemoteFailure("enrolment-sdk-unsupported")
        if (state.trust != null || state.binding != null) return RemoteFailure("doc-version-rollback")
        return try {
            val trust = verifier.bootstrap(pinnedId, rootSpki, binding)
            val pin = try {
                journal.bindPin(binding, rootSpki)
            } catch (_: Exception) {
                return WRITE_FAILED
            }
            save(state.copy(trust = trust, binding = binding, recoveryPin = pin))
        } catch (error: Refused) {
            error.failure
        } catch (_: Exception) {
            RemoteFailure("doc-field-invalid")
        }
    }

    /** The transport supplies the root; the provisioning digest authenticates it. */
    fun installEnrolmentKeySet(
        verifier: RemoteVerifier, binding: RemoteBinding, pin: String, root: String, envelope: ByteArray, sdk: Int
    ): RemoteFailure? {
        failure?.let { return it }
        val baseline = state.generation()
        if (baseline?.version != 0L || state.verified != baseline) return POLICY_UNAVAILABLE
        if (state.binding != null && state.binding != binding) return RemoteFailure("doc-device-not-listed")
        return try {
            val initial = verifier.bootstrap(pin, root, binding)
            val doc = verifier.authenticate(RemoteDocument(DocumentType.KEY_SET, envelope), initial, binding)
            val current = state.trust
            if (current != null && current.root != root) refuse("doc-key-unknown")
            if (current == doc.rotatedTrust()) return null
            val floor = journal.floor(DocumentType.KEY_SET)
            verifier.checkFloorsAndBinding(doc, floor, floor, binding.deviceId, null, journal.canRetry(doc))
            if (current == null) bindFleet(verifier, binding, pin, root, sdk)?.let { return it }
            save(state.copy(trust = doc.rotatedTrust()), doc)
        } catch (error: Refused) {
            error.failure
        } catch (_: RuntimeException) {
            RemoteFailure("doc-field-invalid")
        }
    }

    fun reanchorStatus(now: RemoteTime): RemoteReanchor.Status {
        val reason = failure ?: return RemoteReanchor.Status(awaitingPolicy = !recoveryConverged)
        if (!RemoteReanchor.supports(reason)) return RemoteReanchor.Status(reason)
        val pin = journal.reanchorPin()
            ?: return RemoteReanchor.Status(reason, error = RemoteFailure("re-anchor-pin-unavailable"))
        if (!now.known) return RemoteReanchor.Status(reason, error = RemoteFailure("re-anchor-clock-unavailable"))
        val challenge = reanchorChallenge?.takeIf { it.fresh(now) } ?: RemoteReanchor.issue(now).also {
            reanchorChallenge = it
        }
        return RemoteReanchor.Status(reason, challenge.nonce, pin.needsRootFingerprint)
    }

    fun reanchor(
        verifier: RemoteVerifier, input: ByteArray, enteredRootFingerprint: String?, now: RemoteTime,
        enterEnrolling: () -> Boolean
    ): RemoteFailure? {
        val challenge = reanchorChallenge?.takeIf { it.fresh(now) }
            ?: return RemoteFailure("re-anchor-nonce-invalid")
        if (!RemoteReanchor.supports(failure)) return RemoteFailure("re-anchor-unavailable")
        val pin = journal.reanchorPin() ?: return RemoteFailure("re-anchor-pin-unavailable")
        if (pin.needsRootFingerprint && enteredRootFingerprint != pin.pin.rootFingerprint) {
            return RemoteFailure("re-anchor-root-mismatch")
        }
        val verified = try {
            verifier.authenticateReanchor(input, pin.pin, challenge.nonce)
        } catch (error: Refused) {
            return error.failure
        }
        if (DocumentType.entries.any { verified.floors.getValue(it) < journal.floor(it) }) {
            return RemoteFailure("re-anchor-floor-rollback")
        }
        // Consume before writing. A failed write requires a fresh signed challenge.
        reanchorChallenge = null
        adminChallenge = null
        if (!closeRecordedAdminWindow()) return WRITE_FAILED
        if (!journal.reanchor(verified, enterEnrolling)) return WRITE_FAILED
        liveDispatches.clear()
        callsStarted.clear()
        unsaved.clear()
        return null
    }

    fun commitBaseline(policy: JsonObject): RemoteFailure? {
        failure?.let { return it }
        if (state.policy != null || state.reanchored) return RemoteFailure("doc-version-rollback")
        return try {
            schema.requireValid("policy", policy)
            unprojectable(policy) ?: kioskWithoutRecovery(policy)
                ?: save(state.copy(policy = CommittedPolicy.fromBytes(WireJson.canonical(policy), 0)))
        } catch (error: Refused) {
            error.failure
        }
    }

    /** A policy that could never be projected is refused while the previous one is still the target. */
    private fun unprojectable(policy: JsonObject): RemoteFailure? = try {
        projection.validate(policy)
        null
    } catch (error: Refused) {
        error.failure
    } catch (_: RuntimeException) {
        RemoteFailure("doc-field-invalid", "/policy")
    }

    /**
     * A kiosk's only local way out is the kiosk-off override, which needs a recovery
     * verifier on the device. Without one (none staged yet, or the last code was
     * used) a kiosk policy is refused before commit, so the previous generation stays
     * the target. A verifier and a kiosk policy in one batch commit together:
     * documents are processed recovery first ([RemoteSync.PROCESSING_ORDER]).
     */
    private fun kioskWithoutRecovery(policy: JsonObject): RemoteFailure? {
        val mode = (policy["kiosk"] as? Map<*, *>)?.get("mode") ?: "OFF"
        return if (mode != "OFF" && state.recovery == null) KIOSK_NEEDS_RECOVERY else null
    }

    /** Whether a person holding the device can use kiosk-off now: no failure, converged, a verifier held. */
    val kioskRecoveryAvailable: Boolean
        get() = failure == null && !lost && recoveryConverged && state.recovery != null

    fun receive(sync: RemoteSync, exchange: RemoteSync.Exchange, nonce: String, now: RemoteTime,
                documents: List<RemoteDocument>): RemoteSync.Response {
        failure?.let { return RemoteSync.Response(it) }
        return sync.respond(
            exchange, nonce, now, documents, { requireNotNull(state.trust) }, journal::floor, journal::canRetry, ::accept
        )
    }

    private fun accept(doc: RemoteVerifier.Authenticated, exchange: RemoteSync.Exchange): RemoteFailure? {
        failure?.let { return it }
        if ((doc.type == DocumentType.RECOVERY || doc.type == DocumentType.COMMAND) && !recoveryConverged) {
            return POLICY_UNAVAILABLE
        }
        val next = when (doc.type) {
            DocumentType.KEY_SET -> state.copy(trust = doc.rotatedTrust())
            DocumentType.POLICY -> {
                unprojectable(doc.body.obj("policy"))?.let { return it }
                kioskWithoutRecovery(doc.body.obj("policy"))?.let { return it }
                state.copy(
                    policy = CommittedPolicy(RemoteCrypto.encode(doc.payload), doc.committedSha256, doc.version),
                    overrides = emptySet()
                )
            }
            DocumentType.RECOVERY -> {
                val salt = doc.body.text("salt")
                val mac = try {
                    recoveryMac(RemoteCrypto.decode(salt) + RemoteCrypto.decode(doc.body.text("verifier")), true)
                } catch (_: Exception) {
                    return WRITE_FAILED
                }
                state.copy(recoveryVersion = doc.version, recovery = RecoveryVerifier(salt, RemoteCrypto.encode(mac)))
            }
            DocumentType.COMMAND -> {
                if (RemoteOverride.COMMANDS_OFF in state.overrides) return RemoteFailure("commands-suspended-by-recovery")
                val entry = CommandEntry(doc.version, doc.body.text("kind"), exchange.sent)
                state.copy(commandFloor = doc.version, commands = state.commands + (entry.sequence to entry))
            }
        }
        val failure = save(next, doc)
        if (failure == null && doc.type == DocumentType.COMMAND) liveDispatches.add(doc.version)
        return failure
    }

    /**
     * The lifecycle entry point. What an unverified pass exposed is hidden again
     * before anything else is looked at, so a command that cannot be settled or
     * a journal that refuses writes cannot keep a package visible.
     */
    fun reconcile(): Pass {
        if (needsAdminRelock(clock())) return ensureProjected()
        failure?.let { return Pass(false, it) }
        revokeReleases()
        settleInterruptedCommands()?.let { return Pass(false, it) }
        return ensureProjected()
    }

    fun ensureProjected(deadline: Boolean = false): Pass {
        if (reconciling) return Pass(false)
        reconciling = true
        return try {
            val record = adminWindowRecord()
            val stored = record.getOrNull()
            val window = stored?.takeIf { adminWindowLive(it, clock()) }
            val closing = window == null && (record.isFailure || stored != null || adminRelockRequired ||
                (deadline && committedVerificationMissing()))
            if (closing) adminRelockRequired = true
            val pass = project(window, stored?.takeIf { closing }, closing)
            if ((closing && !pass.applied) || (window != null && !adminWindowLive(window, clock()))) {
                projection.containAdminRelock()
            }
            pass
        } finally {
            reconciling = false
        }
    }

    private fun project(window: OfflineAdminWindow?, closingWindow: OfflineAdminWindow?, closing: Boolean): Pass {
        return try {
            if (closingWindow != null && !markAdminRelockPending(closingWindow)) return Pass(false, WRITE_FAILED)
            failure?.let { return Pass(false, it) }
            // Nothing an earlier, unverified pass exposed survives into this one.
            revokeReleases()
            val target = state.generation() ?: return Pass(false, POLICY_UNAVAILABLE)
            val body = try {
                requireNotNull(state.policy).body(schema)
            } catch (error: Refused) {
                return Pass(false, error.failure)
            } catch (_: IllegalArgumentException) {
                return Pass(false, RemoteFailure("doc-field-invalid"))
            }
            // A recovery override replaces exactly one field; every other field keeps the committed value.
            var effective = body
            if (RemoteOverride.NETWORK_OFF in target.overrides) {
                // The whole network filter: the home filter and the family DNS filter with its route.
                effective = effective + ("homeFilter" to mapOf("enabled" to false)) +
                    ("filter" to mapOf("familyDns" to mapOf("enabled" to false)))
            }
            if (RemoteOverride.KIOSK_OFF in target.overrides) {
                effective = effective + ("kiosk" to mapOf("mode" to "OFF"))
            }
            if (window != null) {
                // Invalidate any previous committed read-back before projecting the temporary policy.
                if (state.verified != null) {
                    save(state.copy(verified = null,
                        reanchorPolicyVerified = state.reanchorPolicyVerified || state.reanchored))
                        ?.let { return Pass(false, it) }
                }
                effective = OfflineAdmin.overlay(effective, window.scopes)
            }
            if (!projection.project(effective, target)) return Pass(false, WRITE_FAILED)
            if (state.generation() != target) return Pass(false)
            if (!journal.stamp(target)) return Pass(false, WRITE_FAILED)
            val stillCurrent = { state.generation() == target && journal.stamped(target) &&
                (window == null || adminWindowLive(window, clock())) }
            if (!stillCurrent()) return Pass(false)
            val verified = try {
                if (window?.scopes?.contains(OfflineAdmin.Scope.WIFI) == true) {
                    projection.apply(target, stillCurrent, ledger, allowKioskWifiConfiguration = true)
                } else {
                    projection.apply(target, stillCurrent, ledger)
                }
            } catch (_: RuntimeException) {
                false
            }
            if (verified && stillCurrent()) {
                // The verified hash and the end of the release record are one commit.
                val failure = save(state.copy(verified = target.takeIf { window == null }, releases = emptySet(),
                    reanchorPolicyVerified = state.reanchorPolicyVerified || (state.reanchored && window == null)))
                if (failure != null) {
                    revokeReleases()
                    return Pass(false, failure)
                }
                if (closing) {
                    if (!adminWindows.clear()) return Pass(false, WRITE_FAILED, applied = true)
                    adminRelockRequired = false
                }
                return Pass(verified = window == null, applied = true,
                    closedAdminWindow = closingWindow?.copy(relockPending = true))
            }
            revokeReleases()
            Pass(false)
        } catch (error: Refused) {
            Pass(false, error.failure)
        } catch (_: RuntimeException) {
            Pass(false, WRITE_FAILED)
        }
    }

    /**
     * A package stays in the record until it is proven hidden or a pass verifies.
     * The device call does not depend on the journal taking the write that follows it.
     */
    fun revokeReleases() {
        if (journal.lost || (state.reanchored && state.policy == null)) return
        val exposed = state.releases
        if (exposed.isEmpty()) return
        val stuck = try {
            projection.revoke(exposed)
        } catch (_: RuntimeException) {
            exposed
        }
        if (stuck != exposed) save(state.copy(releases = stuck))
    }

    fun recover(choices: Set<RemoteOverride>, code: String, now: RemoteTime): RecoveryResult {
        failure?.let { return RecoveryResult(RecoveryOutcome.REFUSED, it) }
        if (!recoveryConverged) return RecoveryResult(RecoveryOutcome.REFUSED, POLICY_UNAVAILABLE)
        val stored = state.recovery ?: return RecoveryResult(RecoveryOutcome.UNCHANGED)
        if (choices.isEmpty()) return RecoveryResult(RecoveryOutcome.UNCHANGED)
        if (!now.known) return RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = false)
        val boot = PinLockoutPolicy.BootId.ofBootCount(now.boot)
        // BOOT_COUNT is required so the shared schedule never falls back to wall time.
        val evaluated = PinLockoutPolicy.evaluate(state.lockout, boot, now.elapsed, 0)
        if (evaluated.locked()) {
            if (evaluated.persistRequired() && !journal.save(state.copy(lockout = evaluated.state()))) {
                return RecoveryResult(RecoveryOutcome.REFUSED, RECOVERY_WRITE_FAILED, false)
            }
            return RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = false, remainingMillis = evaluated.remainingMillis())
        }
        // The attempt is counted durably before the code is looked at. A store that
        // cannot count gives no answer, so it cannot be used to try codes for free.
        val counted = PinLockoutPolicy.afterFailure(evaluated.state(), boot, now.elapsed, 0)
        if (!journal.save(state.copy(lockout = counted))) {
            return RecoveryResult(RecoveryOutcome.REFUSED, RECOVERY_WRITE_FAILED)
        }
        val matches = try {
            RecoveryCode.matches(code, stored) { recoveryMac(it, false) }
        } catch (_: Exception) {
            return RecoveryResult(RecoveryOutcome.REFUSED, RECOVERY_WRITE_FAILED, false)
        }
        failure?.let { return RecoveryResult(RecoveryOutcome.REFUSED, it, false) }
        if (!matches) {
            return RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = true, remainingMillis = counted.penaltyMillis())
        }

        val commands = state.commands.mapValues { (seq, entry) ->
            unsaved[seq] ?: when {
                entry.state == CommandState.DISPATCHING && seq !in liveDispatches ->
                    entry.copy(state = CommandState.OUTCOME_UNKNOWN, code = "dispatch-outcome-unknown")
                entry.state == CommandState.ACCEPTED ||
                    (entry.state == CommandState.DISPATCHING && seq !in callsStarted) ->
                    entry.copy(state = CommandState.CANCELLED, code = "cancelled-by-recovery")
                else -> entry
            }
        }
        val next = state.copy(recovery = null, recoveryUses = state.recoveryUses + 1,
            lockout = PinLockoutPolicy.LockoutState.CLEARED, overrides = state.overrides + choices, commands = commands)
        if (!closeRecordedAdminWindow()) {
            return RecoveryResult(RecoveryOutcome.REFUSED, RECOVERY_WRITE_FAILED)
        }
        if (!journal.save(next)) return RecoveryResult(RecoveryOutcome.REFUSED, RECOVERY_WRITE_FAILED)
        // A recovery ends an offline administrator window; its overrides are what holds now.
        adminChallenge = null
        settled()
        liveDispatches.retainAll(commands.filterValues { it.state == CommandState.DISPATCHING }.keys)
        return RecoveryResult(RecoveryOutcome.COMMITTED)
    }

    enum class AdminOutcome { OPENED, REFUSED }
    data class AdminStatus(
        val challenge: String? = null, val window: OfflineAdminWindow? = null,
        val failure: RemoteFailure? = null, val remainingMillis: Long = 0, val device: String? = null
    )
    data class AdminResult(
        val outcome: AdminOutcome, val window: OfflineAdminWindow? = null, val failure: RemoteFailure? = null,
        val codeChecked: Boolean? = null, val remainingMillis: Long = 0, val projection: Pass? = null
    )

    /** The open window, when it still holds at [now] for the committed policy. */
    fun liveAdminWindow(now: RemoteTime): OfflineAdminWindow? =
        adminWindowRecord().getOrNull()?.takeIf { adminWindowLive(it, now) }

    // A window holds only while its exact deadline alarm can fire: without exact
    // alarms the deadline could slip while the device idles, so it ends early.
    private fun adminWindowLive(window: OfflineAdminWindow, now: RemoteTime): Boolean =
        !lost && !adminRelockRequired && keySetAtFloor() &&
            window.live(now, state.generation()?.sha256, state.trust?.version ?: 0) && exactAlarms()

    private fun keySetAtFloor(): Boolean = state.appliedFloor(DocumentType.KEY_SET) >= journal.floor(DocumentType.KEY_SET)

    /** Why no offline administrator code can be taken now, or null when one can. */
    private fun adminUnavailable(now: RemoteTime): RemoteFailure? {
        failure?.let { return it }
        if (lost || !recoveryConverged || state.policy == null) return POLICY_UNAVAILABLE
        val trust = state.trust
        if (state.binding == null || trust == null || trust.version == 0L || trust.offlineAdminKey == null) {
            return ADMIN_UNAVAILABLE
        }
        if (!keySetAtFloor()) return RemoteFailure("doc-version-rollback")
        if (!now.known) return ADMIN_CLOCK_UNAVAILABLE
        // An inexact alarm can fire long after the deadline while the device idles.
        if (!exactAlarms()) return ADMIN_EXACT_ALARM_UNAVAILABLE
        return null
    }

    /**
     * The challenge to show, or the open window. One challenge is outstanding at a
     * time: the same one is shown until it is used or [OfflineAdmin.CHALLENGE_WINDOW_MS]
     * passes. Its private key never leaves this process.
     */
    fun adminStatus(now: RemoteTime): AdminStatus {
        failure?.let { return AdminStatus(failure = it) }
        liveAdminWindow(now)?.let {
            return AdminStatus(window = it, remainingMillis = it.remainingMillis(now), device = state.binding?.deviceId)
        }
        if (needsAdminRelock(now)) return AdminStatus(failure = ADMIN_RELOCK_PENDING)
        adminUnavailable(now)?.let { return AdminStatus(failure = it) }
        val binding = requireNotNull(state.binding)
        val evaluated = PinLockoutPolicy.evaluate(state.lockout, PinLockoutPolicy.BootId.ofBootCount(now.boot), now.elapsed, 0)
        val challenge = adminChallenge?.takeIf { it.fresh(now) } ?: OfflineAdmin.issue(now).also { adminChallenge = it }
        return AdminStatus(challenge = challenge.text(binding),
            remainingMillis = if (evaluated.locked()) evaluated.remainingMillis() else 0, device = binding.deviceId)
    }

    /**
     * Checks an offline administrator code against the outstanding challenge. Like
     * [recover], the attempt is counted durably in the shared lockout before the
     * code is looked at. A matching code consumes the challenge, records the window
     * and re-projects; the window closes itself at its deadline.
     *
     * @param armExpiry arms the deadline with an exact alarm; returns null when it
     *                  did, otherwise why not, and then no window opens
     */
    fun redeemAdmin(code: String, now: RemoteTime, armExpiry: (OfflineAdminWindow) -> RemoteFailure?): AdminResult {
        adminUnavailable(now)?.let { return AdminResult(AdminOutcome.REFUSED, failure = it, codeChecked = false) }
        val challenge = adminChallenge?.takeIf { it.fresh(now) }
            ?: return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_CHALLENGE_EXPIRED, codeChecked = false)
        val record = adminWindowRecord()
        if (adminRelockRequired || record.isFailure || record.getOrNull() != null) {
            return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_RELOCK_PENDING)
        }
        val boot = PinLockoutPolicy.BootId.ofBootCount(now.boot)
        val evaluated = PinLockoutPolicy.evaluate(state.lockout, boot, now.elapsed, 0)
        if (evaluated.locked()) {
            if (evaluated.persistRequired() && !journal.save(state.copy(lockout = evaluated.state()))) {
                return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_WRITE_FAILED_RESULT, codeChecked = false)
            }
            return AdminResult(AdminOutcome.REFUSED, codeChecked = false, remainingMillis = evaluated.remainingMillis())
        }
        val counted = PinLockoutPolicy.afterFailure(evaluated.state(), boot, now.elapsed, 0)
        if (!journal.save(state.copy(lockout = counted))) {
            return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_WRITE_FAILED_RESULT, codeChecked = false)
        }
        val binding = requireNotNull(state.binding)
        val grant = try {
            OfflineAdmin.verify(challenge, binding, requireNotNull(state.trust?.offlineAdminKey), code)
        } catch (_: Exception) {
            null
        }
        if (grant == null) {
            return AdminResult(AdminOutcome.REFUSED, codeChecked = true, remainingMillis = counted.penaltyMillis())
        }
        // A valid code retires the challenge and clears the shared failure history.
        adminChallenge = null
        if (!journal.save(state.copy(lockout = PinLockoutPolicy.LockoutState.CLEARED))) {
            return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_WRITE_FAILED_RESULT, codeChecked = true)
        }
        val committed = requireNotNull(state.generation()).sha256
        val window = OfflineAdminWindow(grant.scopes, grant.minutes, committed, now.boot, now.elapsed,
            now.elapsed + grant.minutes * 60_000L, keySetVersion = requireNotNull(state.trust).version)
        armExpiry(window)?.let { return AdminResult(AdminOutcome.REFUSED, failure = it, codeChecked = true) }
        if (!adminWindows.write(window)) {
            return AdminResult(AdminOutcome.REFUSED, failure = ADMIN_WRITE_FAILED_RESULT, codeChecked = true)
        }
        return AdminResult(AdminOutcome.OPENED, window, codeChecked = true, projection = ensureProjected())
    }

    fun endAdminWindow(): Pass? {
        val record = adminWindowRecord()
        if (!adminRelockRequired && record.isSuccess && record.getOrNull() == null) return null
        adminRelockRequired = true
        return ensureProjected()
    }

    fun needsAdminRelock(now: RemoteTime, deadline: Boolean = false): Boolean {
        val record = adminWindowRecord()
        val stored = record.getOrNull()
        return when {
            record.isFailure || adminRelockRequired -> true
            stored != null -> !adminWindowLive(stored, now)
            else -> deadline && committedVerificationMissing()
        }
    }

    private fun committedVerificationMissing() =
        lost || state.generation() == null || state.verified != state.generation()

    private fun adminWindowRecord(): Result<OfflineAdminWindow?> = try {
        Result.success(adminWindows.read())
    } catch (unreadable: RuntimeException) {
        Result.failure(unreadable)
    }

    private fun closeRecordedAdminWindow(): Boolean =
        adminWindowRecord().getOrNull()?.let(::markAdminRelockPending) ?: true

    private fun markAdminRelockPending(window: OfflineAdminWindow): Boolean =
        window.relockPending || adminWindows.write(window.copy(relockPending = true))

    interface CommandPlatform {
        fun isDeviceSecure(): Boolean
        fun lockNow()
    }

    fun dispatch(sequence: Long, clock: () -> RemoteTime, platform: CommandPlatform): RemoteFailure? {
        failure?.let { return it }
        if (!recoveryConverged) return POLICY_UNAVAILABLE
        if (sequence !in liveDispatches || sequence in unsaved) {
            return settleInterruptedCommands() ?: state.commands[sequence]?.code?.let { RemoteFailure(it) }
        }
        val accepted = state.commands.getValue(sequence)
        if (accepted.state == CommandState.DISPATCHING) return RemoteFailure("dispatch-outcome-unknown")
        if (accepted.state != CommandState.ACCEPTED) return accepted.code?.let { RemoteFailure(it) }
        val dispatching = accepted.copy(state = CommandState.DISPATCHING)
        val writeFailure = saveCommand(dispatching)
        if (writeFailure != null) return writeFailure

        val secure = try {
            if (dispatching.kind == "lock_now") platform.isDeviceSecure() else null
        } catch (_: RuntimeException) {
            return close(dispatching.copy(state = CommandState.OUTCOME_UNKNOWN, code = "dispatch-outcome-unknown"))
        }
        // A recovery may run re-entrantly before this final check. Re-read the entry and override.
        val now = clock()
        failure?.let { return it }
        val current = state.commands[sequence] ?: return RemoteFailure("command-expired")
        if (current.state != CommandState.DISPATCHING) return current.code?.let { RemoteFailure(it) }
        if (RemoteOverride.COMMANDS_OFF in state.overrides) {
            return close(current.copy(state = CommandState.CANCELLED, code = "cancelled-by-recovery"))
        }
        if (!current.fresh(now)) return close(current.copy(state = CommandState.EXPIRED, code = "command-expired"))

        callsStarted.add(sequence)
        val finished = try {
            if (secure != null) {
                platform.lockNow()
                current.copy(state = CommandState.DONE, secureLock = secure,
                    code = if (secure) null else "lock-screen-off-only")
            } else {
                val pass = ensureProjected()
                current.copy(state = CommandState.DONE, reapplyVerified = pass.verified,
                    verified = state.verified, code = pass.failure?.code)
            }
        } catch (_: RuntimeException) {
            current.copy(state = CommandState.OUTCOME_UNKNOWN, code = "dispatch-outcome-unknown")
        }
        return close(finished)
    }

    private fun close(entry: CommandEntry): RemoteFailure? {
        val failure = saveCommand(entry)
        if (failure == null) {
            liveDispatches.remove(entry.sequence)
            callsStarted.remove(entry.sequence)
            unsaved.remove(entry.sequence)
        } else {
            // The outcome is known here. It is stored as soon as the journal takes writes again.
            unsaved[entry.sequence] = entry
        }
        return failure ?: entry.code?.let { RemoteFailure(it) }
    }

    fun settleInterruptedCommands(): RemoteFailure? {
        failure?.let { return it }
        val next = state.commands.mapValues { (sequence, entry) ->
            unsaved[sequence] ?: when {
                sequence in liveDispatches -> entry
                entry.state == CommandState.ACCEPTED -> entry.copy(state = CommandState.EXPIRED, code = "command-expired")
                entry.state == CommandState.DISPATCHING ->
                    entry.copy(state = CommandState.OUTCOME_UNKNOWN, code = "dispatch-outcome-unknown")
                else -> entry
            }
        }
        if (next == state.commands) return null
        return save(state.copy(commands = next)).also { if (it == null) settled() }
    }

    /** The stored journal now carries every outcome this process was holding. */
    private fun settled() {
        liveDispatches.removeAll(unsaved.keys)
        callsStarted.removeAll(unsaved.keys)
        unsaved.clear()
    }

    private fun saveCommand(entry: CommandEntry) = save(state.copy(commands = state.commands + (entry.sequence to entry)))
    private fun save(next: JournalState, doc: RemoteVerifier.Authenticated? = null) =
        if (journal.save(next, doc)) null else failure ?: WRITE_FAILED

    companion object {
        /** Android 10: the first release that can enforce every default control and the home filter. */
        const val MIN_SDK = 29
        private val POLICY_UNAVAILABLE = RemoteFailure("remote-policy-unavailable")
        private val WRITE_FAILED = RemoteFailure("journal-write-failed")
        private val RECOVERY_WRITE_FAILED = RemoteFailure("recovery-commit-failed")
        val ADMIN_UNAVAILABLE = RemoteFailure("offline-admin-unavailable")
        val ADMIN_CLOCK_UNAVAILABLE = RemoteFailure("offline-admin-clock-unavailable")
        val ADMIN_CHALLENGE_EXPIRED = RemoteFailure("offline-admin-challenge-expired")
        val ADMIN_WRITE_FAILED_RESULT = RemoteFailure("offline-admin-write-failed")
        val ADMIN_SCHEDULE_FAILED = RemoteFailure("offline-admin-schedule-failed")
        val ADMIN_EXACT_ALARM_UNAVAILABLE = RemoteFailure("offline-admin-exact-alarm-unavailable")
        val ADMIN_RELOCK_PENDING = RemoteFailure("offline-admin-relock-pending")
        const val KIOSK_NEEDS_RECOVERY_CODE = "remote-kiosk-needs-recovery"
        val KIOSK_NEEDS_RECOVERY = RemoteFailure(KIOSK_NEEDS_RECOVERY_CODE, "/policy/kiosk")
    }
}
