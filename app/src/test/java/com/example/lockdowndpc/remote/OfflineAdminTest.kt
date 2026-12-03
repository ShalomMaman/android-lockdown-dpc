package com.example.lockdowndpc.remote

import com.example.lockdowndpc.security.PinLockoutPolicy
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Assert.fail
import org.junit.Test

/** The offline administrator code: the contract vector, its codec, and the engine's window. */
class OfflineAdminTest {
    private val f = RemoteFixtures
    private val vector = f.vectors("offline-admin")
    private val vectorBinding = vector.obj("binding").let { RemoteBinding(it.text("fleetId"), it.text("deviceId")) }
    private val vectorKey = f.offlineAdminSpki
    private fun vectorChallenge(at: RemoteTime = RemoteTime(1, 0)) = OfflineAdmin.challengeFor(
        BigInteger(vector.obj("ephemeral").text("scalarHex"), 16),
        RemoteCrypto.decode(vector.obj("ephemeral").text("x")), at)

    private fun scopes(case: JsonObject) =
        case.items("scopes").map { name -> OfflineAdmin.Scope.entries.single { it.code == name } }.toSet()

    @Test fun contractVectorChallengeAndCodes() {
        val challenge = vectorChallenge()
        assertEquals(vector.text("challenge"), challenge.text(vectorBinding))
        assertEquals(vector.text("sharedSha256"), RemoteCrypto.hex(RemoteCrypto.sha256(challenge.shared(vectorKey))))
        for (case in vector.items("codes").map { it.asObject() }) {
            val grant = OfflineAdmin.Grant(scopes(case), case.number("minutes").toInt())
            assertEquals(case.text("code"), OfflineAdmin.code(challenge.shared(vectorKey), vectorBinding, vectorKey,
                challenge.x, grant))
            assertEquals(grant, OfflineAdmin.verify(challenge, vectorBinding, vectorKey, case.text("code")))
            // Printed in groups, typed in lower case, with look-alikes: still the same code.
            val typed = OfflineAdmin.group(case.text("code")).lowercase().replace('0', 'o').replace('1', 'l')
            assertEquals(grant, OfflineAdmin.verify(challenge, vectorBinding, vectorKey, typed))
        }
    }

    @Test fun aCodeHoldsOnlyForItsDeviceKeyAndChallenge() {
        val code = vector.items("codes").first().asObject().text("code")
        val challenge = vectorChallenge()
        val other = RemoteBinding(vectorBinding.fleetId, RemoteCrypto.encode(RemoteCrypto.sha256(byteArrayOf(9))))
        assertNull(OfflineAdmin.verify(challenge, other, vectorKey, code))
        assertNull(OfflineAdmin.verify(challenge, RemoteBinding("another-fleet", vectorBinding.deviceId),
            vectorKey, code))
        // Another administrator key, or a fresh challenge, gives another tag.
        assertNull(OfflineAdmin.verify(challenge, vectorBinding, spki(key()), code))
        assertNull(OfflineAdmin.verify(OfflineAdmin.issue(RemoteTime(1, 0)), vectorBinding, vectorKey, code))
    }

    @Test fun alteredCodesAreRefused() {
        val challenge = vectorChallenge()
        val code = vector.items("codes").first().asObject().text("code")
        val bytes = requireNotNull(OfflineAdmin.decode(code, 12))
        for (index in bytes.indices) {
            val changed = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertNull("byte $index", OfflineAdmin.verify(challenge, vectorBinding, vectorKey,
                OfflineAdmin.encode(changed)))
        }
        assertNull(OfflineAdmin.verify(challenge, vectorBinding, vectorKey, code.dropLast(1)))
        assertNull(OfflineAdmin.verify(challenge, vectorBinding, vectorKey, code + "0"))
        // The last character carries four unused bits that must be zero.
        val last = OfflineAdmin.ALPHABET[OfflineAdmin.ALPHABET.indexOf(code.last()) or 1]
        assertNull(OfflineAdmin.verify(challenge, vectorBinding, vectorKey, code.dropLast(1) + last))
    }

    @Test fun scopeBitsAndMinutesAreBounded() {
        val challenge = vectorChallenge()
        val shared = challenge.shared(vectorKey)
        fun forged(bits: Int, minutes: Int): String {
            val good = OfflineAdmin.code(shared, vectorBinding, vectorKey, challenge.x,
                OfflineAdmin.Grant(setOf(OfflineAdmin.Scope.KIOSK), 1))
            val bytes = requireNotNull(OfflineAdmin.decode(good, 12))
            bytes[0] = bits.toByte()
            bytes[1] = minutes.toByte()
            return OfflineAdmin.encode(bytes)
        }
        // Out-of-range heads are refused before any tag is compared.
        for ((bits, minutes) in listOf(0 to 10, 8 to 10, 1 to 0, 1 to 61)) {
            assertNull("$bits/$minutes", OfflineAdmin.verify(challenge, vectorBinding, vectorKey,
                forged(bits, minutes)))
        }
        assertEquals(OfflineAdmin.MAX_MINUTES, 60)
    }

    @Test fun issuedChallengesAreFreshPointsAndExpire() {
        val binding = f.binding
        val first = OfflineAdmin.issue(RemoteTime(3, 1_000))
        val second = OfflineAdmin.issue(RemoteTime(3, 1_000))
        assertEquals(OfflineAdmin.CHALLENGE_CHARS, first.text(binding).length)
        assertFalse(first.x.contentEquals(second.x))
        assertNotNull(OfflineAdmin.decode(first.text(binding), 35))
        assertTrue(first.fresh(RemoteTime(3, 1_000 + OfflineAdmin.CHALLENGE_WINDOW_MS - 1)))
        assertFalse(first.fresh(RemoteTime(3, 1_000 + OfflineAdmin.CHALLENGE_WINDOW_MS)))
        assertFalse(first.fresh(RemoteTime(4, 1_000)))
        assertFalse(first.fresh(RemoteTime(3, 999)))
        assertFalse(first.fresh(RemoteTime(-1, 1_000)))
    }

    @Test fun codecRoundTripsAndNormalizes() {
        for (size in listOf(1, 12, 35)) {
            val bytes = ByteArray(size) { (it * 37 + 11).toByte() }
            assertTrue(bytes.contentEquals(OfflineAdmin.decode(OfflineAdmin.encode(bytes), size)))
        }
        assertEquals("0110ABZ", OfflineAdmin.normalize("o-I l0 a b z!"))
        assertEquals("ABCD EFGH J", OfflineAdmin.group("ABCDEFGHJ"))
        assertNull(OfflineAdmin.decode("U", 1))
    }

    @Test fun overlayReplacesOnlyTheScopedFields() {
        val policy = mapOf("apps" to mapOf("mode" to "ALLOW_SELECTED"), "kiosk" to mapOf("mode" to "SINGLE_SITE"),
            "systemControls" to mapOf("wifi_configuration" to true, "developer_options_and_adb" to true))
        assertEquals(policy, OfflineAdmin.overlay(policy, emptySet()))
        val all = OfflineAdmin.overlay(policy, OfflineAdmin.Scope.entries.toSet())
        assertEquals(mapOf("mode" to "OFF"), all["kiosk"])
        assertEquals(mapOf("wifi_configuration" to false, "developer_options_and_adb" to true,
            "app_control_settings" to false, "factory_reset" to true, "safe_boot" to true), all["systemControls"])
        assertEquals(policy["apps"], all["apps"])
        val wifi = OfflineAdmin.overlay(policy, setOf(OfflineAdmin.Scope.WIFI))
        assertEquals(policy["kiosk"], wifi["kiosk"])
        assertEquals(mapOf("wifi_configuration" to false), OfflineAdmin.overlay(mapOf(), setOf(OfflineAdmin.Scope.WIFI))["systemControls"])
    }

    // --- The engine ---------------------------------------------------------------------------

    private val admin = key()
    private val policy = f.policy("policy-6")
    private var time = RemoteTime(7, 10_000)
    private val windowPrefs = com.example.lockdowndpc.testing.MemoryPreferences(emptyMap<String, Any>())
        .apply { failCommit = false }
    private val windows = PreferencesOfflineAdminWindows(windowPrefs.preferences())
    private val projected = mutableListOf<JsonObject>()
    private var applyPass: () -> Boolean = { true }
    private val projection = object : RemoteProjection {
        override fun project(policy: JsonObject, target: Generation): Boolean {
            projected.add(policy)
            return true
        }
        override fun apply(target: Generation, stillCurrent: () -> Boolean) = applyPass()
    }
    private val trust = f.trust("keyset-2", "successor").let { it.copy(offlineAdminKey = spki(admin)) }
    private val harness = f.harness(JournalState(trust = trust, binding = f.binding, policy = policy))
    private fun newEngine(store: OfflineAdminWindows = windows) =
        RemoteEngine(harness.journal, f.schema, projection, f::mac, adminWindows = store, clock = { time })
    private val engine = newEngine()

    private fun redeem(code: String, armExpiry: (OfflineAdminWindow) -> RemoteFailure? = { null }) =
        engine.redeemAdmin(code, time, armExpiry)

    private fun answer(challenge: String, grant: OfflineAdmin.Grant, binding: RemoteBinding = f.binding,
                       key: KeyPair = admin): String {
        val x = requireNotNull(OfflineAdmin.decode(challenge, 35)).copyOf(32)
        return OfflineAdmin.code(ecdh(key, x), binding, spki(key), x, grant)
    }

    private fun challenge() = requireNotNull(engine.adminStatus(time).challenge)
    private val all = OfflineAdmin.Grant(OfflineAdmin.Scope.entries.toSet(), 30)

    @Test fun aValidCodeOpensATimedWindowThatReLocks() {
        val status = engine.adminStatus(time)
        assertEquals(f.binding.deviceId, status.device)
        val challenge = requireNotNull(status.challenge)
        assertEquals("one outstanding challenge is shown until it is used", challenge, challenge())
        val result = redeem(answer(challenge, all))
        assertEquals(RemoteEngine.AdminOutcome.OPENED, result.outcome)
        assertEquals(true, result.projection?.applied)
        val effective = projected.last()
        assertEquals(mapOf("mode" to "OFF"), effective["kiosk"])
        assertEquals(false, effective.obj("systemControls")["wifi_configuration"])
        assertEquals(false, effective.obj("systemControls")["app_control_settings"])
        val window = requireNotNull(engine.adminStatus(time).window)
        assertEquals(30, window.minutes)
        assertEquals(30 * 60_000L, engine.adminStatus(time).remainingMillis)
        // Single use: the challenge was consumed with the write.
        assertEquals(RemoteEngine.ADMIN_CHALLENGE_EXPIRED,
            redeem(answer(challenge, all)).failure)
        // The generation is unchanged: the window is a device-local layer.
        assertEquals(policy, engine.state.policy)
        assertTrue(engine.state.overrides.isEmpty())

        time = RemoteTime(7, 10_000 + 30 * 60_000L - 1)
        assertNotNull(engine.liveAdminWindow(time))
        assertFalse(engine.needsAdminRelock(time))
        time = RemoteTime(7, 10_000 + 30 * 60_000L)
        assertNull(engine.liveAdminWindow(time))
        // Every projection after the deadline is the committed policy again, even before the record is cleared.
        assertEquals(window.copy(relockPending = true), engine.ensureProjected().closedAdminWindow)
        assertEquals(baseline(), projected.last())
        assertNull(windows.read())
        assertNotNull(engine.adminStatus(time).challenge)
    }

    @Test fun scopesOpenOnlyWhatTheyName() {
        val result = redeem(answer(challenge(), OfflineAdmin.Grant(setOf(OfflineAdmin.Scope.WIFI), 5)))
        assertEquals(RemoteEngine.AdminOutcome.OPENED, result.outcome)
        val effective = projected.last()
        assertEquals(baseline()["kiosk"], effective["kiosk"])
        assertEquals(false, effective.obj("systemControls")["wifi_configuration"])
        assertEquals((baseline()["systemControls"] as Map<*, *>?)?.get("app_control_settings"),
            effective.obj("systemControls")["app_control_settings"])
        assertEquals(5 * 60_000L, engine.adminStatus(time).remainingMillis)
    }

    @Test fun wrongCodesAreCountedDurablyAndLockOut() {
        val challenge = challenge()
        val wrong = answer(challenge, all, key = key())
        repeat(PinLockoutPolicy.FIRST_PENALTY_FAILURE) {
            val result = redeem(wrong)
            assertEquals(RemoteEngine.AdminOutcome.REFUSED, result.outcome)
            assertEquals(true, result.codeChecked)
        }
        assertEquals(PinLockoutPolicy.FIRST_PENALTY_FAILURE, harness.journal.state.lockout.failures())
        // Locked: even the right code is not looked at.
        val locked = redeem(answer(challenge, all))
        assertEquals(false, locked.codeChecked)
        assertTrue(locked.remainingMillis > 0)
        assertTrue(engine.adminStatus(time).remainingMillis > 0)
        assertNull(windows.read())
        time = RemoteTime(7, time.elapsed + 60_000)
        val opened = redeem(answer(challenge, all))
        assertEquals(RemoteEngine.AdminOutcome.OPENED, opened.outcome)
        assertEquals(PinLockoutPolicy.LockoutState.CLEARED, harness.journal.state.lockout)
    }

    @Test fun aCodeForAnotherDeviceIsRefused() {
        val other = RemoteBinding(f.binding.fleetId, RemoteCrypto.encode(RemoteCrypto.sha256(byteArrayOf(1))))
        val result = redeem(answer(challenge(), all, binding = other))
        assertEquals(true, result.codeChecked)
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, result.outcome)
    }

    @Test fun theChallengeExpiresAndIsBoundToTheBoot() {
        val first = challenge()
        time = RemoteTime(7, time.elapsed + OfflineAdmin.CHALLENGE_WINDOW_MS)
        assertEquals(RemoteEngine.ADMIN_CHALLENGE_EXPIRED, redeem(answer(first, all)).failure)
        assertNotEquals(first, challenge())
        val second = challenge()
        time = RemoteTime(8, time.elapsed)
        assertEquals(RemoteEngine.ADMIN_CHALLENGE_EXPIRED, redeem(answer(second, all)).failure)
        assertEquals(0, harness.journal.state.lockout.failures())
    }

    @Test fun aRebootOrANewPolicyClosesTheWindow() {
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge(), all)).outcome)
        assertNull(engine.liveAdminWindow(RemoteTime(8, time.elapsed)))
        assertNull(engine.liveAdminWindow(RemoteTime(-1, time.elapsed)))
        assertNotNull(engine.liveAdminWindow(time))
        // A window belongs to the fleet policy committed when it opened.
        val opened = requireNotNull(windows.read())
        assertTrue(windows.write(opened.copy(committed = f.policy("policy-7-other").hash)))
        assertNull(engine.liveAdminWindow(time))
        assertTrue(engine.needsAdminRelock(time))
        assertTrue(engine.ensureProjected().verified)
        assertNull(windows.read())
    }

    @Test fun theOwnerCanEndTheWindowEarly() {
        redeem(answer(challenge(), all))
        assertEquals(true, engine.endAdminWindow()?.verified)
        assertNull(engine.liveAdminWindow(time))
        engine.ensureProjected()
        assertEquals(baseline(), projected.last())
        assertNull(engine.endAdminWindow())
    }

    @Test fun unavailableWithoutAdministratorKeyClockOrPolicy() {
        assertEquals(RemoteEngine.ADMIN_CLOCK_UNAVAILABLE, engine.adminStatus(RemoteTime(-1, 5)).failure)
        fun engineWith(state: JournalState) = RemoteEngine(f.harness(state).journal, f.schema, projection, f::mac,
            adminWindows = windows, clock = { time })
        val keyless = engineWith(JournalState(trust = trust.copy(offlineAdminKey = null), binding = f.binding,
            policy = policy))
        assertEquals(RemoteEngine.ADMIN_UNAVAILABLE, keyless.adminStatus(time).failure)
        assertEquals(RemoteEngine.ADMIN_UNAVAILABLE, keyless.redeemAdmin("0".repeat(20), time) { null }.failure)
        val unbound = engineWith(JournalState(trust = trust, policy = policy))
        assertEquals(RemoteEngine.ADMIN_UNAVAILABLE, unbound.adminStatus(time).failure)
        val noPolicy = engineWith(JournalState(trust = trust, binding = f.binding))
        assertEquals("remote-policy-unavailable", noPolicy.adminStatus(time).failure?.code)
        assertEquals("remote-policy-unavailable", noPolicy.redeemAdmin("0".repeat(20), time) { null }.failure?.code)
    }

    @Test fun aPolicySigningKeyCannotAuthorizeAnAdministratorWindow() {
        val policySigner = key()
        assertTrue(harness.journal.save(engine.state.copy(trust = trust.copy(policyKeys = listOf(spki(policySigner))))))
        val challenge = challenge()
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, redeem(answer(challenge, all, key = policySigner)).outcome)
        assertEquals(challenge, challenge())
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge, all)).outcome)
        assertEquals(PinLockoutPolicy.LockoutState.CLEARED, engine.state.lockout)
    }

    @Test fun theAdministratorRoleIsPersistedAndCanBeWithdrawn() {
        val root = key()
        val rootSpki = spki(root)
        val initialTrust = RemoteTrust(rootSpki)
        val body = f.doc("keyset-1") + ("offlineAdminKey" to spki(admin))
        val verifier = RemoteVerifier(f.schema, allowFixtureKeys = true)
        fun authenticate(fields: JsonObject, current: RemoteTrust): RemoteTrust {
            val payload = WireJson.canonical(fields)
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(root.private)
                update(payload)
                sign()
            }
            val envelope = WireJson.canonical(mapOf("format" to "dg-signed/1", "keyId" to RemoteCrypto.keyId(rootSpki),
                "payload" to RemoteCrypto.encode(payload), "signature" to RemoteCrypto.encode(signature)))
            return verifier.authenticate(RemoteDocument(DocumentType.KEY_SET, envelope), current, f.binding).rotatedTrust()
        }
        val active = authenticate(body, initialTrust)
        assertEquals(spki(admin), active.offlineAdminKey)
        assertFalse(spki(admin) in active.signers(DocumentType.POLICY))
        assertFalse(spki(admin) in active.signers(DocumentType.RECOVERY))
        val upgraded = JournalState(trust = active, binding = f.binding)
        assertEquals(active, JournalCodec.decode(JournalCodec.encode(upgraded)).trust)

        val withdrawn = authenticate(body - "offlineAdminKey" + ("keySetVersion" to 2L), active)
        assertNull(withdrawn.offlineAdminKey)
        for (existing in active.roots() + active.policyKeys + requireNotNull(active.server)) {
            val refused = assertThrows(Refused::class.java) {
                authenticate(body + ("offlineAdminKey" to existing), initialTrust)
            }
            assertEquals(RemoteFailure("doc-field-invalid", "/offlineAdminKey"), refused.failure)
        }
    }

    @Test fun aNewKeySetClosesAnExistingWindow() {
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge(), all)).outcome)
        assertNull(harness.receive("keyset-3-successor").decisions.single().failure)
        assertNull(engine.liveAdminWindow(time))
        assertTrue(engine.ensureProjected().verified)
        assertEquals(baseline(), projected.last())
        assertEquals(RemoteEngine.ADMIN_UNAVAILABLE, engine.adminStatus(time).failure)
    }

    @Test fun aReservedKeySetRefusesAResponseToAnOutstandingChallenge() {
        val code = answer(challenge(), all)
        reserveNextKeySet()

        assertEquals("doc-version-rollback", engine.adminStatus(time).failure?.code)
        val result = redeem(code)
        assertEquals("doc-version-rollback", result.failure?.code)
        assertEquals(false, result.codeChecked)
        assertNull(windows.read())
        assertTrue(projected.isEmpty())
    }

    @Test fun aReservedKeySetClosesAnExistingWindowAcrossRestart() {
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge(), all)).outcome)
        reserveNextKeySet()
        assertNull(engine.liveAdminWindow(time))
        harness.restart()
        windowPrefs.restart()

        val restarted = newEngine()
        assertEquals(trust.version + 1, harness.journal.floor(DocumentType.KEY_SET))
        assertTrue(restarted.needsAdminRelock(time))
        assertTrue(restarted.ensureProjected().verified)
        assertEquals(baseline(), projected.last())
        assertNull(windows.read())
    }

    private fun reserveNextKeySet() {
        harness.memory.failCommit = true
        assertEquals("journal-write-failed", harness.receive("keyset-3-successor").decisions.single().failure?.code)
        harness.memory.failCommit = false
        assertEquals(trust, engine.state.trust)
        assertEquals(trust.version + 1, harness.journal.floor(DocumentType.KEY_SET))
    }

    private fun installRecoveryVerifier() {
        val doc = f.doc("recovery-2")
        val salt = doc.text("salt")
        val mac = f.mac(RemoteCrypto.decode(salt) + RemoteCrypto.decode(doc.text("verifier")))
        assertTrue(harness.journal.save(engine.state.copy(recovery = RecoveryVerifier(salt, RemoteCrypto.encode(mac)))))
    }

    @Test fun aValidAdministratorCodeClearsEarlierRecoveryFailures() {
        installRecoveryVerifier()
        val wrong = engine.recover(setOf(RemoteOverride.COMMANDS_OFF), "0".repeat(20), time)
        assertEquals(RemoteEngine.RecoveryOutcome.REFUSED, wrong.outcome)
        assertEquals(1, engine.state.lockout.failures())
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge(), all)).outcome)
        assertEquals(PinLockoutPolicy.LockoutState.CLEARED, engine.state.lockout)
    }

    @Test fun recoveryKeepsAnOpenWindowRecordUntilTheNewGenerationVerifies() {
        installRecoveryVerifier()
        assertEquals(RemoteEngine.AdminOutcome.OPENED, redeem(answer(challenge(), all)).outcome)
        val code = f.vectors("recovery").obj("testCode").text("display")
        val result = engine.recover(setOf(RemoteOverride.COMMANDS_OFF), code, time)
        assertEquals(RemoteEngine.RecoveryOutcome.COMMITTED, result.outcome)
        assertEquals(true, windows.read()?.relockPending)
        assertNull(engine.liveAdminWindow(time))
        assertTrue(engine.ensureProjected().verified)
        assertNull(windows.read())
    }

    @Test fun schedulingRefusalDoesNotOpenOrProjectAWindow() {
        val challenge = challenge()
        val refused = redeem(answer(challenge, all)) {
            assertNull(windows.read())
            assertTrue(projected.isEmpty())
            RemoteEngine.ADMIN_SCHEDULE_FAILED
        }
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, refused.outcome)
        assertEquals(RemoteEngine.ADMIN_SCHEDULE_FAILED, refused.failure)
        assertNull(windows.read())
        assertTrue(projected.isEmpty())
        assertNotEquals(challenge, challenge())
    }

    /** A deadline armed only inexactly (or not at all) refuses the code: no window opens. */
    @Test fun aDeadlineWithoutAnExactAlarmDoesNotOpenAWindow() {
        val refused = redeem(answer(challenge(), all)) { RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE }
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, refused.outcome)
        assertEquals(RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE, refused.failure)
        assertNull(windows.read())
        assertTrue(projected.isEmpty())
    }

    /** Exact alarms lost while a window is open end it early: the committed policy is restored. */
    @Test fun losingExactAlarmsEndsAnOpenWindow() {
        var exact = true
        val engine = RemoteEngine(harness.journal, f.schema, projection, f::mac, adminWindows = windows,
            clock = { time }, exactAlarms = { exact })
        val challenge = requireNotNull(engine.adminStatus(time).challenge)
        val window = requireNotNull(engine.redeemAdmin(answer(challenge, all), time) { null }.window)
        assertNotNull(engine.liveAdminWindow(time))

        exact = false
        assertTrue(time.elapsed < window.expires)
        assertNull(engine.liveAdminWindow(time))
        assertTrue(engine.needsAdminRelock(time))
        assertEquals(RemoteEngine.ADMIN_RELOCK_PENDING, engine.adminStatus(time).failure)
        assertTrue(engine.ensureProjected().verified)
        assertEquals(baseline(), projected.last())
        assertNull(windows.read())
    }

    @Test fun interruptionDuringWindowApplyKeepsItsArmedDeadlineAndRecord() {
        var armed = false
        class ProcessDeath : Error()
        applyPass = {
            assertTrue(armed)
            assertNotNull(windows.read())
            throw ProcessDeath()
        }
        try {
            redeem(answer(challenge(), all)) {
                armed = true
                null
            }
            fail("Expected interruption during apply")
        } catch (_: ProcessDeath) {
        }

        val expires = requireNotNull(windows.read()).expires
        harness.restart()
        windowPrefs.restart()
        val restarted = newEngine(PreferencesOfflineAdminWindows(windowPrefs.preferences()))
        time = RemoteTime(time.boot, expires)
        assertTrue(restarted.needsAdminRelock(time))
        applyPass = { true }
        assertTrue(restarted.ensureProjected().verified)
        assertEquals(baseline(), projected.last())
    }

    @Test fun failedDeadlineReadBackStaysPendingUntilRetryVerifies() {
        redeem(answer(challenge(), all))
        time = RemoteTime(time.boot, requireNotNull(windows.read()).expires)
        applyPass = { false }
        assertFalse(engine.ensureProjected().verified)
        assertEquals(true, windows.read()?.relockPending)
        assertNull(engine.state.verified)
        assertEquals(RemoteEngine.ADMIN_RELOCK_PENDING, engine.adminStatus(time).failure)
        harness.restart()
        windowPrefs.restart()
        val store = PreferencesOfflineAdminWindows(windowPrefs.preferences())
        assertEquals(true, store.read()?.relockPending)
        val restarted = newEngine(store)
        applyPass = { true }
        assertTrue(restarted.ensureProjected().verified)
        assertEquals(baseline(), projected.last())
        assertNull(store.read())
        assertEquals(restarted.state.generation(), restarted.state.verified)
    }

    @Test fun appliedWindowDoesNotVerifyTheCommittedGeneration() {
        assertTrue(engine.ensureProjected().verified)
        assertEquals(engine.state.generation(), engine.state.verified)
        val pass = requireNotNull(redeem(answer(challenge(), all)).projection)
        assertTrue(pass.applied)
        assertFalse(pass.verified)
        assertNull(engine.state.verified)
        harness.restart()
        assertNull(harness.journal.state.verified)
    }

    @Test fun storedWindowsSurviveAProcessButNotTheRules() {
        val prefs = com.example.lockdowndpc.testing.MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        val store = PreferencesOfflineAdminWindows(prefs.preferences())
        val window = OfflineAdminWindow(setOf(OfflineAdmin.Scope.KIOSK, OfflineAdmin.Scope.SETTINGS), 15, "abc", 3, 100,
            100 + 15 * 60_000L)
        assertTrue(store.write(window))
        prefs.restart()
        assertEquals(window, PreferencesOfflineAdminWindows(prefs.preferences()).read())
        assertTrue(store.clear())
        assertNull(store.read())
        assertTrue(prefs.preferences().edit().clear().putInt("scopes", 1).putInt("minutes", 99).commit())
        assertThrows(RuntimeException::class.java) { store.read() }
    }

    @Test fun unreadableWindowIsRestoredAtTheDeadline() {
        val window = requireNotNull(redeem(answer(challenge(), all)).window)
        assertTrue(windowPrefs.preferences().edit().putString("expires", "invalid").commit())
        time = RemoteTime(time.boot, window.expires)
        assertEquals(RemoteEngine.ADMIN_RELOCK_PENDING, engine.adminStatus(time).failure)
        assertTrue(engine.needsAdminRelock(time, deadline = true))
        assertTrue(engine.ensureProjected(deadline = true).verified)
        assertEquals(baseline(), projected.last())
        assertNull(windows.read())
    }

    @Test fun deadlineRestoresAnUnverifiedGenerationEvenWithoutAWindowRecord() {
        val window = requireNotNull(redeem(answer(challenge(), all)).window)
        assertTrue(windows.clear())
        time = RemoteTime(time.boot, window.expires)
        assertTrue(engine.needsAdminRelock(time, deadline = true))
        assertTrue(engine.ensureProjected(deadline = true).verified)
        assertEquals(baseline(), projected.last())
    }

    @Test fun aMissingWindowFileStillRequiresRestoreAtStartup() {
        val marker = com.example.lockdowndpc.testing.MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        val record = PreferencesOfflineAdminWindows(windowPrefs.preferences(), relockMarker = marker.preferences())
        val original = newEngine(record)
        val challenge = requireNotNull(original.adminStatus(time).challenge)
        assertEquals(RemoteEngine.AdminOutcome.OPENED, original.redeemAdmin(answer(challenge, all), time) { null }.outcome)
        assertTrue(windowPrefs.preferences().edit().clear().commit())
        harness.restart()
        marker.restart()
        windowPrefs.restart()
        val restarted = newEngine(PreferencesOfflineAdminWindows(windowPrefs.preferences(), relockMarker = marker.preferences()))
        assertTrue(restarted.needsAdminRelock(time))
        assertTrue(restarted.ensureProjected().verified)
        assertFalse(restarted.needsAdminRelock(time))
        assertEquals(mapOf(PreferencesOfflineAdminWindows.MARKER_CLEARED to true), marker.preferences().all)
        assertEquals(baseline(), projected.last())
    }

    /** The marker holds no secret: only that a restore is owed and whether the kiosk scope was granted. */
    @Test fun theRelockMarkerRecordsOnlyTheOwedRestore() {
        val marker = com.example.lockdowndpc.testing.MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        val store = PreferencesOfflineAdminWindows(windowPrefs.preferences(), relockMarker = marker.preferences())
        val wifi = OfflineAdminWindow(setOf(OfflineAdmin.Scope.WIFI), 5, "c".repeat(64), 1, 0, 5 * 60_000L)
        assertTrue(store.write(wifi))
        assertEquals(mapOf(PreferencesOfflineAdminWindows.MARKER_PENDING to true), marker.preferences().all)
        assertTrue(store.write(wifi.copy(scopes = setOf(OfflineAdmin.Scope.KIOSK, OfflineAdmin.Scope.WIFI))))
        assertEquals(mapOf(PreferencesOfflineAdminWindows.MARKER_PENDING to true,
            PreferencesOfflineAdminWindows.MARKER_KIOSK to true), marker.preferences().all)
        assertTrue(marker.preferences().edit()
            .putBoolean(PreferencesOfflineAdminWindows.MARKER_KIOSK_HELD, true).commit())

        // Only a cleared window record clears the marker, every key of it.
        assertTrue(store.clear())
        assertEquals(mapOf(PreferencesOfflineAdminWindows.MARKER_CLEARED to true), marker.preferences().all)
        assertNull(store.read())

        // A marker without its window record is an owed restore, not an empty record.
        assertTrue(marker.preferences().edit().putBoolean(PreferencesOfflineAdminWindows.MARKER_PENDING, true).commit())
        assertThrows(IllegalStateException::class.java) { store.read() }
    }

    /** Without exact alarms a deadline could slip while the device idles, so no code is taken. */
    @Test fun noWindowOpensWithoutExactAlarms() {
        val inexact = RemoteEngine(harness.journal, f.schema, projection, f::mac, adminWindows = windows,
            clock = { time }, exactAlarms = { false })
        assertEquals(RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE, inexact.adminStatus(time).failure)
        assertNull(inexact.adminStatus(time).challenge)
        val lockout = inexact.state.lockout
        val result = inexact.redeemAdmin("0".repeat(OfflineAdmin.CODE_CHARS), time) { fail("no deadline is armed"); null }
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, result.outcome)
        assertEquals(RemoteEngine.ADMIN_EXACT_ALARM_UNAVAILABLE, result.failure)
        assertEquals(false, result.codeChecked)
        // Refused before the attempt is counted.
        assertEquals(lockout, inexact.state.lockout)
        assertNull(windows.read())
        assertTrue(projected.isEmpty())
    }

    private fun baseline(): JsonObject = policy.body(f.schema)

    companion object {
        private val prime = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
        private val b = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)

        fun key(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

        fun spki(key: KeyPair) = RemoteCrypto.encode(key.public.encoded)

        /** The owner's side: ECDH between an administrator private key and the challenge's x (either y). */
        fun ecdh(key: KeyPair, x: ByteArray): ByteArray {
            val xs = BigInteger(1, x)
            val rhs = xs.pow(3).subtract(xs.multiply(BigInteger.valueOf(3))).add(b).mod(prime)
            val y = rhs.modPow(prime.add(BigInteger.ONE).shiftRight(2), prime)
            val params = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(ECParameterSpec::class.java)
            }
            val peer = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(xs, y), params))
            return KeyAgreement.getInstance("ECDH").run {
                init(key.private as ECPrivateKey)
                doPhase(peer, true)
                generateSecret()
            }
        }
    }
}
