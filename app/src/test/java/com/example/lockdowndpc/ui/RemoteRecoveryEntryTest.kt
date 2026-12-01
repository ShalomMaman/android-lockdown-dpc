package com.example.lockdowndpc.ui

import com.example.lockdowndpc.R
import com.example.lockdowndpc.remote.RemoteEngine.RecoveryOutcome
import com.example.lockdowndpc.remote.RemoteEngine.RecoveryResult
import com.example.lockdowndpc.remote.RemoteFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RemoteRecoveryEntryTest {
    @Test
    fun normalizeKeepsOnlyUpperBase32AndCapsTheLength() {
        assertEquals("ABCD2345EFGH6777IJKL", RemoteRecoveryInput.normalize("abcd-2345 efgh 6777 ijkl"))
        // 0, 1, 8 and 9 are not base32 and are dropped rather than guessed.
        assertEquals("ABCD", RemoteRecoveryInput.normalize("a0b1c8d9"))
        assertEquals(20, RemoteRecoveryInput.normalize("A".repeat(40)).length)
        // Root-locale upper-casing: a dotless/dotted i never turns into a non-ASCII letter.
        assertEquals("I", RemoteRecoveryInput.normalize("i"))
    }

    @Test
    fun onlyAFullCodeIsComplete() {
        assertFalse(RemoteRecoveryInput.complete("A".repeat(19)))
        assertTrue(RemoteRecoveryInput.complete("A".repeat(20)))
    }

    @Test
    fun committedIsTheOnlySuccess() {
        val feedback = recoveryFeedback(RecoveryResult(RecoveryOutcome.COMMITTED))
        assertEquals(R.string.remote_recovery_committed, feedback.message)
        assertFalse(feedback.isError)
        assertTrue(feedback.committed)
    }

    @Test
    fun missingVerifierExplainsThatRecoveryNeedsANewCode() {
        val feedback = recoveryFeedback(RecoveryResult(RecoveryOutcome.UNCHANGED))
        assertEquals(R.string.remote_recovery_not_set_up, feedback.message)
        assertTrue(feedback.isError)
        assertFalse(feedback.committed)
    }

    @Test
    fun wrongCodeCarriesThePenalty() {
        val feedback = recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = true, remainingMillis = 30_000))
        assertEquals(R.string.remote_recovery_wrong_code, feedback.message)
        assertEquals(30_000, feedback.waitMillis)
    }

    @Test
    fun lockoutBeforeTheCodeIsLookedAt() {
        val feedback = recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = false, remainingMillis = 60_000))
        assertEquals(R.string.remote_recovery_locked, feedback.message)
        assertEquals(60_000, feedback.waitMillis)
    }

    @Test
    fun engineFailuresMapToTheirOwnMessages() {
        assertEquals(R.string.remote_recovery_write_failed,
            recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, RemoteFailure("recovery-commit-failed"))).message)
        assertEquals(R.string.remote_recovery_policy_unavailable,
            recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, RemoteFailure("remote-policy-unavailable"))).message)
        assertEquals(R.string.remote_recovery_unavailable,
            recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, RemoteFailure("remote-unavailable"))).message)
        assertEquals(R.string.remote_recovery_unavailable,
            recoveryFeedback(RecoveryResult(RecoveryOutcome.REFUSED, codeChecked = false)).message)
    }

    /** Blocker 10: the kiosk administrator gesture opens this entry in remote mode, the PIN screen locally. */
    @Test
    fun kioskGestureOpensTheRecoveryEntryOnlyInRemoteMode() {
        val gesture = com.example.lockdowndpc.kiosk.KioskAdminEntry.ACTION_ADMIN_ENTRY
        assertTrue(RemoteRecoveryInput.openedFromKiosk(gesture, usesLocalPolicy = false))
        assertFalse(RemoteRecoveryInput.openedFromKiosk(gesture, usesLocalPolicy = true))
        assertFalse(RemoteRecoveryInput.openedFromKiosk(android.content.Intent.ACTION_MAIN, usesLocalPolicy = false))
        assertFalse(RemoteRecoveryInput.openedFromKiosk(null, usesLocalPolicy = false))
        // The entry offers kiosk-off next to the two other fixed overrides.
        val entry = File("src/main/java/com/example/lockdowndpc/ui/RemoteRecoveryEntry.kt").readText()
        assertTrue(entry.contains("add(RemoteOverride.KIOSK_OFF)"))
        val main = File("src/main/java/com/example/lockdowndpc/ui/MainActivity.kt").readText()
        assertTrue(main.contains("RemoteRecoveryInput.openedFromKiosk("))
    }

    @Test
    fun mappedFailureCodesStillExistInTheEngine() {
        // The mapping matches on wire codes; a rename in the engine must fail here, not silently fall through.
        val engine = File("src/main/java/com/example/lockdowndpc/remote/RemoteEngine.kt").readText()
        assertTrue(engine.contains("RemoteFailure(\"recovery-commit-failed\")"))
        assertTrue(engine.contains("RemoteFailure(\"remote-policy-unavailable\")"))
    }
}
