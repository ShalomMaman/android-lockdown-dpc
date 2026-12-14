package com.example.lockdowndpc.policy

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class RemoteServerFailoverTest {
    private val a = "https://dg1.example.net"
    private val b = "https://dg2.example.net"
    private val qr = "https://old.example.net"

    private fun run(
        candidates: List<String>,
        outcome: (String, RemoteServerFailover.Attempt) -> Boolean,
    ): Pair<List<String>, List<String>> {
        val tried = mutableListOf<String>()
        val verified = mutableListOf<String>()
        RemoteServerFailover.run(candidates, { false }, { verified += it }, { server, state ->
            tried += server
            outcome(server, state)
        }, idle = true)
        return tried to verified
    }

    @Test fun candidatesPutTheSignedListFirstThenTheConfirmedOnes() {
        assertEquals(listOf(a, b, qr), RemoteServerFailover.candidates(listOf(a, b), listOf(qr, a)))
        assertEquals(listOf(qr), RemoteServerFailover.candidates(emptyList(), listOf("$qr/")))
        assertEquals(listOf(a), RemoteServerFailover.candidates(listOf("http://bad.example.net", a), emptyList()))
    }

    @Test fun thePrimaryIsTriedFirstOnEveryJob() {
        val (tried, verified) = run(listOf(a, b)) { _, state -> state.replied = true; state.accepted = true; false }
        assertEquals(listOf(a), tried)
        assertEquals(listOf(a), verified)
    }

    @Test fun anUnreachableOrRefusingServerFallsThroughToTheNext() {
        val (tried, verified) = run(listOf(a, b, qr)) { server, state ->
            when (server) {
                a -> throw IOException("down")
                b -> { state.replied = true; true } // replied, but the reply failed verification
                else -> { state.replied = true; state.accepted = true; false }
            }
        }
        assertEquals(listOf(a, b, qr), tried)
        assertEquals(listOf(qr), verified)
    }

    @Test fun aFailureAfterAVerifiedReplyStaysOnThatServer() {
        val failure = IOException("later")
        val thrown = assertThrows(IOException::class.java) {
            run(listOf(a, b)) { _, state -> state.replied = true; state.accepted = true; throw failure }
        }
        assertSame(failure, thrown)
    }

    @Test fun nothingToSendEndsTheJobWithoutTryingOthers() {
        val (tried, verified) = run(listOf(a, b)) { _, _ -> false }
        assertEquals(listOf(a), tried)
        assertEquals(emptyList<String>(), verified)
    }

    @Test fun whenEveryServerFailsTheLastFailureIsReported() {
        val last = IOException("b down")
        val thrown = assertThrows(IOException::class.java) {
            run(listOf(a, b)) { server, _ -> throw if (server == a) IOException("a down") else last }
        }
        assertSame(last, thrown)
    }

    @Test fun aNewListIsConfirmedOnlyByOneOfItsOwnServers() {
        val confirmed = listOf(qr)
        assertEquals(confirmed, RemoteServerFailover.confirmed(qr, listOf(a, b), confirmed))
        assertEquals(listOf(a, b), RemoteServerFailover.confirmed(b, listOf(a, b), confirmed))
    }

    @Test fun aReplyWithAForgedDocumentDoesNotCountAsAnAnswer() {
        assertEquals(true, RemotePolicyRuntime.authentic(emptyList()))
        assertEquals(true, RemotePolicyRuntime.authentic(listOf(null, "doc-version-rollback", "doc-device-not-listed")))
        assertEquals(false, RemotePolicyRuntime.authentic(listOf(null, "doc-signature-invalid")))
        assertEquals(false, RemotePolicyRuntime.authentic(listOf("doc-key-unknown")))
    }

    @Test fun aCancelledJobTriesNothing() {
        var tried = 0
        val result = RemoteServerFailover.run(listOf(a, b), { true }, {}, { _, _ -> tried++; false }, idle = true)
        assertEquals(0, tried)
        assertEquals(true, result)
    }
}
