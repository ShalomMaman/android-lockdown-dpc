package com.example.lockdowndpc.remote

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/** The key set's optional ordered server list (C1): routing data, signed by the root, never a trust change. */
class ServerListTest {
    private val f = RemoteFixtures
    private val root = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    private val rootSpki = RemoteCrypto.encode(root.public.encoded)
    private val verifier = RemoteVerifier(f.schema, allowFixtureKeys = true)
    private val body = f.doc("keyset-1")
    private val primary = body.text("serverUrl")

    private fun authenticate(fields: JsonObject, signer: KeyPair = root): RemoteTrust {
        val payload = WireJson.canonical(fields)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(signer.private)
            update(payload)
            sign()
        }
        val envelope = WireJson.canonical(mapOf("format" to "dg-signed/1", "keyId" to RemoteCrypto.keyId(rootSpki),
            "payload" to RemoteCrypto.encode(payload), "signature" to RemoteCrypto.encode(signature)))
        return verifier.authenticate(RemoteDocument(DocumentType.KEY_SET, envelope), RemoteTrust(rootSpki), f.binding)
            .rotatedTrust()
    }

    @Test fun aKeySetWithoutAListRoutesToItsServerUrlAndSealsAsBefore() {
        val trust = authenticate(body)
        assertEquals(listOf(primary), trust.servers())
        val encoded = JournalCodec.encode(JournalState(trust = trust, binding = f.binding))
        assertFalse("serverUrls" in encoded)
        assertEquals(trust, JournalCodec.decode(encoded).trust)
    }

    @Test fun theOrderedListIsKeptAndPersisted() {
        val list = listOf(primary, "https://relay.example.net", "https://third.example.net:8443/dg")
        val trust = authenticate(body + ("serverUrls" to list))
        assertEquals(list, trust.servers())
        assertEquals(list, trust.serverUrls)
        val state = JournalState(trust = trust, binding = f.binding)
        assertEquals(trust, JournalCodec.decode(JournalCodec.encode(state)).trust)
    }

    @Test fun theListMustStartWithServerUrl() {
        val refused = assertThrows(Refused::class.java) {
            authenticate(body + ("serverUrls" to listOf("https://relay.example.net", primary)))
        }
        assertEquals(RemoteFailure("doc-field-invalid", "/serverUrls/0"), refused.failure)
    }

    @Test fun theSchemaBoundsTheList() {
        val cases = mapOf(
            emptyList<String>() to "/serverUrls",
            listOf(primary, primary) to "/serverUrls",
            listOf(primary, "https://a.example.net", "https://b.example.net", "https://c.example.net") to "/serverUrls",
            listOf(primary, "http://relay.example.net") to "/serverUrls/1",
        )
        for ((list, path) in cases) {
            val refused = assertThrows(Refused::class.java) { authenticate(body + ("serverUrls" to list)) }
            assertEquals(RemoteFailure("doc-field-invalid", path), refused.failure)
        }
    }
}
