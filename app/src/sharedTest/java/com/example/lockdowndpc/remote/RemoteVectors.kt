package com.example.lockdowndpc.remote

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals

/**
 * The public contract vectors (docs/remote-contract/vectors), shared by the JVM
 * tests and the on-device RemoteOnArtTest. Fixtures are read with org.json, a
 * parser independent of [WireJson], so the code under test never reads its own
 * expectations. [readVector] returns the text of `vectors/<name>.json`.
 */
internal open class RemoteVectors(private val readVector: (String) -> String, schemaBytes: ByteArray) {
    fun vectors(name: String): JsonObject = convertFixture(JSONObject(readVector(name))).asObject()

    /** The raw bytes of a vector file, for the [WireJson] parse check. */
    fun vectorBytes(name: String): ByteArray = readVector(name).toByteArray(Charsets.UTF_8)

    val schema = RemoteSchema(schemaBytes)
    val signed = vectors("signed-documents")
    val keys = signed.obj("keys")
    val offlineAdminSpki = vectors("offline-admin").text("adminKeySpki")
    val signedDocs = signed.obj("documents")
    val sync = vectors("sync")
    val hashes = vectors("hashes")
    val verifier = RemoteVerifier(schema, allowFixtureKeys = true)
    val binding = RemoteBinding(sync.text("fleetId"), keys.obj(sync.text("deviceKey")).text("keyId"))
    val nonce = sync.obj("nonces").text("a")

    fun envelope(name: String) = signedDocs.obj(name).obj("envelope")
    fun payload(name: String) = RemoteCrypto.decode(envelope(name).text("payload"))
    fun doc(name: String) = WireJson.parse(payload(name)).asObject()
    fun document(name: String, tamper: Boolean = false): RemoteDocument {
        var envelope = envelope(name)
        if (tamper) {
            val signature = RemoteCrypto.decode(envelope.text("signature"))
            val last = signature.lastIndex
            signature[last] = (signature[last].toInt() xor 1).toByte()
            envelope = envelope + ("signature" to RemoteCrypto.encode(signature))
        }
        return RemoteDocument(DocumentType.entries.single { it.wire == doc(name)["type"] }, WireJson.canonical(envelope))
    }

    fun trust(keyset: String = "keyset-1", root: String = "root"): RemoteTrust {
        val doc = doc(keyset)
        return RemoteTrust(keys.obj(root).text("spki"), doc["successorRoot"] as String?,
            doc.number("keySetVersion"), doc.items("fleetPolicyKeys").map { it as String },
            doc.text("serverKey"), doc.text("serverUrl"), doc["offlineAdminKey"] as String?)
    }

    fun mac(bytes: ByteArray, create: Boolean = false): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            // Public fixture MAC key. The runtime uses a device-specific Keystore key.
            init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
            doFinal(bytes)
        }

    val noProjection = object : RemoteProjection {
        override fun project(policy: JsonObject, target: Generation) = true
        override fun apply(target: Generation, stillCurrent: () -> Boolean) = true
    }

    fun policy(name: String): CommittedPolicy = if (name == "baseline") {
        CommittedPolicy.fromBytes(WireJson.canonical(hashes.obj("baseline").obj("body")), 0)
    } else CommittedPolicy.fromBytes(payload(name), doc(name).number("fleetPolicyVersion"))

    fun overrides(codes: List<*>) = codes.map { RemoteOverride.fromCode(it as String) }.toSet()

    fun generation(name: String): Generation {
        val record = hashes.obj("generations").obj(name).obj("value")
        return Generation(record["fleetPolicyVersion"] as? Long ?: 0L, record.text("committedSha256"),
            overrides(record.items("overrides")))
    }

    fun result(outcome: String, failure: String? = null, vararg facts: Pair<String, Any?>): JsonObject =
        mapOf("outcome" to outcome, "failureCode" to failure, *facts)

    fun check(case: JsonObject, actual: JsonObject) =
        assertEquals(case["id"] as? String ?: case["source"] as? String, case.obj("expected"), actual)

    companion object {
        /** Every vector file, and where it is replayed. A new file fails both suites until it is placed here. */
        val REPLAYED_EVERYWHERE = setOf("signed-documents", "document-shapes", "hashes", "sync", "client-wire", "re-anchor")

        /**
         * Engine state-machine vectors, replayed only by the JVM suites (RemoteJournalTest, RemoteRefusalsTest,
         * OfflineAdminTest).
         * On a device they are still parsed by [WireJson] and compared with org.json.
         */
        val REPLAYED_ON_JVM_ONLY = setOf("journal", "dispatch", "recovery", "refusals", "offline-admin")

        private fun convertFixture(value: Any?): Any? = when {
            value === JSONObject.NULL -> null
            // keys() exists in every org.json implementation the tests can load, Android's included.
            value is JSONObject -> value.keys().asSequence().toList().associateWith { convertFixture(value.get(it)) }
            value is JSONArray -> (0 until value.length()).map { convertFixture(value.get(it)) }
            value is Int -> value.toLong()
            else -> value
        }
    }
}
