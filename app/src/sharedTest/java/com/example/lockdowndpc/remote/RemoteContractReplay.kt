package com.example.lockdowndpc.remote

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue

/** A journal and engine the sync vectors run through, restartable like the policy thread. */
internal interface ReplayDevice {
    val engine: RemoteEngine
    fun restart()
}

/**
 * Replays the contract vectors through [WireJson], [RemoteSchema], [RemoteVerifier]
 * and [RemoteEngine]. The JVM tests (RemoteContractTest and friends) and the
 * on-device RemoteOnArtTest call the same functions with the same expectations,
 * so a runtime difference between the desktop JVM and ART (ICU regex, Conscrypt,
 * org.json) shows up as the same assertion failing on the device only.
 */
internal class RemoteContractReplay(
    private val f: RemoteVectors,
    /** A fresh device whose journal already holds [JournalState]. */
    private val device: (JournalState) -> ReplayDevice,
) {
    /** Every signed document: key ids, signatures, canonical payloads and payload schema results. */
    fun signedDocuments() {
        val release = RemoteVerifier(f.schema)
        val adminId = RemoteCrypto.keyId(f.offlineAdminSpki)
        assertEquals(f.keys.values.map { it.asObject().text("keyId") }.toSet() + adminId, RemoteVerifier.TEST_KEY_IDS)
        assertFalse(release.permitsKeyId(adminId))
        for (raw in f.keys.values) {
            val key = raw.asObject()
            assertEquals(key.text("keyId"), RemoteCrypto.keyId(key.text("spki")))
            assertFalse(release.permitsKeyId(key.text("keyId")))
        }
        for ((name, raw) in f.signedDocs) {
            val case = raw.asObject()
            val envelope = f.schema.envelope(WireJson.canonical(f.envelope(name)))
            val payload = f.payload(name)
            val key = f.keys.obj(case.text("signer"))
            assertEquals(name, key.text("keyId"), envelope.text("keyId"))
            assertTrue(name, RemoteCrypto.verifies(RemoteCrypto.publicKey(key.text("spki")), payload,
                RemoteCrypto.decode(envelope.text("signature"))))
            assertEquals(name, case["canonicalPayload"], payload.contentEquals(WireJson.canonical(f.doc(name))))
            f.check(case, validate { f.schema.payload(f.doc(name)) })
        }
        val refused = failure { release.authenticate(f.document("keyset-1"), f.trust(), f.binding) }
        assertEquals("doc-key-unknown", refused?.code)
    }

    fun malformedAuthenticatedInputIsOneRefusal() {
        val failure = failure {
            f.verifier.authenticate(RemoteDocument(DocumentType.KEY_SET, "{".toByteArray()), f.trust(), f.binding)
        }
        assertEquals("doc-field-invalid", failure?.code)
    }

    /** Signs fresh key sets with a platform-generated P-256 key; release refuses every fixture key in every role. */
    fun releaseRejectsEveryFixtureKeyInEveryIncomingKeyRole() {
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val root = generator.generateKeyPair()
        val rootSpki = RemoteCrypto.encode(root.public.encoded)
        val rootId = RemoteCrypto.keyId(rootSpki)
        val server = RemoteCrypto.encode(generator.generateKeyPair().public.encoded)
        val policy = RemoteCrypto.encode(generator.generateKeyPair().public.encoded)
        val release = RemoteVerifier(f.schema)
        val body = mapOf("schemaVersion" to 1L, "type" to "keyset", "fleetId" to f.binding.fleetId,
            "keySetVersion" to 1L, "serverKey" to server, "serverUrl" to "https://sync.example.org",
            "fleetPolicyKeys" to listOf(policy))
        val fixtureKeys = f.keys.values.map { it.asObject().text("spki") } + f.offlineAdminSpki
        for (spki in fixtureKeys) {
            val id = RemoteCrypto.keyId(spki)
            assertEquals("doc-key-unknown", failure {
                release.bootstrap(id, spki, RemoteBinding(f.binding.fleetId, rootId))
            }?.code)
            for ((field, value) in mapOf("successorRoot" to spki, "serverKey" to spki,
                "fleetPolicyKeys" to listOf(spki), "offlineAdminKey" to spki)) {
                val payload = WireJson.canonical(body + (field to value))
                val signature = Signature.getInstance("SHA256withECDSA").run {
                    initSign(root.private)
                    update(payload)
                    sign()
                }
                val envelope = WireJson.canonical(mapOf("format" to "dg-signed/1", "keyId" to rootId,
                    "payload" to RemoteCrypto.encode(payload), "signature" to RemoteCrypto.encode(signature)))
                val denied = failure {
                    release.authenticate(RemoteDocument(DocumentType.KEY_SET, envelope), RemoteTrust(rootSpki), f.binding)
                }
                val path = if (field == "fleetPolicyKeys") "/fleetPolicyKeys/0" else "/$field"
                assertEquals(id, RemoteFailure("doc-field-invalid", path), denied)
            }
        }
    }

    /** Every closed-shape payload mutation, envelope and malformed wire payload. */
    fun documentShapes() {
        val cases = f.vectors("document-shapes")
        for (raw in cases.items("payloads")) {
            val case = raw.asObject()
            val path = case.text("path").removePrefix("/").split('/').map { it.replace("~1", "/").replace("~0", "~") }
            val updated = update(f.doc(case.text("document")), path, case)
            f.check(case, validate { f.schema.payload(updated) })
        }
        for (raw in cases.items("envelopes")) {
            val case = raw.asObject()
            val bytes = WireJson.canonical(f.envelope(case.text("document")) + case["set"]?.asObject().orEmpty())
            val padded = (case["wireBytes"] as? Long)?.toInt()?.let { count ->
                bytes + ByteArray(count - bytes.size) { ' '.code.toByte() }
            } ?: bytes
            f.check(case, validate { f.schema.envelope(padded) })
        }
        for (raw in cases.items("rawPayloads")) {
            val case = raw.asObject()
            val bytes = (case["bytesHex"] as? String)?.chunked(2)?.map { it.toInt(16).toByte() }?.toByteArray()
                ?: case.text("utf8").toByteArray()
            f.check(case, validate { f.schema.payload(f.schema.decode(bytes)) })
        }
    }

    /** Canonical bytes, the baseline, every generation hash and every invalid override set. */
    fun hashes() {
        val data = f.hashes
        val canonical = data.obj("canonicalJson")
        assertEquals(canonical.text("canonicalUtf8"), WireJson.canonical(canonical["value"]).toString(Charsets.UTF_8))
        f.check(canonical, f.result("reproduced"))
        for (raw in data.items("canonicalStrings")) {
            val case = raw.asObject()
            f.check(case, f.result("reproduced", null,
                "canonicalUtf8" to WireJson.canonical(case["value"]).toString(Charsets.UTF_8)))
        }
        val baseline = data.obj("baseline")
        f.schema.requireValid("policy", baseline["body"])
        val baselineBytes = WireJson.canonical(baseline["body"])
        assertEquals(baseline.text("canonicalUtf8"), baselineBytes.toString(Charsets.UTF_8))
        assertEquals(baseline.text("baselineSha256"), f.policy("baseline").hash)
        f.check(baseline, f.result("reproduced"))

        val verified = data.obj("verifiedGeneration")
        for ((name, raw) in data.obj("generations") + ("verifiedGeneration" to verified)) {
            val case = raw.asObject()
            val value = case.obj("value")
            val source = case.text("source")
            val policy = if (source == "example") CommittedPolicy.fromBytes(data.text("example").toByteArray(), 0)
                else f.policy(source)
            val overrides = f.overrides((case["hashInputOverrides"] as? List<*>) ?: value.items("overrides"))
            val generation = Generation(policy.version, policy.hash, overrides)
            assertEquals(name, if (policy.version == 0L) "baseline" else policy.version, value["fleetPolicyVersion"])
            assertEquals(name, value["committedSha256"], policy.hash)
            assertEquals(name, value["overrides"], overrides.map { it.code }.sorted())
            assertEquals(name, value[if (name == "verifiedGeneration") "verifiedSha256" else "generationSha256"],
                generation.sha256)
            f.check(case, f.result("reproduced"))
        }
        assertNotEquals(f.generation(verified.text("current")).sha256, verified.obj("value").text("verifiedSha256"))
        val exact = data.obj("exactBytes")
        assertEquals(f.doc(exact.text("canonical")), f.doc(exact.text("alternative")))
        assertNotEquals(f.policy(exact.text("canonical")).hash, f.policy(exact.text("alternative")).hash)
        f.check(exact, f.result("equal-json-different-committed-hashes"))
        for (raw in data.items("invalidOverrides")) {
            val case = raw.asObject()
            f.check(case, f.result("refused", failure { f.schema.requireValid("overrides", case["overrides"]) }?.code))
        }
    }

    /** Every sync batch through a journal that survives a restart, then every nonce event sequence. */
    fun syncBatchesAndNonces() {
        for (raw in f.sync.items("batches")) {
            val case = raw.asObject()
            val initial = case.obj("initial")
            val policy = initial.number("policyVersion").takeIf { it > 0 }?.let { version ->
                val stored = f.doc("policy-1") + ("fleetPolicyVersion" to version)
                CommittedPolicy.fromBytes(WireJson.canonical(stored), version)
            }
            val state = JournalState(trust = f.trust(initial.text("keyset"), initial.text("root")),
                policy = policy, recoveryVersion = initial.number("recoveryVersion"), commandFloor = initial.number("commandFloor"))
            val harness = device(state)
            val sync = RemoteSync(f.verifier, f.binding)
            val now = RemoteTime(3, 100)
            val exchange = requireNotNull(sync.begin(f.nonce, now))
            val (names, docs) = documents(case.items("documents"))
            val response = harness.engine.receive(sync, exchange, f.nonce, now, docs)
            assertNull(response.failure)
            val expected = case.obj("expected")
            assertEquals(case.text("id"), expected["processed"], decisions(names, response))
            val final = expected.obj("final")
            // Key rotation and its server URL must survive a restart.
            harness.restart()
            assertEquals(case.text("id"), f.trust(final.text("keyset"), final.text("root")), harness.engine.state.trust)
            for ((type, key) in listOf(DocumentType.POLICY to "policyVersion", DocumentType.RECOVERY to "recoveryVersion",
                DocumentType.COMMAND to "commandFloor")) {
                assertEquals(case.text("id"), final[key], harness.engine.state.floor(type))
            }
        }
        for (raw in f.sync.items("nonceCases")) {
            val case = raw.asObject()
            var sync = RemoteSync(f.verifier, f.binding)
            val harness = device(JournalState(trust = f.trust()))
            val exchanges = mutableMapOf<String, RemoteSync.Exchange>()
            val results = case.items("events").map { item ->
                val event = item.asObject()
                val now = RemoteTime(event["boot"] as? Long ?: 0L, event["elapsedMs"] as? Long ?: 0L)
                val nonce = (event["nonce"] as? String)?.let { f.sync.obj("nonces").text(it) }.orEmpty()
                when (event.text("event")) {
                    "send" -> {
                        val exchange = sync.begin(nonce, now)
                        if (exchange != null) exchanges[event.text("exchange")] = exchange
                        f.result(if (exchange != null) "sent" else "not-sent")
                    }
                    "response" -> {
                        val exchange = exchanges[event.text("exchange")]
                            ?: RemoteSync.Exchange(nonce, now)
                        val (names, docs) = documents((event["documents"] as? List<*>).orEmpty())
                        val response = harness.engine.receive(sync, exchange, nonce, now, docs)
                        f.result(if (response.failure == null) "processed" else "dropped", response.failure?.code) +
                            if ("documents" in event) mapOf("processedDocuments" to decisions(names, response)) else emptyMap()
                    }
                    "timeout" -> { sync.expire(now); f.result("discarded") }
                    else -> { sync = RemoteSync(f.verifier, f.binding); harness.restart(); f.result("discarded") }
                }
            }
            assertEquals(case.text("id"), case["expected"], results)
        }
    }

    fun signaturePrecedesPayloadSchemaAndFleet() {
        val raw = f.envelope("lock-2")
        val changed = raw + ("payload" to RemoteCrypto.encode("{\"fleetId\":\"elsewhere\"}".toByteArray()))
        val failure = failure {
            f.verifier.authenticate(RemoteDocument(DocumentType.COMMAND, WireJson.canonical(changed)), f.trust("keyset-2", "successor"), f.binding)
        }
        assertEquals(RemoteFailure("doc-signature-invalid"), failure)
        val foreign = f.signedDocs.keys.first { name ->
            f.doc(name)["type"] == "fleet-policy" && f.doc(name)["fleetId"] != f.binding.fleetId
        }
        assertEquals(RemoteFailure("doc-field-invalid", "/fleetId"), failure {
            f.verifier.authenticate(f.document(foreign), f.trust("review-keyset-1", "review-root"), f.binding)
        })
    }

    /** The reference server's enrolment and sync transcripts, byte for byte, with their DER signatures. */
    fun clientWireTranscripts() {
        val wire = RemoteClientWire
        val vector = f.vectors("client-wire")
        val signer = RemoteCrypto.publicKey(vector.text("signerSpki"))
        val enrol = vector.obj("enrolment")
        val transcript = wire.enrolTranscript(enrol.text("challenge"), enrol.text("ticket"),
            enrol.items("chain").map { it as String }, enrol.obj("facts"))
        assertArrayEquals(enrol.text("transcriptUtf8").toByteArray(), transcript)
        assertTrue(RemoteCrypto.verifies(signer, transcript, RemoteCrypto.decode(enrol.text("signature"))))

        val sync = vector.obj("sync")
        val body = sync.obj("body")
        val journal = JournalState(
            binding = RemoteBinding("fixture", body.text("deviceId")),
            trust = f.trust("keyset-2", "successor"),
            policy = CommittedPolicy("", body.text("committedSha256"), 0),
            overrides = setOf(RemoteOverride.NETWORK_OFF),
            recoveryVersion = 1,
            commandFloor = 3,
        )
        val exchange = RemoteSync.Exchange(body.text("nonce"), RemoteTime(1, 50))
        val request = wire.syncBody(exchange, journal, body.obj("report"))
        assertArrayEquals(sync.text("bodyUtf8").toByteArray(), request)
        val signed = wire.syncTranscript(sync.number("timestamp"), request)
        val signature = RemoteCrypto.decode(sync.text("signature"))
        assertArrayEquals(sync.text("transcriptUtf8").toByteArray(), signed)
        assertTrue(RemoteCrypto.verifies(signer, signed, signature))
        assertFalse(RemoteCrypto.verifies(signer, wire.syncTranscript(sync.number("timestamp") + 1, request), signature))
    }

    /** The awaiting-policy wire body, only for a re-anchored binding with trust. */
    fun clientWireAwaitingPolicy() {
        val wire = RemoteClientWire
        val vector = f.vectors("client-wire").obj("awaitingPolicy")
        val body = vector.obj("body")
        val journal = JournalState(
            binding = RemoteBinding("fixture", body.text("deviceId")),
            trust = f.trust("keyset-2", "successor"),
            reanchorFloors = mapOf(DocumentType.COMMAND to body.number("lastCommandSequence")),
        )
        val exchange = RemoteSync.Exchange(body.text("nonce"), RemoteTime(1, 50))
        val report = body.obj("report")
        assertArrayEquals(vector.text("bodyUtf8").toByteArray(), wire.syncBody(exchange, journal, report))
        for (ineligible in listOf(journal.copy(reanchorFloors = emptyMap()),
            journal.copy(binding = null), journal.copy(trust = null))) {
            assertThrows(IllegalArgumentException::class.java) { wire.syncBody(exchange, ineligible, report) }
        }
    }

    /** The public re-anchor vectors verify with fixture keys, and production refuses their root. */
    fun reanchorVectors() {
        val fixture = f.vectors("re-anchor")
        val envelope = WireJson.canonical(fixture.obj("envelope"))
        val signer = fixture.text("signer")
        for (value in fixture.items("cases")) {
            val case = value.asObject()
            val rootId = f.keys.obj(case["key"] as? String ?: signer).text("keyId")
            val binding = RemoteBinding(case["fleetId"] as? String ?: f.binding.fleetId,
                (case["deviceKey"] as? String)?.let { f.keys.obj(it).text("keyId") } ?: f.binding.deviceId)
            val pin = RecoveryPin(rootId, binding.fingerprint())
            val nonce = case["nonce"] as? String ?: f.nonce
            val result = runCatching { f.verifier.authenticateReanchor(envelope, pin, nonce) }
            assertEquals(case.text("id"), case["expectedFailure"],
                (result.exceptionOrNull() as? Refused)?.failure?.code)
            if (result.isSuccess) {
                val verified = result.getOrThrow()
                assertEquals(binding, verified.binding)
                assertEquals(REANCHOR_FLOORS, verified.floors)
                assertEquals(f.policy("policy-6").hash, verified.floorPayloadSha256[DocumentType.POLICY])
                val release = runCatching { RemoteVerifier(f.schema).authenticateReanchor(envelope, pin, nonce) }
                assertEquals("re-anchor-root-mismatch", (release.exceptionOrNull() as? Refused)?.failure?.code)
            } else assertTrue(result.exceptionOrNull() is Refused)
        }
    }

    /**
     * Every vector file through [WireJson.parse], compared with the org.json reading.
     * A file in [WIRE_REFUSED] deliberately holds values outside the dg-signed/1
     * grammar (a fraction, an integer past 2^53), and WireJson must refuse it whole.
     */
    fun everyVectorFileThroughWireJson(names: Set<String>) {
        for (name in names) {
            val bytes = f.vectorBytes(name)
            if (name in WIRE_REFUSED) {
                assertTrue(name, runCatching { WireJson.parse(bytes) }.isFailure)
                continue
            }
            val parsed = WireJson.parse(bytes)
            assertEquals(name, f.vectors(name), parsed)
            assertEquals(name, WireJson.canonical(f.vectors(name)).toString(Charsets.UTF_8),
                WireJson.canonical(parsed).toString(Charsets.UTF_8))
        }
    }

    private fun documents(refs: List<*>): Pair<List<String>, List<RemoteDocument>> {
        val entries = refs.map { if (it is String) mapOf("document" to it) else it.asObject() }
        return entries.map { it.text("document") } to entries.map {
            f.document(it.text("document"), it["tamper"] == "signature")
        }
    }

    private fun decisions(names: List<String>, response: RemoteSync.Response) = response.decisions.map {
        mapOf("document" to names[it.index]) + f.result(if (it.failure == null) "accepted" else "refused", it.failure?.code)
    }

    private fun update(value: Any?, path: List<String>, case: JsonObject): Any? {
        val key = path.first()
        val rest = path.drop(1)
        fun replacement(old: Any?): Any? {
            if (rest.isNotEmpty()) return update(old, rest, case)
            return when (case.text("op")) {
                "set" -> case["value"]
                "device-id-range" -> (0L until case.number("value")).map { index ->
                    val bytes = ByteArray(32)
                    for (i in 0..7) bytes[31 - i] = (index ushr (i * 8)).toByte()
                    RemoteCrypto.encode(bytes)
                }
                else -> error("Unknown fixture mutation")
            }
        }
        val remove = rest.isEmpty() && case["op"] == "remove"
        if (value is List<*>) {
            return value.toMutableList().apply {
                if (remove) removeAt(key.toInt()) else set(key.toInt(), replacement(get(key.toInt())))
            }
        }
        val obj = value.asObject()
        return if (remove) obj - key else obj + (key to replacement(obj[key]))
    }

    private fun validate(block: () -> Unit): JsonObject = failure(block)?.let {
        f.result("refused", it.code, "path" to it.path)
    } ?: f.result("valid")

    companion object {
        /** The floors the public re-anchor envelope carries. */
        val REANCHOR_FLOORS = mapOf(DocumentType.KEY_SET to 2L, DocumentType.POLICY to 6L,
            DocumentType.RECOVERY to 4L, DocumentType.COMMAND to 7L)

        val WIRE_REFUSED = setOf("document-shapes")

        fun failure(block: () -> Unit): RemoteFailure? = try {
            block()
            null
        } catch (error: Refused) {
            error.failure
        }
    }
}
