package com.example.lockdowndpc.remote

import com.example.lockdowndpc.testing.MemoryPreferences
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private val contractDirectory: File = generateSequence(File(requireNotNull(System.getProperty("user.dir"))).absoluteFile) { it.parentFile }
    .map { File(it, "docs/remote-contract") }.first { it.isDirectory }

/** The shared contract vectors ([RemoteVectors]), read from the repository, plus the JVM journal harness. */
internal object RemoteFixtures : RemoteVectors(
    { name -> File(contractDirectory, "vectors/$name.json").readText() },
    File(contractDirectory, "v1.schema.json").readBytes(),
) {
    private val contract = contractDirectory
    fun vectorFiles(): Set<String> = requireNotNull(File(contract, "vectors").list()).toSet()
    val mainSources: File = File(contract.parentFile.parentFile, "app/src/main/java")
    val readme: String get() = File(contract, "README.md").readText()
    val contractSchema: File = File(contract, "v1.schema.json")
    val packagedSchema: File = File(mainSources.parentFile, "assets/v1.schema.json")

    /** The replay the on-device RemoteOnArtTest runs too, on this JVM harness. */
    val replay = RemoteContractReplay(this) { harness(it) }

    fun harness(initial: JournalState, projection: RemoteProjection = noProjection): Harness {
        val memory = MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        return Harness(memory, projection).also { assertTrue(it.journal.save(initial)) }
    }

    class Harness(
        val memory: MemoryPreferences, private val projection: RemoteProjection,
        private val guardStore: RemoteJournalGuardStore = MemoryGuardStore()
    ) : ReplayDevice {
        /** The separate file that records that a journal was ever stored. */
        val marker = MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        private var journalFile = memory
        private var damagedFilePresent = false
        var journal = openJournal()
            private set
        override var engine = engineFor(journal)
            private set

        override fun restart() {
            memory.failCommit = false
            journalFile.failCommit = false
            journalFile.restart()
            marker.restart()
            reopen()
        }

        /** The journal file comes back empty or unreadable, as Android does with a damaged preferences file. */
        fun damageJournal(content: String?) {
            damagedFilePresent = true
            journalFile = MemoryPreferences(if (content == null) emptyMap() else mapOf("state" to content))
                .apply { failCommit = false }
            reopen()
        }

        private fun reopen() {
            journal = openJournal()
            engine = engineFor(journal)
        }

        private fun openJournal() = RemoteJournal(journalFile.preferences(), marker.preferences(), guardStore,
            journalFileAbsent = { !damagedFilePresent })

        fun receive(vararg names: String): RemoteSync.Response {
            val sync = RemoteSync(verifier, binding)
            val time = RemoteTime(1, 100)
            val exchange = requireNotNull(sync.begin(nonce, time))
            return engine.receive(sync, exchange, nonce, time, names.map { document(it) })
        }

        private fun engineFor(journal: RemoteJournal) = RemoteEngine(journal, schema, projection, ::mac)
    }

    private class MemoryGuardStore : RemoteJournalGuardStore {
        private var guard: JournalGuard? = null
        override fun read() = guard
        override fun write(guard: JournalGuard, createKey: Boolean) { this.guard = guard }
    }
}

class RemoteContractTest {
    private val f = RemoteFixtures
    private val replay = f.replay

    // The replays below are shared with the on-device RemoteOnArtTest (src/sharedTest).
    @Test fun allSignedDocumentVectorsAndReleaseKeyRefusals() = replay.signedDocuments()

    @Test fun malformedAuthenticatedInputIsRefusedAsOneDocument() = replay.malformedAuthenticatedInputIsOneRefusal()

    @Test fun releaseRejectsEveryFixtureKeyInEveryIncomingKeyRole() = replay.releaseRejectsEveryFixtureKeyInEveryIncomingKeyRole()

    @Test fun everyClosedShapeAndMalformedWireVector() = replay.documentShapes()

    @Test fun canonicalBytesAndAllGenerationHashes() = replay.hashes()

    @Test fun allSyncBatchesAndNonceEvents() = replay.syncBatchesAndNonces()

    @Test fun signaturePrecedesPayloadSchemaAndFleet() = replay.signaturePrecedesPayloadSchemaAndFleet()

    @Test fun everyVectorFileParsesWithWireJsonLikeOrgJson() =
        replay.everyVectorFileThroughWireJson(f.vectorFiles().map { it.removeSuffix(".json") }.toSet())

    /** The device suite replays some files and only parses the engine ones; every file is in one list. */
    @Test fun everyVectorFileHasADeviceReplayDecision() {
        assertEquals(f.vectorFiles().map { it.removeSuffix(".json") }.toSet(),
            RemoteVectors.REPLAYED_EVERYWHERE + RemoteVectors.REPLAYED_ON_JVM_ONLY)
        assertTrue((RemoteVectors.REPLAYED_EVERYWHERE intersect RemoteVectors.REPLAYED_ON_JVM_ONLY).isEmpty())
    }

    /** A vector file or section added to the contract fails here until a Kotlin test replays it. */
    @Test fun everyVectorFileAndSectionIsReplayedByTheKotlinTests() {
        val replayed = mapOf(
            "signed-documents" to setOf("notice", "keys", "documents"),
            "document-shapes" to setOf("payloads", "envelopes", "rawPayloads"),
            "hashes" to setOf("example", "canonicalJson", "baseline", "generations", "verifiedGeneration",
                "invalidOverrides", "exactBytes", "canonicalStrings"),
            "client-wire" to setOf("fixture", "signerSpki", "enrolment", "sync", "awaitingPolicy"),
            "sync" to setOf("fleetId", "deviceKey", "nonces", "nonceCases", "batches"),
            "journal" to setOf("cases", "readBackCases"),
            "dispatch" to setOf("initial", "cases"),
            "re-anchor" to setOf("signer", "envelope", "cases"),
            "recovery" to setOf("testCode", "boot", "elapsedMs", "callsMadeOnPolicyThread", "initial", "cases"),
            "refusals" to setOf("notice", "report", "cases"),
            "offline-admin" to setOf("notice", "binding", "policyKeySpki", "ephemeral", "challenge", "sharedSha256",
                "codes")
        )
        assertEquals(replayed.keys.map { "$it.json" }.toSet(), f.vectorFiles())
        for ((name, sections) in replayed) assertEquals(name, sections, f.vectors(name).keys)
    }

    /** The engine walks a response in protocol.json `sync.order`: recovery before the fleet policy (#206). */
    @Test fun syncProcessingOrderIsTheContractOrder() {
        val protocol = WireJson.parse(File(contractDirectory, "protocol.json").readBytes()).asObject()
        assertEquals(protocol.obj("sync").items("order"), RemoteSync.PROCESSING_ORDER.map { it.wire })
        assertEquals(DocumentType.entries.toSet(), RemoteSync.PROCESSING_ORDER.toSet())
    }

    /** The APK carries its own copy of the schema; it must be the reviewed contract, byte for byte. */
    @Test fun packagedSchemaIsTheReviewedContract() {
        assertTrue(f.contractSchema.readBytes().contentEquals(f.packagedSchema.readBytes()))
    }

    /** Nothing in the application can open the build gate: it is the build constant alone, with no test switch. */
    @Test fun productionCodeNeverOpensTheEnrolmentGate() {
        val shipped = listOf(f.mainSources, File(f.mainSources.parentFile.parentFile, "localBuild/java"))
        val mentions = shipped.flatMap { root -> root.walkTopDown().filter { it.isFile && it.readText().contains("openedByTest") }.toList() }
            .map { it.name }
        assertEquals(emptyList<String>(), mentions)
        val gate = File(f.mainSources, "com/example/lockdowndpc/policy/RemoteEnrolmentGate.java").readText()
        val body = Regex("""public static boolean permits\(\)\s*\{([^}]*)\}""").find(gate)?.groupValues?.get(1)
            ?.lines()?.map { it.trim() }?.filter { it.isNotEmpty() }
        assertEquals("permits() is the build constant alone", listOf("return BuildConfig.REMOTE_ENROLMENT_ENABLED;"), body)
        assertFalse(gate.contains("setAccessible") || gate.contains("getDeclaredField"))
        assertFalse("no field may override the build constant",
            Regex("""static\s+(final\s+)?(volatile\s+)?(boolean|Boolean)\s+\w+\s*[;=]""").containsMatchIn(gate))
    }

    /** Only tests may trust the published fixture keys: no production caller can switch the refusal off. */
    @Test fun productionCodeNeverAllowsFixtureKeys() {
        val mentions = f.mainSources.walkTopDown().filter { it.isFile && it.readText().contains("allowFixtureKeys") }
            .map { it.name }.toList()
        assertEquals(listOf("RemoteVerifier.kt"), mentions)
        val verifier = File(f.mainSources, "com/example/lockdowndpc/remote/RemoteVerifier.kt").readText()
        assertTrue(verifier.contains("private val allowFixtureKeys: Boolean = false"))
        assertEquals(13, RemoteVerifier.TEST_KEY_IDS.size)
        val readme = f.readme
        for (id in RemoteVerifier.TEST_KEY_IDS) assertTrue(id, readme.contains("`$id`"))
    }
}
