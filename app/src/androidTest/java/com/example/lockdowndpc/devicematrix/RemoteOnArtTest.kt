package com.example.lockdowndpc.devicematrix

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.lockdowndpc.policy.AndroidRemoteIdentity
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.remote.JournalState
import com.example.lockdowndpc.remote.RecoveryPinFile
import com.example.lockdowndpc.remote.RemoteClientWire
import com.example.lockdowndpc.remote.RemoteContractReplay
import com.example.lockdowndpc.remote.RemoteCrypto
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteHttps
import com.example.lockdowndpc.remote.RemoteJournal
import com.example.lockdowndpc.remote.RemoteJournalGuardFile
import com.example.lockdowndpc.remote.RemotePinnedTrustManager
import com.example.lockdowndpc.remote.RemoteSchema
import com.example.lockdowndpc.remote.RemoteSchemaSamples
import com.example.lockdowndpc.remote.RemoteVectors
import com.example.lockdowndpc.remote.ReplayDevice
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.remote.items
import com.example.lockdowndpc.remote.obj
import com.example.lockdowndpc.remote.text
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.crypto.SecretKey
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The remote-management path on a real Android runtime: ART, ICU regex,
 * Conscrypt, Android's org.json and AndroidKeyStore. The JVM unit tests run on
 * the desktop JVM under Robolectric, which is how #161 (Android's Pattern
 * refusing UNICODE_CHARACTER_CLASS) stayed hidden until a device ran it.
 *
 * The vector replay and schema samples are the same code the JVM tests run
 * (src/sharedTest), so a test that passes there and fails here is a runtime
 * difference. The vectors come from docs/remote-contract as test-APK assets.
 *
 * It runs in the debug app's process. The remote-test classes that have no
 * local stub (AndroidRemoteIdentity, RemoteHttps) are compiled into this test
 * APK from src/remoteTest (app/build.gradle.kts). The production Keystore MAC
 * functions of [RemotePolicyRuntime] are private and are reached by
 * reflection, so production code keeps its visibility.
 */
@RunWith(AndroidJUnit4::class)
class RemoteOnArtTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val created = mutableListOf<String>()

    @Before
    fun clearKeys() = deleteRuntimeKeys()

    @After
    fun cleanUp() {
        for (name in created) {
            context.deleteSharedPreferences(name)
            File(context.noBackupFilesDir, name).delete()
        }
        deleteRuntimeKeys()
    }

    // --- 1. Contract vectors ----------------------------------------------------------

    @Test fun packagedSchemaIsTheContractAndEveryVectorFileIsPlaced() {
        assertArrayEquals(testAsset("v1.schema.json"), appSchema())
        val files = requireNotNull(instrumentation.context.assets.list("vectors")).map { it.removeSuffix(".json") }.toSet()
        assertEquals(RemoteVectors.REPLAYED_EVERYWHERE + RemoteVectors.REPLAYED_ON_JVM_ONLY, files)
        replay.everyVectorFileThroughWireJson(files)
    }

    @Test fun signedDocuments() = replay.signedDocuments()

    @Test fun malformedAuthenticatedInput() = replay.malformedAuthenticatedInputIsOneRefusal()

    @Test fun releaseRejectsFixtureKeysInEveryRole() = replay.releaseRejectsEveryFixtureKeyInEveryIncomingKeyRole()

    @Test fun documentShapes() = replay.documentShapes()

    @Test fun hashes() = replay.hashes()

    @Test fun signaturePrecedesPayloadSchemaAndFleet() = replay.signaturePrecedesPayloadSchemaAndFleet()

    @Test fun clientWire() {
        replay.clientWireTranscripts()
        replay.clientWireAwaitingPolicy()
    }

    @Test fun reanchorVectors() = replay.reanchorVectors()

    /** Sync batches through SharedPreferences, guard and pin files sealed with the production Keystore MACs. */
    @Test fun syncBatchesThroughAKeystoreGuardedJournal() = replay.syncBatchesAndNonces()

    // --- 2 and 3. Schema patterns and local policy documents --------------------------

    @Test fun everySchemaPatternCompilesWithTheProductionCompiler() = RemoteSchemaSamples.compileEveryPattern(appSchema())

    @Test fun namedPatternDefinitionsValidate() = RemoteSchemaSamples.namedDefinitionsValidate(RemoteSchema(appSchema()))

    @Test fun localPoliciesAgainstTheSchema() = RemoteSchemaSamples.localPoliciesAgainstSchema(RemoteSchema(appSchema()))

    @Test fun localPoliciesThroughLocalPolicyDocumentCheck() = RemoteSchemaSamples.localPoliciesThroughCheck(context)

    // --- 4. AndroidKeyStore ------------------------------------------------------------

    @Test fun runtimeHmacKeysAreCreatedOnlyOnRequestAndStayInTheKeystore() {
        val data = "dg-art".toByteArray()
        for ((function, alias) in RUNTIME_MACS) {
            val mac = runtimeMac(function)
            assertThrows(function, IllegalStateException::class.java) { mac(data, false) }
            assertFalse(function, keystore().containsAlias(alias))
            val tag = mac(data, true)
            assertEquals(function, 32, tag.size)
            assertArrayEquals(function, tag, mac(data, false))
            assertFalse(function, tag.contentEquals(mac("other".toByteArray(), false)))
            val key = keystore().getKey(alias, null)
            assertTrue(function, key is SecretKey)
            assertNull("$function: Keystore key material must not be exportable", (key as SecretKey).encoded)
        }
    }

    /** Production generation of the attestation key, the transcript signature and the facts. */
    @Test fun enrolmentIdentityGeneratesAnAttestedKeyAndSignsTheTranscript() {
        requireOwnerOnNewerApis()
        val identity = AndroidRemoteIdentity(context)
        val challenge = RemoteCrypto.encode(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val ticket = vectors.vectors("client-wire").obj("enrolment").text("ticket")
        try {
            val pending = identity.prepare(challenge, ticket, ORGANIZATION_ROOT)
            assertEquals(challenge, pending.challenge)
            val finish = WireJson.parse(requireNotNull(pending.finish).toByteArray()).asObject()
            assertEquals(ticket, finish.text("ticket"))
            val chain = finish.items("attestationChain").map { certificate(it as String) }
            assertTrue(chain.isNotEmpty())
            val leaf = chain.first()
            assertEquals(RemoteCrypto.encode(RemoteCrypto.sha256(leaf.publicKey.encoded)), pending.deviceId)
            assertNotNull("leaf carries the key attestation extension", leaf.getExtensionValue(KEY_ATTESTATION_OID))
            val facts = finish.obj("facts")
            assertEquals(Build.VERSION.SDK_INT.toLong(), facts["sdk"])
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) assertTrue(facts.containsKey("enrollmentSpecificId"))
            val transcript = RemoteClientWire.enrolTranscript(challenge, ticket,
                finish.items("attestationChain").map { it as String }, facts)
            val publicKey = RemoteCrypto.publicKey(RemoteCrypto.encode(leaf.publicKey.encoded))
            assertTrue(RemoteCrypto.verifies(publicKey, transcript, RemoteCrypto.decode(finish.text("transcriptSignature"))))
            // A second prepare reuses the stored key.
            assertEquals(pending.deviceId, identity.prepare(challenge, ticket, ORGANIZATION_ROOT).deviceId)

            // 5. The pinned trust manager on Conscrypt: an attestation chain is not a server chain
            // the platform trusts, so it is refused before any pin is compared, even a matching one.
            val pin = RemoteCrypto.encode(RemoteCrypto.sha256(leaf.publicKey.encoded))
            val pinned = RemotePinnedTrustManager(platformTrustManager(), "sync.example.org", listOf(pin))
            assertThrows(CertificateException::class.java) {
                pinned.checkServerTrusted(chain.toTypedArray(), "ECDHE_ECDSA")
            }
            // A pinned client builds its TLS context without the network.
            RemoteHttps("https://sync.example.org", listOf(pin))
        } finally {
            identity.forgetExpired(challenge)
        }
        assertFalse(keystore().containsAlias("dg-remote-$challenge"))
    }

    // --- Device plumbing ---------------------------------------------------------------

    private val replay = RemoteContractReplay(vectors) { DeviceJournal(it) }

    /** A journal on this device's storage, sealed like RemotePolicyRuntime.openJournal seals it. */
    private inner class DeviceJournal(initial: JournalState) : ReplayDevice {
        private val name = "remote-on-art-${created.size}"
        private val marker = "$name-marker"
        private val guard = "$name-guard"
        private val pin = "$name-pin"
        override var engine: RemoteEngine
            private set

        init {
            created += listOf(name, marker, guard, pin)
            val journal = open()
            assertTrue(journal.save(initial))
            engine = engineFor(journal)
        }

        override fun restart() {
            engine = engineFor(open())
        }

        private fun open() = RemoteJournal(
            context.getSharedPreferences(name, Context.MODE_PRIVATE),
            context.getSharedPreferences(marker, Context.MODE_PRIVATE),
            RemoteJournalGuardFile(File(context.noBackupFilesDir, guard), runtimeMac("keystoreGuardMac")),
            journalFileAbsent = { absent(name) },
            markerFileAbsent = { absent(marker) },
            recoveryPinFile = RecoveryPinFile(File(context.noBackupFilesDir, pin), runtimeMac("keystorePinMac")),
        )

        private fun engineFor(journal: RemoteJournal) =
            RemoteEngine(journal, vectors.schema, vectors.noProjection, runtimeMac("recoveryMac"))

        private fun absent(prefs: String): Boolean {
            val base = File(context.dataDir, "shared_prefs/$prefs.xml")
            return !base.exists() && !File(base.path + ".bak").exists()
        }
    }

    private fun runtimeMac(function: String): (ByteArray, Boolean) -> ByteArray {
        val method = RemotePolicyRuntime::class.java
            .getDeclaredMethod(function, ByteArray::class.java, java.lang.Boolean.TYPE)
            .apply { isAccessible = true }
        return { data, create ->
            try {
                method.invoke(RemotePolicyRuntime, data, create) as ByteArray
            } catch (failure: InvocationTargetException) {
                throw failure.targetException
            }
        }
    }

    private fun requireOwnerOnNewerApis() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val owner = dpm != null && dpm.isDeviceOwnerApp(context.packageName)
        val message = "API 31+ enrolment sets the organization ID, which needs device owner"
        if (InstrumentationRegistry.getArguments().getString("requireDeviceOwner") == "true") {
            assertTrue(message, owner)
        } else {
            assumeTrue(message, owner)
        }
    }

    private fun deleteRuntimeKeys() {
        val store = keystore()
        for (alias in RUNTIME_MACS.values) if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun platformTrustManager(): X509TrustManager =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).run {
            init(null as KeyStore?)
            trustManagers.filterIsInstance<X509TrustManager>().single()
        }

    private fun certificate(encoded: String) = CertificateFactory.getInstance("X.509")
        .generateCertificate(RemoteCrypto.decode(encoded).inputStream()) as X509Certificate

    private fun appSchema() = context.assets.open("v1.schema.json").use { it.readBytes() }

    private fun testAsset(path: String) = instrumentation.context.assets.open(path).use { it.readBytes() }

    private companion object {
        /** The private RemotePolicyRuntime functions and the Keystore aliases they own. */
        val RUNTIME_MACS = mapOf(
            "recoveryMac" to "remote_recovery_hmac",
            "keystoreGuardMac" to "remote_journal_guard_hmac",
            "keystorePinMac" to "remote_reanchor_pin_hmac",
        )
        const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

        /** Fixed: Android lets a device owner set the organization ID only once. */
        val ORGANIZATION_ROOT: String = RemoteCrypto.encode(ByteArray(32) { 0x44 })

        val vectors: RemoteVectors by lazy {
            val assets = InstrumentationRegistry.getInstrumentation().context.assets
            RemoteVectors(
                { name -> assets.open("vectors/$name.json").use { it.readBytes().toString(Charsets.UTF_8) } },
                InstrumentationRegistry.getInstrumentation().targetContext.assets.open("v1.schema.json").use { it.readBytes() },
            )
        }
    }
}
