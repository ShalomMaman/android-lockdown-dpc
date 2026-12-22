package com.example.lockdowndpc.policy

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ResolveInfo
import android.provider.Settings
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskController
import com.example.lockdowndpc.kiosk.KioskHostActivity
import com.example.lockdowndpc.kiosk.KioskMode
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState
import com.example.lockdowndpc.remote.DocumentType
import com.example.lockdowndpc.remote.JournalState
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.Refused
import com.example.lockdowndpc.remote.RemoteClientWire
import com.example.lockdowndpc.remote.RemoteCrypto
import com.example.lockdowndpc.remote.RecoveryVerifier
import com.example.lockdowndpc.remote.RemoteDocument
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteFailure
import com.example.lockdowndpc.remote.RemoteOverride
import com.example.lockdowndpc.remote.RemoteRefusalStore
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.remote.items
import com.example.lockdowndpc.remote.obj
import com.example.lockdowndpc.remote.text
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.Robolectric
import org.robolectric.Shadows

/** What the remote pass refuses to take on trust: kiosk state, languages, hidden packages and a damaged journal. */
class RemoteProjectionRulesTest : RemotePassFixture() {

    @After fun restoreGuardMac() {
        RemotePolicyRuntime.setGuardMacForTests(null)
        RemotePolicyRuntime.setPinMacForTests(null)
        RemotePolicyRuntime.setRecoveryMacForTests(null)
    }

    /** The two-site school kiosk, as a signed fleet policy carries it. */
    private val school: JsonObject = mapOf(
        "mode" to "MULTI_SITE",
        "sites" to listOf(
            mapOf("label" to mapOf("he" to "TEST ONLY he", "en" to "TEST ONLY en"), "url" to "https://maakav-lemida.com/"),
            mapOf("label" to "TEST ONLY", "url" to "https://kiosk.example.org/")),
        "statusBar" to false,
    )

    /** What the kiosk HOME preference makes the platform resolve; Robolectric does not apply it. */
    private fun hostResolvesHome() {
        val info = ResolveInfo()
        info.activityInfo = ActivityInfo().apply {
            packageName = context.packageName
            name = KioskHostActivity::class.java.name
        }
        Shadows.shadowOf(context.packageManager).addResolveInfoForIntent(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), info)
    }

    private fun overrides(vararg values: RemoteOverride) =
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = values.toSet())))

    /**
     * Blocker 10: a signed fleet policy carries the kiosk. The pass stores it with the
     * console's rules, enters lock task, reads it back, brings the host forward and
     * raises the student kiosk floor.
     */
    @Test fun fleetKioskIsProjectedEnteredAndReadBack() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school,
            "systemControls" to mapOf("factory_reset" to false, "safe_boot" to false))))
        assertVerified()
        val settings = KioskConfigStore.read(context)
        assertEquals(KioskState.ACTIVE, settings.state())
        assertEquals(KioskMode.MULTI_SITE, settings.config().mode())
        assertEquals(listOf("https://maakav-lemida.com/", "https://kiosk.example.org/"),
            settings.config().sites().map { it.url() })
        val presentation = KioskConfigStore.readPresentation(context)
        assertEquals(mapOf("en" to "TEST ONLY en", "he" to "TEST ONLY he"), presentation.tile(0).labels())
        assertEquals(false, presentation.statusBar())
        assertEquals(listOf(context.packageName), dpm.getLockTaskPackages(admin).toList())
        assertEquals(emptyList<String>(), KioskController.readBackForStatus(context))
        // The student kiosk floor holds factory reset and Safe Boot although the policy leaves them open.
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.FACTORY_RESET))
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.SAFE_BOOT))
        assertEquals(KioskHostActivity::class.java.name,
            Shadows.shadowOf(context as Application).nextStartedActivity?.component?.className)

        // A policy that only arms the kiosk stores it without entering lock task.
        replace(policy(extra = mapOf("kiosk" to school + ("locked" to false))))
        assertVerified()
        assertEquals(KioskState.ARMED, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
    }

    /**
     * #150 app tiles in a fleet kiosk: projected next to the site tiles. A tile app
     * removed after the commit is stored as is (the host reports it), like a
     * single-app target, instead of the committed policy being refused every pass.
     */
    @Test fun fleetKioskKeepsItsAppTilesAndATileAppRemovedLater() {
        hostResolvesHome()
        installLaunchable(READER)
        val tiles = school + ("apps" to listOf(mapOf("label" to "TEST ONLY app", "package" to READER)))
        commit(policy(allowed = listOf(READER), extra = mapOf("kiosk" to tiles)))
        assertVerified()
        assertEquals(listOf(READER), KioskConfigStore.read(context).config().apps().map { it.packageName() })

        Shadows.shadowOf(context.packageManager).removePackage(READER)
        val pass = pass()
        assertFalse("${pass.failure}", pass.failure.toString().contains("doc-field-invalid"))
        assertEquals(listOf(READER), KioskConfigStore.read(context).config().apps().map { it.packageName() })
    }

    private fun installLaunchable(name: String) {
        install(name)
        val packages = Shadows.shadowOf(context.packageManager)
        val info = context.packageManager.getPackageInfo(name, 0)
        info.applicationInfo!!.flags = info.applicationInfo!!.flags or android.content.pm.ApplicationInfo.FLAG_INSTALLED
        packages.installPackage(info)
        val main = android.content.ComponentName(name, "$name.Main")
        packages.addActivityIfNotPresent(main)
        packages.addIntentFilterForActivity(main, android.content.IntentFilter(Intent.ACTION_MAIN)
            .apply { addCategory(Intent.CATEGORY_LAUNCHER) })
    }

    /**
     * The kiosk administrator gesture opens the recovery entry, and its kiosk-off
     * override leaves the kiosk while every other field keeps the committed value.
     * Only a newer fleet policy commit clears the override (contract vectors); here
     * the cleared journal brings the kiosk back.
     */
    @Test fun kioskOffOverrideLeavesTheKioskUntilTheOverrideIsCleared() {
        hostResolvesHome()
        commit(policy(allowed = listOf(READER), extra = mapOf("kiosk" to school)))
        install(READER)
        assertVerified()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))

        overrides(RemoteOverride.KIOSK_OFF)
        assertVerified()
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertEquals(emptyList<String>(), KioskController.readBackForStatus(context))
        assertEquals(setOf(READER), AllowedAppsStore.getAllowedPackages(context) intersect setOf(READER))
        assertEquals(VPN, dpm.getAlwaysOnVpnPackage(admin))

        overrides()
        assertVerified()
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
    }

    /** kiosk-off is the local way out, so it releases lock task even while the network cannot be verified. */
    @Test fun kioskOffReleasesLockTaskWhileTheFilterIsUnverified() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        // A filter change the device refuses, with kiosk-off chosen on top of it.
        install(OTHER_VPN)
        device.refuseVpn = true
        assertTrue(harness.journal.save(harness.engine.state.copy(
            policy = committed(policy(filter = filter(OTHER_VPN), extra = mapOf("kiosk" to school))),
            overrides = setOf(RemoteOverride.KIOSK_OFF))))
        assertFalse(pass().verified)
        assertTrue(errors().toString(), errors().any { it.startsWith("home-filter:") })
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        device.refuseVpn = false
        assertVerified()
    }

    /**
     * #177: the kiosk sheet and the device levels are local-only. A fleet policy
     * carrying any of them is refused by the schema and by the projection, and a
     * remote pass keeps what the tablet already has.
     */
    @Test fun fleetPolicyCarryingLocalOnlyKioskFieldsIsRefused() {
        val schema = com.example.lockdowndpc.remote.RemoteSchema(File("src/main/assets/v1.schema.json").readBytes())
        for ((field, value) in listOf("adminControls" to false, "brightness" to 10L, "volume" to 0L)) {
            val carrying = policy(extra = mapOf("kiosk" to school + (field to value)))
            // The policy body on its own reports paths from its root; the projection names the
            // field as the signed document does, under /policy.
            val bodyPath = RemoteFailure("doc-field-unknown", "/kiosk/$field")
            val expected = RemoteFailure("doc-field-unknown", "/policy/kiosk/$field")
            assertEquals(field, bodyPath, try {
                schema.requireValid("policy", carrying)
                null
            } catch (refused: Refused) {
                refused.failure
            })
            assertEquals(field, expected, try {
                projection.validate(carrying)
                null
            } catch (refused: Refused) {
                refused.failure
            })
            assertEquals(field, bodyPath, f.harness(JournalState(), projection).engine.commitBaseline(carrying))
        }
        // The local document still takes them.
        schema.requireValid("localPolicy", mapOf("schemaVersion" to 1L, "kiosk" to school + mapOf(
            "adminControls" to false, "brightness" to "auto", "volume" to 30L)))
    }

    @Test fun remotePassKeepsTheLocalKioskControls() {
        hostResolvesHome()
        val local = com.example.lockdowndpc.kiosk.KioskPresentation.Controls(false, 40, 25)
        assertTrue(com.example.lockdowndpc.kiosk.KioskConfigStoreAccess.write(context,
            KioskConfigStore.readPresentation(context).withControls(local)))
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        assertEquals(local, KioskConfigStore.readPresentation(context).controls())
    }

    /** kiosk.wifiAccess is not local-only: a fleet policy carries it, and only its two values. */
    @Test fun fleetPolicyMayCarryWifiAccess() {
        val schema = com.example.lockdowndpc.remote.RemoteSchema(File("src/main/assets/v1.schema.json").readBytes())
        for (value in listOf("approved", "open")) {
            val carrying = policy(extra = mapOf("kiosk" to school + ("wifiAccess" to value)))
            schema.requireValid("policy", carrying)
            projection.validate(carrying)
        }
        val unknown = policy(extra = mapOf("kiosk" to school + ("wifiAccess" to "any")))
        assertEquals(RemoteFailure("doc-field-invalid", "/policy/kiosk/wifiAccess"), try {
            projection.validate(unknown)
            null
        } catch (refused: Refused) {
            refused.failure
        })
        assertFalse("wifiAccess" in RemotePolicyProjection.LOCAL_ONLY_KIOSK_FIELDS)
    }

    @Test fun remotePassStoresTheFleetWifiAccessAndKeepsTheLocalControls() {
        hostResolvesHome()
        val local = com.example.lockdowndpc.kiosk.KioskPresentation.Controls(false, 40, 25)
        assertTrue(com.example.lockdowndpc.kiosk.KioskConfigStoreAccess.write(context,
            KioskConfigStore.readPresentation(context).withControls(local)))
        commit(policy(extra = mapOf("kiosk" to school + ("wifiAccess" to "open"))))
        assertVerified()
        val stored = KioskConfigStore.readPresentation(context)
        assertTrue(stored.openWifi())
        assertEquals(local, stored.controls())
    }

    /** P1-1: kiosk-off needs a verifier, so a kiosk policy is refused before commit while none is held. */
    @Test fun kioskPolicyNeedsARecoveryVerifier() {
        val kioskPolicy = policy(extra = mapOf("kiosk" to school))
        val bare = f.harness(JournalState(), projection)
        assertEquals(RemoteEngine.KIOSK_NEEDS_RECOVERY, bare.engine.commitBaseline(kioskPolicy))
        assertNull(bare.engine.state.policy)
        // A kiosk-free policy needs no verifier.
        assertNull(f.harness(JournalState(), projection).engine.commitBaseline(policy()))
        val doc = f.doc("recovery-2")
        val salt = doc.text("salt")
        val held = RecoveryVerifier(salt,
            RemoteCrypto.encode(f.mac(RemoteCrypto.decode(salt) + RemoteCrypto.decode(doc.text("verifier")))))
        val ready = f.harness(JournalState(recovery = held), projection)
        assertNull(ready.engine.commitBaseline(kioskPolicy))
        assertTrue(ready.engine.kioskRecoveryAvailable)
    }

    /** P1-2: where kiosk-off cannot run, a remote kiosk is neither entered nor restored at boot; it is released. */
    @Test fun unrecoverableRemoteKioskIsReleased() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))

        RemotePolicyRuntime.setKioskRecoveryForTests { false }
        assertFalse(pass().verified)
        assertTrue(errors().toString(), KioskController.REMOTE_RECOVERY_UNAVAILABLE in errors())
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        val restored = onPolicyThread { KioskController.restoreAfterBoot(context) }
        assertFalse(restored.allowed())
        assertEquals(KioskController.REMOTE_RECOVERY_UNAVAILABLE, restored.reason())
        assertFalse(dpm.isLockTaskPermitted(context.packageName))

        RemotePolicyRuntime.setKioskRecoveryForTests { true }
        assertVerified()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
    }

    /**
     * A restore off the policy thread (the kiosk host's onCreate on the main thread)
     * never waits for the policy thread while holding the KioskController monitor,
     * which a queued policy-thread restore also takes. It uses only a cached answer.
     */
    @Test fun restoreOffThePolicyThreadNeverWaitsForIt() {
        hostResolvesHome()
        val askedOnPolicyThread = mutableListOf<Boolean>()
        RemotePolicyRuntime.setKioskRecoveryForTests {
            askedOnPolicyThread += PolicyReconciliationCoordinator.isPolicyThread()
            true
        }
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
            .putString("kiosk_state", "ACTIVE").putString("kiosk_mode", "SINGLE_SITE")
            .putString("kiosk_site_url", "https://example.com/").commit())

        KioskController::class.java.getDeclaredField("bootRestoreAttempted").apply { isAccessible = true }.set(null, false)
        // Nothing cached yet: denied, and the runtime was not asked from this thread.
        val offThread = KioskController.restoreAfterBootOnce(context)
        assertFalse(offThread.allowed())
        assertEquals(KioskController.REMOTE_RECOVERY_UNAVAILABLE, offThread.reason())
        assertEquals(emptyList<Boolean>(), askedOnPolicyThread)

        // The queued policy-thread restore asks, and is not blocked by the earlier attempt.
        assertTrue(onPolicyThread { KioskController.restoreAfterBootOnce(context) }.allowed())
        assertEquals(listOf(true), askedOnPolicyThread)
        // With a cached yes, an off-thread restore proceeds without asking again.
        assertTrue(KioskController.restoreAfterBoot(context).allowed())
        assertEquals(listOf(true), askedOnPolicyThread)
    }

    /** P2-2: a committed single-app target that is removed later is stored and reported, not refused. */
    @Test fun removedSingleAppTargetIsReportedNotRefused() {
        hostResolvesHome()
        install(READER)
        val singleApp = policy(allowed = listOf(READER),
            extra = mapOf("kiosk" to mapOf("mode" to "SINGLE_APP", "targetPackage" to READER)))
        commit(singleApp)
        pass()
        Shadows.shadowOf(context.packageManager).deletePackage(READER)
        // The commit-time check refuses a new policy naming it...
        assertEquals(RemoteFailure("doc-field-invalid", "/policy/kiosk"), try {
            projection.validate(singleApp)
            null
        } catch (refused: Refused) {
            refused.failure
        })
        // ...but the committed one is still projected; the read-back reports the bad target.
        val result = pass()
        assertNull(result.failure)
        assertFalse(result.verified)
        assertEquals(READER, KioskConfigStore.readConfig(context).targetPackage())
        assertTrue(errors().toString(), errors().any { it.startsWith("kiosk-readback:config-invalid") })
    }

    /** A remote kiosk is restored at boot like a local one, and the host takes lock task again. */
    @Test fun remoteKioskIsRestoredAtBoot() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        // What the boot receiver queues on the policy thread.
        val restored = onPolicyThread { KioskController.restoreAfterBoot(context) }
        assertTrue(restored.reason(), restored.allowed())
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        Robolectric.buildActivity(KioskHostActivity::class.java).setup().use { host ->
            assertFalse(host.get().isFinishing)
        }
    }

    /** A value outside what this build knows is refused. It is never read as the default. */
    @Test fun unknownLanguageOrKioskModeIsRefusedNotDefaulted() {
        val android13 = RemotePolicyProjection(context, sdk = 33)
        fun refusal(extra: Map<String, Any?>): RemoteFailure? = try {
            android13.validate(policy(extra = extra))
            null
        } catch (refused: Refused) {
            refused.failure
        }
        assertEquals(RemoteFailure("doc-field-invalid", "/policy/locale"), refusal(mapOf("locale" to "fr")))
        assertEquals(RemoteFailure("doc-field-invalid", "/policy/kiosk/mode"),
            refusal(mapOf("kiosk" to mapOf("mode" to "MULTI_APP"))))
        assertNull(refusal(mapOf("locale" to "iw", "kiosk" to mapOf("mode" to "OFF"))))
        assertNull(refusal(mapOf("kiosk" to school)))
    }

    /**
     * Before Android 13 only AppCompat holds the language, and it can only repeat
     * what it was asked. A policy with a language is refused there, so it can
     * never hold a device on an unverifiable generation.
     */
    @Test fun languageIsRefusedBeforeAndroid13AndAPolicyWithoutOneVerifies() {
        val fresh = f.harness(JournalState(), projection)
        for (language in listOf("en", "he", "iw")) {
            assertEquals(RemoteFailure(RemotePolicyProjection.LOCALE_UNSUPPORTED, "/policy/locale"),
                fresh.engine.commitBaseline(policy(extra = mapOf("locale" to language))))
        }
        assertNull(fresh.engine.state.policy)
        assertNull(f.harness(JournalState(), RemotePolicyProjection(context, sdk = 33)).engine
            .commitBaseline(policy(extra = mapOf("locale" to "iw"))))

        // A journal that already holds such a policy does not project it, and the next policy verifies.
        commit(policy(extra = mapOf("locale" to "en")))
        assertEquals(RemoteFailure(RemotePolicyProjection.LOCALE_UNSUPPORTED, "/policy/locale"), pass().failure)
        assertNull(projection.lastResult)
        replace(policy())
        assertVerified()
        assertEquals(setOf("choice"),
            context.getSharedPreferences("remote_policy_locale", Context.MODE_PRIVATE).all.keys)
    }

    @Test fun signedLocalePolicyIsRefusedBeforeCommitAndReportedToTheConsole() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        assertTrue(Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 9))
        val root = newKeyPair()
        val signer = newKeyPair()
        val rootSpki = RemoteCrypto.encode(root.public.encoded)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, RemoteCrypto.keyId(rootSpki), rootSpki))

        fun submit(type: DocumentType, document: JsonObject, key: KeyPair): RemoteFailure? {
            val exchange = requireNotNull(RemotePolicyRuntime.beginExchange(context))
            val signed = RemoteDocument(type, signedEnvelope(document, key))
            return RemotePolicyRuntime.receive(context, exchange, exchange.nonce, listOf(signed))
                .decisions.single().failure
        }

        val keySet = (f.doc("keyset-2-current-root") - "successorRoot") + mapOf(
            "fleetPolicyKeys" to listOf(RemoteCrypto.encode(signer.public.encoded)),
            "serverKey" to newRoot())
        assertNull(submit(DocumentType.KEY_SET, keySet, root))
        val prefs = context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS, Context.MODE_PRIVATE)
        val before = prefs.getString("state", null)
        val document = f.doc("policy-6") + ("deviceIds" to listOf(binding.deviceId))
        val sync = "sync" to mapOf("pullMinutes" to 120L)
        val unsupported = document + ("policy" to policy(filter = null, extra = mapOf("locale" to "he", sync)))
        val code = RemotePolicyProjection.LOCALE_UNSUPPORTED
        assertEquals(RemoteFailure(code, "/policy/locale"), submit(DocumentType.POLICY, unsupported, signer))
        assertEquals(before, prefs.getString("state", null))
        assertEquals(code, RemotePolicyRuntime.policyRefusals.value)
        assertNull(RemotePolicyRuntime.committedPullMinutes(context))

        assertNull(submit(DocumentType.POLICY, document + ("policy" to policy(filter = null, extra = mapOf(sync))), signer))
        assertEquals(120L, RemotePolicyRuntime.committedPullMinutes(context))
        assertNull(RemotePolicyRuntime.policyRefusals.value)
    }

    /**
     * #206: a refusal stays in every report until a document of its type commits, and a
     * kiosk policy delivered with the device's first recovery verifier commits in that sync.
     */
    @Test fun kioskRefusalIsKeptUntilThePolicyCommitsWithItsFirstVerifier() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        RemotePolicyRuntime.setRecoveryMacForTests(f::mac)
        assertTrue(Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 9))
        val root = newKeyPair()
        val signer = newKeyPair()
        val rootSpki = RemoteCrypto.encode(root.public.encoded)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, RemoteCrypto.keyId(rootSpki), rootSpki))

        fun submit(vararg documents: Pair<DocumentType, JsonObject>): List<RemoteFailure?> {
            val exchange = requireNotNull(RemotePolicyRuntime.beginExchange(context))
            val signed = documents.map { (type, body) ->
                RemoteDocument(type, signedEnvelope(body, if (type == DocumentType.KEY_SET) root else signer))
            }
            return RemotePolicyRuntime.receive(context, exchange, exchange.nonce, signed).decisions
                .sortedBy { it.index }.map { it.failure }
        }
        fun report(): JsonObject {
            val request = requireNotNull(RemotePolicyRuntime.prepareSync(context))
            RemotePolicyRuntime.discardExchange(context, request.exchange)
            return WireJson.parse(request.body).asObject().obj("report")
        }

        val keySet = (f.doc("keyset-2-current-root") - "successorRoot") + mapOf(
            "fleetPolicyKeys" to listOf(RemoteCrypto.encode(signer.public.encoded)),
            "serverKey" to newRoot())
        assertEquals(listOf<RemoteFailure?>(null), submit(DocumentType.KEY_SET to keySet))
        val listed = "deviceIds" to listOf(binding.deviceId)
        assertEquals(listOf<RemoteFailure?>(null),
            submit(DocumentType.POLICY to f.doc("policy-5") + listed + ("policy" to policy(filter = null))))

        val kiosk = f.doc("policy-6") + listed + ("policy" to policy(filter = null, extra = mapOf("kiosk" to school)))
        assertEquals(listOf<RemoteFailure?>(RemoteEngine.KIOSK_NEEDS_RECOVERY), submit(DocumentType.POLICY to kiosk))
        val refused = report()
        val kept = refused.items("lastRefusals").single().asObject()
        assertEquals(mapOf("type" to "fleet-policy", "code" to RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE, "version" to 6L),
            kept - "at")
        assertEquals(listOf(RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE), refused["syncErrors"])

        // A response without the policy, and a process restart, keep the refusal in the report.
        assertEquals(emptyList<RemoteFailure?>(), submit())
        RemotePolicyRuntime.closeForTests()
        val later = report()
        assertEquals(listOf(kept), later["lastRefusals"])
        assertEquals(listOf(RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE), later["syncErrors"])

        // The policy listed before its verifier in one response: recovery is processed first, both commit.
        val verifier = f.doc("recovery-2") + ("deviceId" to binding.deviceId)
        assertEquals(listOf<RemoteFailure?>(null, null),
            submit(DocumentType.POLICY to kiosk, DocumentType.RECOVERY to verifier))
        assertNull(RemotePolicyRuntime.policyRefusals.value)
        assertEquals(emptyMap<DocumentType, Any>(), RemoteRefusalStore(
            context.getSharedPreferences(RemoteRefusalStore.PREFS, Context.MODE_PRIVATE)).read())
    }

    /** A system package the fleet accepted by signer and version can be hidden, verified again and shown again. */
    @Test fun hiddenSystemPackageKeepsItsAcceptedIdentity() {
        install(GALLERY, system = true, versionCode = 1234)
        val selection = mapOf("systemSelection" to listOf(mapOf(
            "package" to GALLERY, "signerSha256" to SIGNER_DIGEST, "versionCode" to 1234L)))
        fun apps(allowed: List<String>) = mapOf("apps" to
            (mapOf("mode" to "ALLOW_SELECTED", "allowed" to allowed) + selection))

        commit(policy(extra = apps(emptyList())))
        assertVerified()
        assertTrue(hidden(GALLERY))
        // The next pass reads the signer and version of the package it hid itself.
        assertVerified()
        assertTrue(hidden(GALLERY))

        replace(policy(extra = apps(listOf(GALLERY))))
        assertVerified()
        assertFalse(hidden(GALLERY))
    }

    /** The journal of an enrolled device reads back empty: no pass, no store write, and the device stays as it was. */
    @Test fun damagedJournalStopsEveryPassAndChangesNothingOnTheDevice() {
        install(READER)
        assertTrue(dpm.setApplicationHidden(admin, READER, true))
        commit(policy(allowed = listOf(READER)))
        harness.damageJournal(null)

        val pass = pass()

        assertEquals(RemoteFailure("journal-lost"), pass.failure)
        assertNull(projection.lastResult)
        assertTrue(hidden(READER))
        assertNull(dpm.getAlwaysOnVpnPackage(admin))
        assertTrue(AllowedAppsStore.getAllowedPackages(context).none { it == READER })
    }

    /** The same through the runtime entry points, with the real files: each one answers `journal-lost`. */
    @Test fun runtimeNamesALostJournalAndRefusesBindingPassesAndRecovery() {
        install(READER)
        assertTrue(dpm.setApplicationHidden(admin, READER, true))
        // A journal was stored once. Its file is now empty.
        assertTrue(context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_MARKER_PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean("journal_created", true).commit())

        assertEquals(RemoteFailure("journal-lost"), RemotePolicyRuntime.journalFailure(context))
        val result = onPolicyThread { RemotePolicyRuntime.reconcile(context) }
        assertEquals(listOf("journal-lost"), result.errors())
        assertFalse(result.applied())
        val root = f.keys.getValue("root") as Map<*, *>
        assertEquals("journal-lost", RemotePolicyRuntime.bindFleet(
            context, f.binding, root["keyId"] as String, root["spki"] as String)?.code)
        assertEquals("journal-lost", RemotePolicyRuntime.recover(
            context, setOf(RemoteOverride.NETWORK_OFF), "2222 2222 2222 2222 2222").failure?.code)
        assertEquals("journal-lost", RemotePolicyRuntime.dispatch(context, 1)?.code)
        assertTrue(hidden(READER))
        assertTrue(context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS, Context.MODE_PRIVATE).all.isEmpty())

        // A device that never stored a journal is not lost. Before the baseline it stays contained.
        RemotePolicyRuntime.closeForTests()
        assertTrue(context.deleteSharedPreferences(RemotePolicyRuntime.JOURNAL_MARKER_PREFS))
        assertNull(RemotePolicyRuntime.journalFailure(context))
        assertFalse("journal-lost" in onPolicyThread { RemotePolicyRuntime.reconcile(context) }.errors())
    }

    @Test fun malformedMarkerFileDoesNotLookLikeFreshEnrolment() {
        val marker = File(context.dataDir, "shared_prefs/${RemotePolicyRuntime.JOURNAL_MARKER_PREFS}.xml")
        marker.parentFile?.mkdirs()
        marker.writeText("<map>")

        val root = f.keys.getValue("root") as Map<*, *>
        assertEquals("journal-lost", RemotePolicyRuntime.journalFailure(context)?.code)
        assertEquals("journal-lost", RemotePolicyRuntime.bindFleet(
            context, f.binding, root["keyId"] as String, root["spki"] as String)?.code)
    }

    @Test fun committedRemoteModeWithNoJournalOrGuardRefusesBinding() {
        assertTrue(context.getSharedPreferences(ManagementModeStore.MODE_PREFS, Context.MODE_PRIVATE)
            .edit().putString(ManagementModeStore.MODE_KEY, ManagementMode.REMOTE.name).commit())

        val root = f.keys.getValue("root") as Map<*, *>
        assertEquals("journal-lost", RemotePolicyRuntime.journalFailure(context)?.code)
        assertEquals("journal-lost", RemotePolicyRuntime.bindFleet(
            context, f.binding, root["keyId"] as String, root["spki"] as String)?.code)
    }

    @Test fun runtimeWritesTheGuardAndSurfacesCorruptionBeforeAndAfterReopening() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        val spki = newRoot()
        val pinnedId = RemoteCrypto.keyId(spki)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, pinnedId, spki))
        assertNull(RemotePolicyRuntime.journalFailure(context))

        val file = File(context.noBackupFilesDir, RemotePolicyRuntime.JOURNAL_GUARD_FILE)
        assertTrue(file.isFile)
        file.writeText("corrupt")
        for (reopened in listOf(false, true)) {
            if (reopened) RemotePolicyRuntime.closeForTests()
            assertEquals("journal-guard-unreadable", RemotePolicyRuntime.journalFailure(context)?.code)
            assertEquals("journal-guard-unreadable", RemotePolicyRuntime.bindFleet(
                context, binding.copy(fleetId = "another-fleet"), pinnedId, spki)?.code)
            assertEquals(listOf("journal-guard-unreadable"), onPolicyThread { RemotePolicyRuntime.reconcile(context) }.errors())
        }
    }

    @Test fun successfulBindingCommitsRemoteModeAndRefusesRebindingAfterAllJournalStoresAreLost() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        val spki = newRoot()
        assertEquals(ManagementMode.ENROLLING, ManagementModeStore.read(context))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, RemoteCrypto.keyId(spki), spki))
        assertEquals(ManagementMode.REMOTE, ManagementModeStore.read(context))
        assertNull(RemotePolicyRuntime.journalFailure(context))

        RemotePolicyRuntime.closeForTests()
        assertTrue(context.deleteSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS))
        assertTrue(context.deleteSharedPreferences(RemotePolicyRuntime.JOURNAL_MARKER_PREFS))
        val guard = File(context.noBackupFilesDir, RemotePolicyRuntime.JOURNAL_GUARD_FILE)
        assertTrue(guard.delete())
        val otherRoot = newRoot()
        assertEquals("journal-lost", RemotePolicyRuntime.bindFleet(
            context, binding, RemoteCrypto.keyId(otherRoot), otherRoot)?.code)
        assertFalse(guard.exists())
        assertTrue(context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS, Context.MODE_PRIVATE).all.isEmpty())
    }

    @Test fun sameBindingCanFinishAnInterruptedRemoteModeCommit() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        val spki = newRoot()
        val pinnedId = RemoteCrypto.keyId(spki)
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, pinnedId, spki))
        assertTrue(context.deleteSharedPreferences(ManagementModeStore.MODE_PREFS))
        RemotePolicyRuntime.closeForTests()

        val otherRoot = newRoot()
        assertEquals("doc-version-rollback", RemotePolicyRuntime.bindFleet(
            context, binding, RemoteCrypto.keyId(otherRoot), otherRoot)?.code)
        assertEquals(ManagementMode.ENROLLING, ManagementModeStore.read(context))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, pinnedId, spki))
        assertEquals(ManagementMode.REMOTE, ManagementModeStore.read(context))
        assertEquals("doc-version-rollback", RemotePolicyRuntime.bindFleet(context, binding, pinnedId, spki)?.code)
    }

    @Test fun runtimeReanchorSyncsUntilAReplacementPolicyPassesReadBack() {
        RemotePolicyRuntime.setGuardMacForTests(f::mac)
        RemotePolicyRuntime.setPinMacForTests(f::mac)
        assertTrue(Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 9))
        install(READER)
        assertTrue(dpm.setApplicationHidden(admin, READER, true))
        val root = newKeyPair()
        val spki = RemoteCrypto.encode(root.public.encoded)
        val rootId = RemoteCrypto.keyId(spki)
        val binding = f.binding.copy(deviceId = RemoteCrypto.encode(ByteArray(32)))
        assertNull(RemotePolicyRuntime.bindFleet(context, binding, rootId, spki))
        assertEquals(ManagementMode.REMOTE, ManagementModeStore.read(context))
        assertTrue(context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS, Context.MODE_PRIVATE)
            .edit().putString("state", "{").commit())
        RemotePolicyRuntime.closeForTests()
        val status = RemotePolicyRuntime.reanchorStatus(context)
        assertEquals("journal-lost", status.reason?.code)
        assertNull(RemotePolicyRuntime.prepareSync(context))
        val commandFloor = 7L
        val document = signedEnvelope(mapOf("schemaVersion" to 1L, "type" to "re-anchor",
            "fleetId" to binding.fleetId, "deviceId" to binding.deviceId, "nonce" to requireNotNull(status.nonce),
            "rootFingerprint" to rootId, "rootSpki" to spki,
            "floors" to DocumentType.entries.associate { it.wire to if (it == DocumentType.COMMAND) commandFloor else 0L }),
            root)

        assertNull(RemotePolicyRuntime.reanchor(context, document, null))
        RemotePolicyRuntime.closeForTests()
        assertNull(RemotePolicyRuntime.journalFailure(context))
        assertTrue(RemotePolicyRuntime.reanchorStatus(context).awaitingPolicy)
        assertEquals(ManagementMode.ENROLLING, ManagementModeStore.read(context))
        assertFalse(onPolicyThread { RemotePolicyRuntime.reconcile(context) }.applied())
        assertTrue(hidden(READER))

        fun prepare() = requireNotNull(RemotePolicyRuntime.prepareSync(context))
        fun reply(request: RemotePolicyRuntime.SyncRequest, vararg documents: RemoteDocument) =
            RemotePolicyRuntime.receiveAndApply(context, request.exchange,
                RemoteClientWire.SyncReply(request.exchange.nonce, documents.toList()))
        fun checkAwaiting(request: RemotePolicyRuntime.SyncRequest, keySetVersion: Long) {
            val body = WireJson.parse(request.body).asObject()
            for (field in listOf("fleetPolicyVersion", "committedSha256", "generationSha256", "verifiedGeneration")) {
                assertTrue(body.containsKey(field))
                assertNull(body[field])
            }
            assertEquals(emptyList<String>(), body["overrides"])
            assertEquals(binding.deviceId, body["deviceId"])
            assertEquals(keySetVersion, body["keySetVersion"])
            assertEquals(commandFloor, body["lastCommandSequence"])
            val health = body.obj("report").obj("health")
            assertEquals(setOf("enabled", "host", "outcome", "privateDnsMode", "privateDnsHost", "light", "macDnsState",
                "systemDnsFiltered", "vpnConnected", "macDownMode"), health.obj("familyFilter").keys)
            assertEquals(setOf("enabled", "mode"), health.obj("homeFilter").keys)
            val packages = health.obj("packages")
            assertEquals(AllowedAppsStore.getAllowedPackages(context).size.toLong(), packages["allowed"])
            assertEquals(0L, packages["blocked"])
        }

        val policyKey = newKeyPair()
        val commandKey = newKeyPair()
        val keySet = (f.doc("keyset-2-current-root") - "successorRoot") + mapOf(
            "fleetPolicyKeys" to listOf(RemoteCrypto.encode(policyKey.public.encoded)),
            "serverKey" to RemoteCrypto.encode(commandKey.public.encoded))
        val first = prepare()
        checkAwaiting(first, 0L)
        val withoutPolicy = reply(first, RemoteDocument(DocumentType.KEY_SET, signedEnvelope(keySet, root)))
        assertTrue(withoutPolicy.retry)
        assertTrue(RemotePolicyRuntime.reanchorStatus(context).awaitingPolicy)
        assertEquals(ManagementMode.ENROLLING, ManagementModeStore.read(context))
        assertTrue(hidden(READER))

        val second = prepare()
        checkAwaiting(second, 2L)
        val replacement = f.doc("policy-6") + mapOf(
            "deviceIds" to listOf(binding.deviceId),
            "policy" to policy(allowed = listOf(READER), filter = null))
        val command = f.doc("lock-2") + mapOf(
            "deviceId" to binding.deviceId, "nonce" to second.exchange.nonce, "sequence" to commandFloor + 1)
        val applied = reply(second,
            RemoteDocument(DocumentType.POLICY, signedEnvelope(replacement, policyKey)),
            RemoteDocument(DocumentType.COMMAND, signedEnvelope(command, commandKey)))
        assertFalse(applied.retry)
        assertTrue(applied.followUp)
        assertEquals(ManagementMode.REMOTE, ManagementModeStore.read(context))
        assertFalse(RemotePolicyRuntime.reanchorStatus(context).awaitingPolicy)
        assertFalse(hidden(READER))

        val reported = WireJson.parse(prepare().body).asObject()
        assertEquals(6L, reported["fleetPolicyVersion"])
        assertEquals(reported["generationSha256"], reported.obj("verifiedGeneration")["verifiedSha256"])
        assertEquals(commandFloor, reported["lastCommandSequence"])
        assertEquals(listOf("remote-policy-unavailable"), reported.obj("report")["syncErrors"])
    }

    private fun signedEnvelope(document: JsonObject, key: KeyPair): ByteArray {
        val payload = WireJson.canonical(document)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(payload)
            sign()
        }
        return WireJson.canonical(mapOf("format" to "dg-signed/1",
            "keyId" to RemoteCrypto.keyId(RemoteCrypto.encode(key.public.encoded)),
            "payload" to RemoteCrypto.encode(payload), "signature" to RemoteCrypto.encode(signature)))
    }

    private fun newKeyPair() = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun newRoot() = RemoteCrypto.encode(newKeyPair().public.encoded)

    private companion object {
        const val GALLERY = "com.oem.gallery"
    }
}
