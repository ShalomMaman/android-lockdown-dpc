package com.example.lockdowndpc.ui

import com.example.lockdowndpc.maintenance.MaintenanceCapability
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter
import com.example.lockdowndpc.policy.ConsoleParity
import com.example.lockdowndpc.policy.SystemPolicyControl
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.security.ShellKioskProvider
import java.io.File
import java.lang.reflect.Modifier
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Step 9c of #129: every console action is registered as fleet-policy, command,
 * read, Later, local-by-design or internal. A new writer, screen, control or
 * maintenance capability fails this test until someone classifies it.
 */
class ConsoleParityTest {

    private companion object {
        /** One writer per classroom switch. */
        val CLASSROOM_WRITERS = setOf("writer:setDeviceName", "writer:setSessionReset",
            "writer:setSchoolHours", "writer:openOutsideSchoolHours", "writer:setUpdateRollout")
    }

    private val handListed = setOf(
        ConsoleParity.PROTECTION_APPLY, ConsoleParity.PROTECTION_PAUSE, ConsoleParity.PIN_SET,
        ConsoleParity.RECOVERY_CODE_ROTATE, ConsoleParity.RECOVERY_CODE_USE, ConsoleParity.LOCK_SCREEN,
        ConsoleParity.HEALTH_EXPORT, ConsoleParity.AUDIT_VIEW, ConsoleParity.UPDATE_CHECK,
        ConsoleParity.LOCALE_SET, ConsoleParity.KIOSK_ADMIN_CONTROLS, ConsoleParity.KIOSK_WIFI,
        ConsoleParity.KIOSK_BRIGHTNESS, ConsoleParity.KIOSK_VOLUME, ConsoleParity.SESSION_CLEAR,
    )

    private fun discovered(): Set<String> {
        val writers = AuthorizedPolicyWriter::class.java.declaredMethods
            .filter { !it.isSynthetic && Modifier.isStatic(it.modifiers) && !Modifier.isPrivate(it.modifiers) }
            .map { "writer:${it.name}" }
        val screens = ConsoleScreen.entries.map { "screen:${it.name}" }
        val controls = SystemPolicyControl.values().map { "control:${it.storageKey()}" }
        val maintenance = MaintenanceCapability.values().map { "maintenance:${it.storageKey()}" }
        return (writers + screens + controls + maintenance).toSet() + handListed
    }

    @Test fun everyConsoleActionIsRegistered() {
        val missing = discovered() - ConsoleParity.registry().keys
        assertTrue("Unregistered console actions; classify them in ConsoleParity: $missing", missing.isEmpty())
    }

    @Test fun noStaleEntries() {
        val stale = ConsoleParity.registry().keys - discovered()
        assertTrue("ConsoleParity names actions that no longer exist: $stale", stale.isEmpty())
    }

    @Test fun commandsAreOnlyTheTwoV1Commands() {
        val commands = ConsoleParity.registry().filterValues { it.kind() == ConsoleParity.Kind.COMMAND }.keys
        assertEquals(setOf(ConsoleParity.PROTECTION_APPLY, ConsoleParity.LOCK_SCREEN), commands)
        assertTrue(ConsoleParity.lookup(ConsoleParity.PROTECTION_APPLY)!!.note().startsWith("reapply"))
        assertTrue(ConsoleParity.lookup(ConsoleParity.LOCK_SCREEN)!!.note().startsWith("lock_now"))
    }

    @Test fun everyEntryExplainsItself() {
        ConsoleParity.registry().forEach { (key, entry) ->
            assertTrue("$key has no note", entry.note().isNotBlank())
        }
    }

    /** A control registered as fleet policy must be one the closed v1 schema accepts. */
    @Test fun fleetPolicyControlsExistInTheV1Schema() {
        val schema = File("src/main/assets/v1.schema.json").readText()
        ConsoleParity.registry()
            .filter { (key, entry) -> key.startsWith("control:") && entry.kind() == ConsoleParity.Kind.FLEET_POLICY }
            .keys.map { it.removePrefix("control:") }
            .forEach { key -> assertTrue("$key is not in v1.schema.json", schema.contains("\"$key\": {")) }
    }

    /**
     * The classroom switches are local settings: the console, `apply-policy` and
     * the QR. Each writer names the `classroom` fields it writes, and every one of
     * them is in the packaged schema's `$defs/classroom`.
     */
    @Test fun classroomSwitchesAreLocalDocumentFields() {
        val fields = JSONObject(File("src/main/assets/v1.schema.json").readText())
            .getJSONObject("\$defs").getJSONObject("classroom").getJSONObject("properties")
        for (writer in CLASSROOM_WRITERS) {
            val entry = ConsoleParity.lookup(writer)
            assertTrue("$writer is not registered", entry != null)
            assertEquals(writer, ConsoleParity.Kind.LATER, entry!!.kind())
            val named = Regex("""classroom\.(\w+)""").findAll(entry.note()).map { it.groupValues[1] }.toList()
            assertTrue("$writer names no classroom field", named.isNotEmpty())
            named.forEach { assertTrue("$it is not in \$defs/classroom", fields.has(it)) }
        }
    }

    /** Debugging can never be a remote write path in v1, only a signed fleet policy value. */
    @Test fun adbMaintenanceHasNoRemotePath() {
        assertEquals(ConsoleParity.Kind.LATER, ConsoleParity.lookup("maintenance:adb_debugging")!!.kind())
        assertEquals(ConsoleParity.Kind.LATER,
            ConsoleParity.lookup("writer:setFactoryResetProtectionAccounts")!!.kind())
    }

    /** Blocker 10: the kiosk is a signed fleet policy field, reached by the same document shape as locally. */
    /** PR5: the light filter and the profile are fleet policy fields; their projections are internal. */
    @Test fun filterAndProfileAreFleetPolicyFields() {
        for (key in listOf("writer:setFamilyFilter", "writer:setDnsOnlyHomeFilter", "writer:setLightProfile")) {
            assertEquals(key, ConsoleParity.Kind.FLEET_POLICY, ConsoleParity.lookup(key)!!.kind())
        }
        for (key in listOf("writer:projectFamilyFilter", "writer:projectLightProfile")) {
            assertEquals(key, ConsoleParity.Kind.INTERNAL, ConsoleParity.lookup(key)!!.kind())
        }
        val fleetBody = schemaDefs["policy"].asObject()["properties"].asObject()
        assertEquals(mapOf("\$ref" to "#/\$defs/localFilter"), fleetBody["filter"])
        assertEquals(mapOf("enum" to listOf("standard", "light")), fleetBody["profile"])
    }

    @Test fun kioskIsAFleetPolicyField() {
        val kiosk = ConsoleParity.registry().filterKeys { it == "writer:commitKioskChange" || it.startsWith("screen:KIOSK") }
        assertEquals(6, kiosk.size)
        kiosk.forEach { (key, entry) ->
            assertEquals(key, ConsoleParity.Kind.FLEET_POLICY, entry.kind())
            assertEquals(key, "kiosk", entry.note())
            assertTrue(key, entry.headless().startsWith("doc:kiosk"))
        }
        val fleetBody = schemaDefs["policy"].asObject()["properties"].asObject()
        assertEquals(mapOf("\$ref" to "#/\$defs/fleetKiosk"), fleetBody["kiosk"])
    }

    /** #177: the kiosk sheet and the device levels are local-only, never fleet policy fields. */
    @Test fun kioskAdminControlsAndLevelsAreLocalOnly() {
        for (key in listOf(ConsoleParity.KIOSK_ADMIN_CONTROLS, ConsoleParity.KIOSK_BRIGHTNESS,
                ConsoleParity.KIOSK_VOLUME)) {
            assertEquals(key, ConsoleParity.Kind.LATER, ConsoleParity.lookup(key)!!.kind())
        }
        val fleetKiosk = resolve(schemaDefs["fleetKiosk"].asObject())
        val localKiosk = resolve(schemaDefs["kiosk"].asObject())
        val fleetFields = fleetKiosk["properties"].asObject().keys
        for (field in listOf("adminControls", "brightness", "volume")) {
            assertFalse(field, field in fleetFields)
            (fleetKiosk["oneOf"] as List<*>).forEach { branch ->
                assertFalse(field, field in branch.asObject()["properties"]?.asObject().orEmpty().keys)
            }
        }
        // Everything else the fleet kiosk carries is exactly the local kiosk field.
        assertEquals(localKiosk["properties"].asObject() - listOf("adminControls", "brightness", "volume"),
            fleetKiosk["properties"].asObject())
        assertEquals(com.example.lockdowndpc.policy.RemotePolicyProjection.LOCAL_ONLY_KIOSK_FIELDS.toSet(),
            setOf("adminControls", "brightness", "volume"))
    }

    private val schemaDefs: Map<String, Any?> by lazy {
        @Suppress("UNCHECKED_CAST")
        (WireJson.parse(File("src/main/assets/v1.schema.json").readBytes()) as Map<String, Any?>)["\$defs"]
            .asObject()
    }

    /** The schema node at [path] under `$defs/localPolicy`, following `$ref`, or null. */
    private fun localPolicyNode(path: String): Map<String, Any?>? {
        var node: Map<String, Any?>? = schemaDefs["localPolicy"].asObject()
        for (segment in path.split('.')) {
            node = node?.let(::resolve)?.get("properties")?.asObject()?.get(segment)?.asObject() ?: return null
        }
        return node?.let(::resolve)
    }

    private fun resolve(node: Map<String, Any?>): Map<String, Any?> {
        val ref = node["\$ref"] as String? ?: return node
        return resolve(schemaDefs.getValue(ref.removePrefix("#/\$defs/")).asObject())
    }

    /**
     * The headless rule: every console action an owner can take has a path that
     * needs no tap on the tablet. Only the PIN and the recovery code are local by
     * design; internal writers are not actions.
     */
    @Test fun everyConsoleActionHasAHeadlessPath() {
        val missing = ConsoleParity.registry().filter { (key, entry) ->
            entry.headless().isEmpty() && entry.kind() != ConsoleParity.Kind.INTERNAL && key !in ConsoleParity.LOCAL_ONLY
        }.keys
        assertTrue("Console actions without a headless path (add a localPolicy field or a shell method): $missing",
            missing.isEmpty())
    }

    @Test fun onlyThePinAndRecoveryAreLocalByDesign() {
        val local = ConsoleParity.registry().filterValues { it.kind() == ConsoleParity.Kind.LOCAL_BY_DESIGN }.keys
        assertEquals(ConsoleParity.LOCAL_ONLY, local)
        ConsoleParity.LOCAL_ONLY.forEach { assertEquals("", ConsoleParity.lookup(it)!!.headless()) }
    }

    @Test fun everyHeadlessPathExists() {
        ConsoleParity.registry().forEach { (key, entry) ->
            val path = entry.headless()
            when {
                path.isEmpty() -> Unit
                path.startsWith("doc:") -> assertTrue("$key names ${path}, which is not in \$defs/localPolicy",
                    localPolicyNode(path.removePrefix("doc:")) != null)
                path.startsWith("shell:") -> assertTrue("$key names ${path}, which ShellKioskProvider does not serve",
                    path.removePrefix("shell:") in ShellKioskProvider.METHODS)
                else -> throw AssertionError("$key has an unknown headless path $path")
            }
        }
    }

    /** Every control of the kiosk administrator sheet is a kiosk document field. */
    @Test fun kioskAdminSheetControlsAreDocumentFields() {
        assertEquals("doc:kiosk.adminControls", ConsoleParity.lookup(ConsoleParity.KIOSK_ADMIN_CONTROLS)!!.headless())
        assertEquals("doc:kiosk.brightness", ConsoleParity.lookup(ConsoleParity.KIOSK_BRIGHTNESS)!!.headless())
        assertEquals("doc:kiosk.volume", ConsoleParity.lookup(ConsoleParity.KIOSK_VOLUME)!!.headless())
        assertEquals("doc:wifi.networks", ConsoleParity.lookup(ConsoleParity.KIOSK_WIFI)!!.headless())
        for (field in listOf("adminControls", "brightness", "volume")) {
            assertTrue(field, localPolicyNode("kiosk.$field") != null)
        }
    }

    /** The Wi-Fi lock and every other restriction is one document field. */
    @Test fun everySystemControlIsADocumentField() {
        SystemPolicyControl.values().forEach {
            assertEquals("doc:systemControls.${it.storageKey()}",
                ConsoleParity.lookup("control:${it.storageKey()}")!!.headless())
        }
    }
}
