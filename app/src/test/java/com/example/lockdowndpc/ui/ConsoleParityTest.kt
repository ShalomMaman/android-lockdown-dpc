package com.example.lockdowndpc.ui

import com.example.lockdowndpc.maintenance.MaintenanceCapability
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter
import com.example.lockdowndpc.policy.ConsoleParity
import com.example.lockdowndpc.policy.SystemPolicyControl
import java.io.File
import java.lang.reflect.Modifier
import org.json.JSONObject
import org.junit.Assert.assertEquals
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
        ConsoleParity.LOCALE_SET, ConsoleParity.SESSION_CLEAR,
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
}
