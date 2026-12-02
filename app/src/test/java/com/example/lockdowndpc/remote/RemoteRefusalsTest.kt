package com.example.lockdowndpc.remote

import com.example.lockdowndpc.testing.MemoryPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The report's refusal record (#206): vectors/refusals.json and its store. */
class RemoteRefusalsTest {
    private val f = RemoteFixtures
    private fun type(wire: Any?) = DocumentType.entries.single { it.wire == wire }

    private fun records(items: List<*>) = items.associate { raw ->
        val item = raw.asObject()
        type(item["type"]) to RemoteRefusal(type(item["type"]), item.text("code"), item["version"] as Long?, item.number("at"))
    }

    @Test fun everyRefusalRecordVector() {
        val data = f.vectors("refusals")
        assertEquals(DocumentType.entries.map { it.wire }, data.obj("report").items("order"))
        for (raw in data.items("cases")) {
            val case = raw.asObject()
            val decisions = case.items("decisions").mapIndexed { index, item ->
                val entry = item.asObject()
                type(entry["type"]) to RemoteSync.Decision(index,
                    (entry["failureCode"] as String?)?.let { RemoteFailure(it) }, entry["version"] as Long?)
            }
            val committed = case.obj("committed")
            val next = RemoteRefusals.next(records(case.items("previous")), decisions,
                { committed.number(it.wire) }, case.number("now"))
            assertEquals(case.text("id"), case["expected"], RemoteRefusals.report(next))
        }
    }

    @Test fun storeKeepsTheRecordAndReadsDamageAsEmpty() {
        val memory = MemoryPreferences(emptyMap<String, Any>()).apply { failCommit = false }
        val prefs = memory.preferences()
        val store = RemoteRefusalStore(prefs)
        assertEquals(emptyMap<DocumentType, RemoteRefusal>(), store.read())
        val record = mapOf(
            DocumentType.POLICY to RemoteRefusal(DocumentType.POLICY, RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE, 4, 1_700_000_000),
            DocumentType.COMMAND to RemoteRefusal(DocumentType.COMMAND, "doc-signature-invalid", null, 1_700_000_001))
        store.write(record)
        memory.restart()
        assertEquals(record, RemoteRefusalStore(prefs).read())
        store.clear()
        assertEquals(emptyMap<DocumentType, RemoteRefusal>(), store.read())
        assertNull(prefs.getString("lastRefusals", null))
        for (damaged in listOf("{", "[{\"type\":\"nope\",\"code\":\"x\",\"version\":null,\"at\":1}]",
            "[{\"type\":\"command\",\"code\":\"Bad Code\",\"version\":null,\"at\":1}]")) {
            prefs.edit().putString("lastRefusals", damaged).commit()
            assertEquals(damaged, emptyMap<DocumentType, RemoteRefusal>(), store.read())
        }
    }
}
