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

    /** #206: within one response a later commit of a type settles that type's earlier refusals. */
    @Test fun aCommitLaterInTheResponseClearsAnEarlierRefusalOfItsType() {
        val committed = mapOf(DocumentType.KEY_SET to 2L, DocumentType.POLICY to 5L,
            DocumentType.RECOVERY to 1L, DocumentType.COMMAND to 7L)
        fun after(vararg decisions: Pair<DocumentType, RemoteSync.Decision>) = RemoteRefusals.next(
            emptyMap(), decisions.toList(), committed::getValue, 1_700_000_000)
        val unsigned = RemoteSync.Decision(0, RemoteFailure("doc-signature-invalid"))
        val policy5 = RemoteSync.Decision(1, null, 5)
        // An unauthenticated policy, then a valid one that commits: nothing is kept.
        assertEquals(emptyMap<DocumentType, RemoteRefusal>(),
            after(DocumentType.POLICY to unsigned, DocumentType.POLICY to policy5))
        // A refusal after the type's last commit is kept.
        assertEquals(setOf(DocumentType.POLICY),
            after(DocumentType.POLICY to policy5, DocumentType.POLICY to unsigned.copy(index = 2)).keys)
        // A newer refused version stays: the commit did not apply it.
        val kiosk6 = RemoteSync.Decision(0, RemoteEngine.KIOSK_NEEDS_RECOVERY, 6)
        assertEquals(6L, after(DocumentType.POLICY to kiosk6, DocumentType.POLICY to policy5)[DocumentType.POLICY]?.version)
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
