package com.example.lockdowndpc.remote

import android.content.SharedPreferences

/**
 * The last refusal of one document type: its code, the document's version when it
 * authenticated (otherwise null), and the device wall-clock second it was first seen.
 * Diagnostics only: nothing here is trusted or decides what the device enforces.
 */
internal data class RemoteRefusal(val type: DocumentType, val code: String, val version: Long?, val at: Long) {
    fun report(): JsonObject = mapOf("type" to type.wire, "code" to code, "version" to version, "at" to at)
}

/**
 * The report's refusal record (#206, contract `vectors/refusals.json`). A refusal stays
 * until a document of that type commits at or above its version, so the server sees it
 * even when the next response does not carry the refused document again.
 */
internal object RemoteRefusals {
    /**
     * The record after one processed response. [decisions] are that response's
     * decisions with their document types; [committed] is each type's committed
     * version after the response; [now] is the device wall clock in seconds.
     */
    fun next(
        previous: Map<DocumentType, RemoteRefusal>, decisions: List<Pair<DocumentType, RemoteSync.Decision>>,
        committed: (DocumentType) -> Long, now: Long,
    ): Map<DocumentType, RemoteRefusal> {
        val next = linkedMapOf<DocumentType, RemoteRefusal>()
        for (type in DocumentType.entries) {
            val own = decisions.filter { it.first == type }.map { it.second }
            val floor = committed(type)
            var kept = previous[type]?.takeUnless { old ->
                // An unversioned refusal ends with the next accepted document of its type.
                old.version?.let { floor >= it } ?: own.any { it.failure == null }
            }
            // A document the device already holds (a re-delivery or an older one) is not a new refusal.
            val latest = own.filter { it.failure != null && (it.version ?: Long.MAX_VALUE) > floor }
                .maxWithOrNull(compareBy(nullsFirst()) { it.version })
            if (latest != null) {
                val code = requireNotNull(latest.failure).code
                if (kept == null || kept.code != code || kept.version != latest.version) {
                    kept = RemoteRefusal(type, code, latest.version, now)
                }
            }
            kept?.let { next[type] = it }
        }
        return next
    }

    fun report(records: Map<DocumentType, RemoteRefusal>): List<JsonObject> =
        DocumentType.entries.mapNotNull { records[it]?.report() }
}

/** Keeps the refusal record across process deaths. An unreadable record reads as empty. */
internal class RemoteRefusalStore(private val prefs: SharedPreferences) {
    fun read(): Map<DocumentType, RemoteRefusal> = try {
        val stored = prefs.getString(KEY, null) ?: return emptyMap()
        (WireJson.parse(stored.toByteArray(Charsets.UTF_8)) as List<*>).associate { raw ->
            val item = raw.asObject()
            val type = DocumentType.entries.single { it.wire == item.text("type") }
            val code = item.text("code")
            require(code.length <= MAX_CODE && code.all { it in 'a'..'z' || it in '0'..'9' || it == '-' })
            type to RemoteRefusal(type, code, item["version"] as Long?, item.number("at"))
        }
    } catch (_: RuntimeException) {
        emptyMap()
    }

    /** Writes only a changed record. A failed write leaves the previous one: this is a report, not a decision. */
    fun write(records: Map<DocumentType, RemoteRefusal>) {
        if (records == read()) return
        val editor = prefs.edit()
        if (records.isEmpty()) editor.remove(KEY)
        else editor.putString(KEY, String(WireJson.canonical(RemoteRefusals.report(records)), Charsets.UTF_8))
        editor.commit()
    }

    fun clear() = write(emptyMap())

    companion object {
        const val PREFS = "remote_sync_refusals"
        private const val KEY = "lastRefusals"
        private const val MAX_CODE = 64
    }
}
