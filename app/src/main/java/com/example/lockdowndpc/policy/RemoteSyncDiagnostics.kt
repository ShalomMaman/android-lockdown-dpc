package com.example.lockdowndpc.policy

import android.content.Context

/**
 * Local, read-only sync diagnostics for the console (#233). A tablet that stops syncing
 * otherwise leaves no trace on the device or the server. Only fixed codes and times are
 * kept: never a URL, key, ticket or payload. Device-protected storage, so a job that runs
 * before the first unlock can still say why it did nothing.
 */
internal object RemoteSyncDiagnostics {
    data class Snapshot(val lastAttemptMillis: Long, val lastSuccessMillis: Long, val code: String?)

    private const val PREFS = "remote_sync_diagnostics"
    private const val ATTEMPT = "attempt"
    private const val SUCCESS = "success"
    private const val CODE = "code"
    private const val MAX_CODE = 64
    private val CODE_SHAPE = Regex("[a-z0-9][a-z0-9-]*")

    /** Why the last prepareSync call returned no request; read once by the job that asked. */
    @Volatile var prepareBlocker: String? = null

    fun attempt(context: Context, code: String) = write(context) {
        putLong(ATTEMPT, System.currentTimeMillis()).putString(CODE, normalise(code))
    }

    fun success(context: Context) = write(context) {
        val now = System.currentTimeMillis()
        putLong(ATTEMPT, now).putLong(SUCCESS, now).remove(CODE)
    }

    fun read(context: Context): Snapshot = prefs(context)?.let {
        Snapshot(it.getLong(ATTEMPT, 0L), it.getLong(SUCCESS, 0L), it.getString(CODE, null))
    } ?: Snapshot(0L, 0L, null)

    /** A stable, bounded code: lower case letters, digits and dashes only. */
    fun normalise(code: String): String {
        val lower = code.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-').take(MAX_CODE)
        return if (lower.matches(CODE_SHAPE)) lower else "unknown"
    }

    fun errorCode(prefix: String, error: Throwable): String =
        normalise("$prefix-${error.javaClass.simpleName.ifBlank { "error" }}")

    private fun prefs(context: Context) = runCatching {
        context.applicationContext.createDeviceProtectedStorageContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }.getOrNull()

    private fun write(context: Context, edit: android.content.SharedPreferences.Editor.() -> Unit) {
        // Best effort: diagnostics must never stop a sync.
        runCatching { prefs(context)?.edit()?.apply(edit)?.apply() }
    }
}
