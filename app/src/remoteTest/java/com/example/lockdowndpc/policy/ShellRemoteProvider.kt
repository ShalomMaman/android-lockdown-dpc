package com.example.lockdowndpc.policy

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.PersistableBundle
import android.os.Process

/**
 * Shell-only remote enrolment for a device set up over USB, with no QR code (remotetest only).
 *
 * `enrol-remote` takes exactly the `dg.remote.*` fields a QR code's admin extras carry and
 * goes through the same gates as QR provisioning: the remote build gate, device owner,
 * unlocked, and a device that has not chosen a mode yet (UNDECIDED: no local PIN). A device
 * in LOCAL_PIN mode is refused, as in every other path. `remote-status` reports the mode and
 * the #233 sync diagnostics. Same caller gate as ShellPinProvider: only Process.SHELL_UID.
 * Never returns or logs the ticket, the server or a pin.
 */
class ShellRemoteProvider : ContentProvider() {
    override fun onCreate() = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val uid = Binder.getCallingUid()
        val context = context?.applicationContext ?: return bundle(Result.error("context-unavailable"))
        val fields = extras?.keySet()?.associateWith { extras.getString(it) }.orEmpty()
        return bundle(handle(uid, method, fields, AndroidBackend(context)))
    }

    data class Result(val status: String, val code: String, val values: Map<String, String> = emptyMap()) {
        companion object {
            fun ok(code: String, values: Map<String, String> = emptyMap()) = Result("ok", code, values)
            fun error(code: String) = Result("error", code)
        }
    }

    internal interface Backend {
        fun remoteBuild(): Boolean
        fun deviceOwner(): Boolean
        fun unlocked(): Boolean
        fun mode(): ManagementMode
        /** Marks remote intent, stores the client config and starts enrolment; false if any step refused. */
        fun enrol(extras: PersistableBundle): Boolean
        fun diagnostics(): RemoteSyncDiagnostics.Snapshot
    }

    companion object {
        const val METHOD_ENROL = "enrol-remote"
        const val METHOD_STATUS = "remote-status"
        const val SHELL_UID = Process.SHELL_UID

        internal fun handle(uid: Int, method: String?, fields: Map<String, String?>, backend: Backend): Result {
            if (uid != SHELL_UID) return Result("refused-caller", "refused-caller")
            return try {
                when (method) {
                    METHOD_STATUS -> status(backend)
                    METHOD_ENROL -> enrol(fields, backend)
                    else -> Result.error("unknown-method")
                }
            } catch (_: RuntimeException) {
                Result.error("failed")
            }
        }

        private fun status(backend: Backend): Result {
            val snapshot = backend.diagnostics()
            val values = linkedMapOf("mode" to backend.mode().name.lowercase())
            values["last-success"] = snapshot.lastSuccessMillis.toString()
            values["last-attempt"] = snapshot.lastAttemptMillis.toString()
            snapshot.code?.let { values["last-code"] = it }
            return Result.ok("remote-status", values)
        }

        private fun enrol(fields: Map<String, String?>, backend: Backend): Result {
            if (!backend.remoteBuild()) return Result.error("remote-disabled")
            if (!backend.deviceOwner()) return Result.error("not-device-owner")
            if (!backend.unlocked()) return Result.error("locked")
            when (backend.mode()) {
                ManagementMode.UNDECIDED -> Unit
                ManagementMode.LOCAL_PIN -> return Result.error("local-mode")
                else -> return Result.error("already-remote")
            }
            val remote = fields.filterKeys { it.startsWith("dg.remote.") }
            if (remote.isEmpty() || remote.values.any { it == null }) return Result.error("fields-invalid")
            val extras = PersistableBundle().apply { remote.forEach { (key, value) -> putString(key, value) } }
            // Same parser as the QR path: unknown keys, a bad server, root, pins or ticket are refused.
            runCatching { RemoteClientConfig.from(extras) }.getOrElse { return Result.error("fields-invalid") }
            return if (backend.enrol(extras)) Result.ok("enrolment-started") else Result.error("enrol-refused")
        }

        private fun bundle(result: Result) = Bundle().apply {
            putString("status", result.status)
            putString("code", result.code)
            result.values.forEach { (key, value) -> putString(key, value) }
        }
    }

    private class AndroidBackend(private val context: Context) : Backend {
        override fun remoteBuild() = RemoteTransport.supportsArtifact(context)
        override fun deviceOwner() = RemoteTestScheduler.deviceOwner(context)
        override fun unlocked() = RemoteTestScheduler.unlocked(context)
        override fun mode(): ManagementMode = ManagementModeStore.readForDisplay(context)
        override fun diagnostics() = RemoteSyncDiagnostics.read(context)

        override fun enrol(extras: PersistableBundle): Boolean {
            val request = android.content.Intent().putExtra(
                android.app.admin.DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)
            if (!RemoteTransport.store(context, request)) return false
            // As after QR provisioning without a compliance step: one verified pass, then the first sync.
            PolicyReconciliationCoordinator.reconcileForProvisioning(context) { verified ->
                if (verified == true) RemoteTransport.schedule(context)
            }
            return true
        }
    }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}
