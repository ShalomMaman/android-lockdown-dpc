package com.example.lockdowndpc.policy

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import com.example.lockdowndpc.remote.PreferencesOfflineAdminWindows
import com.example.lockdowndpc.security.DurablePreferences
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS

/**
 * The device-protected record that an offline administrator window still owes the
 * restore of the committed policy (remote-management.md 8.4). It holds no secret:
 * only that a restore is owed, whether the window included the kiosk scope, and
 * whether the strict local floor holds the kiosk host. It can be read before the
 * first unlock, when the journal cannot, and is cleared only with the window
 * record, after a verified pass.
 */
object AdminRelockFloor {
    @JvmStatic
    fun markerPrefs(context: Context): SharedPreferences =
        deviceStorage(context).getSharedPreferences(PreferencesOfflineAdminWindows.MARKER_PREFS, Context.MODE_PRIVATE)

    /**
     * Whether a restore is owed. A marker that cannot be read counts as owed, so the
     * restriction floor still holds; the kiosk parts below need a readable marker.
     * Android loads malformed XML as an empty map, so a marker without its key is
     * unreadable unless it was cleared or its files do not exist.
     */
    @JvmStatic
    fun pending(context: Context): Boolean = read(context, unreadable = true) {
        when {
            it.contains(PreferencesOfflineAdminWindows.MARKER_PENDING) ->
                it.getBoolean(PreferencesOfflineAdminWindows.MARKER_PENDING, false)
            it.contains(PreferencesOfflineAdminWindows.MARKER_CLEARED) -> false
            else -> !markerFilesAbsent(context)
        }
    }

    /**
     * Whether the kiosk host must hold: the floor recorded that it holds the host, or
     * a restore is owed and no offline administrator window is open (the window
     * record is closing, expired, from another boot, missing or unreadable). An
     * open window releases the kiosk on purpose.
     */
    @JvmStatic
    fun hostMustHold(context: Context): Boolean {
        if (holdsKiosk(context)) return true
        if (!pending(context)) return false
        return try {
            val window = PreferencesOfflineAdminWindows(
                context.getSharedPreferences(PreferencesOfflineAdminWindows.PREFS, Context.MODE_PRIVATE),
                { filesAbsent(context.dataDir, PreferencesOfflineAdminWindows.PREFS) },
                markerPrefs(context)).read()
            val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1).toLong()
            window == null || window.relockPending || window.boot != boot ||
                SystemClock.elapsedRealtime() >= window.expires
        } catch (_: RuntimeException) {
            true
        }
    }

    /** Whether the strict local floor must also restore kiosk containment. */
    @JvmStatic
    fun kioskOwed(context: Context): Boolean = read(context, unreadable = false) {
        it.getBoolean(PreferencesOfflineAdminWindows.MARKER_PENDING, false) &&
            it.getBoolean(PreferencesOfflineAdminWindows.MARKER_KIOSK, false)
    }

    /** Whether the strict local floor holds the kiosk host until a verified pass. */
    @JvmStatic
    fun holdsKiosk(context: Context): Boolean = read(context, unreadable = false) {
        it.getBoolean(PreferencesOfflineAdminWindows.MARKER_PENDING, false) &&
            it.getBoolean(PreferencesOfflineAdminWindows.MARKER_KIOSK_HELD, false)
    }

    /** Recorded by the strict local floor when it restores kiosk containment. */
    @JvmStatic
    fun recordKioskHeld(context: Context): Boolean = try {
        val prefs = markerPrefs(context)
        prefs.getBoolean(PreferencesOfflineAdminWindows.MARKER_KIOSK_HELD, false) ||
            DurablePreferences.commit(prefs, prefs.edit().putBoolean(PreferencesOfflineAdminWindows.MARKER_KIOSK_HELD, true),
                PreferencesOfflineAdminWindows.MARKER_KIOSK_HELD)
    } catch (_: RuntimeException) {
        false
    }

    /** Whether credential-encrypted storage, and so the journal, can be read now. */
    @JvmStatic
    fun storageUnlocked(context: Context): Boolean = try {
        context.getSystemService(UserManager::class.java)?.isUserUnlocked ?: true
    } catch (_: RuntimeException) {
        false
    }

    private fun markerFilesAbsent(context: Context): Boolean =
        filesAbsent(deviceStorage(context).dataDir, PreferencesOfflineAdminWindows.MARKER_PREFS)

    private fun filesAbsent(dataDir: File, name: String): Boolean {
        val base = File(dataDir, "shared_prefs/$name.xml")
        return Files.notExists(base.toPath(), NOFOLLOW_LINKS) &&
            Files.notExists(File(base.path + ".bak").toPath(), NOFOLLOW_LINKS)
    }

    private fun deviceStorage(context: Context): Context =
        if (context.isDeviceProtectedStorage) context else context.createDeviceProtectedStorageContext()

    private inline fun read(context: Context, unreadable: Boolean, check: (SharedPreferences) -> Boolean): Boolean = try {
        check(markerPrefs(context))
    } catch (_: RuntimeException) {
        unreadable
    }
}
