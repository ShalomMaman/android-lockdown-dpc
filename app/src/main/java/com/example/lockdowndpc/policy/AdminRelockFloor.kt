package com.example.lockdowndpc.policy

import android.content.Context
import android.content.SharedPreferences
import android.os.UserManager
import com.example.lockdowndpc.remote.PreferencesOfflineAdminWindows
import com.example.lockdowndpc.security.DurablePreferences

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
     */
    @JvmStatic
    fun pending(context: Context): Boolean = read(context, unreadable = true) {
        it.getBoolean(PreferencesOfflineAdminWindows.MARKER_PENDING, false)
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

    private fun deviceStorage(context: Context): Context =
        if (context.isDeviceProtectedStorage) context else context.createDeviceProtectedStorageContext()

    private inline fun read(context: Context, unreadable: Boolean, check: (SharedPreferences) -> Boolean): Boolean = try {
        check(markerPrefs(context))
    } catch (_: RuntimeException) {
        unreadable
    }
}
