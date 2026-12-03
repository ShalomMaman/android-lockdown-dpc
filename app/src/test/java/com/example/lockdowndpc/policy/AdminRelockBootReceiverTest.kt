package com.example.lockdowndpc.policy

import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.UserManager
import com.example.lockdowndpc.admin.LockdownAdminReceiver
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskController
import com.example.lockdowndpc.kiosk.KioskHostActivity
import com.example.lockdowndpc.remote.OfflineAdmin
import com.example.lockdowndpc.remote.OfflineAdminWindow
import com.example.lockdowndpc.remote.PreferencesOfflineAdminWindows
import java.util.function.BooleanSupplier
import java.util.function.Supplier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config

/**
 * Before the first unlock only the device-protected relock marker can be read: the
 * locked-boot receiver applies the strict local floor from it alone.
 */
@RunWith(RobolectricTestRunner::class)
// The plain DPM shadow stores added restrictions but does not read them back through
// getUserRestrictions(admin); the shared policy shadow does, as in ModeBoundaryTest.
@Config(sdk = [32], shadows = [LockdownPolicyApplyTest.FilterDevicePolicy::class])
class AdminRelockBootReceiverTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val dpm = context.getSystemService(DevicePolicyManager::class.java)
    private val admin = LockdownAdminReceiver.componentName(context)

    @Before fun aRemoteDeviceOwnerBeforeTheFirstUnlock() {
        // Process-wide fault state another test in this sandbox may have left behind.
        ManagementModeStore::class.java.getDeclaredField("markerWriteFailed").apply { isAccessible = true }
            .setBoolean(null, false)
        AdminRelockBootReceiver.lastOutcome = null
        assertTrue(Shadows.shadowOf(dpm).setDeviceOwner(admin))
        assertTrue(context.createDeviceProtectedStorageContext()
            .getSharedPreferences(ManagementModeStore.MARKER_PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(ManagementModeStore.MARKER_KEY, true).commit())
        Shadows.shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(false)
    }

    @After fun unlockAgain() {
        Shadows.shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(true)
        AdminRelockBootReceiver.lastOutcome = null
    }

    private fun openWindow(vararg scopes: OfflineAdmin.Scope) {
        val windows = PreferencesOfflineAdminWindows(
            context.getSharedPreferences(PreferencesOfflineAdminWindows.PREFS, Context.MODE_PRIVATE),
            relockMarker = AdminRelockFloor.markerPrefs(context))
        assertTrue(windows.write(OfflineAdminWindow(scopes.toSet(), 10, "c".repeat(64), 1, 0, 10 * 60_000L)))
    }

    private fun lockedBoot() {
        AdminRelockBootReceiver().onReceive(context, Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED))
        PolicyReconciliationCoordinator.callOnPolicyThread(Supplier { })
    }

    /** The boot of a device that owes a restore: the floor ran and reported nothing it could not apply. */
    private fun owedLockedBoot() {
        assertTrue(AdminRelockFloor.pending(context))
        assertTrue(ManagementModeStore.hasCommittedRemoteIntent(context))
        assertTrue(AdminRelockBootReceiver.owesRestore(context))
        lockedBoot()
        assertEquals("applied:[]", AdminRelockBootReceiver.lastOutcome)
    }

    private fun restricted(name: String): Boolean = dpm.getUserRestrictions(admin).getBoolean(name)

    private fun assertRestrictionFloor() {
        val floor = listOf(UserManager.DISALLOW_CONFIG_WIFI, UserManager.DISALLOW_APPS_CONTROL,
            UserManager.DISALLOW_FACTORY_RESET, UserManager.DISALLOW_SAFE_BOOT)
        assertTrue("${AdminRelockBootReceiver.lastOutcome} ${dpm.getUserRestrictions(admin)}", floor.all(::restricted))
    }

    private fun kioskIsHome(): Boolean {
        val filters = mutableListOf<IntentFilter>()
        val activities = mutableListOf<ComponentName>()
        Shadows.shadowOf(context.packageManager).getPersistentPreferredActivities(filters, activities, context.packageName)
        val host = ComponentName(context.packageName, KioskHostActivity::class.java.name)
        return activities.indices.any { activities[it] == host && filters[it].hasCategory(Intent.CATEGORY_HOME) }
    }

    @Test fun anOwedRestoreAfterAKioskWindowHoldsTheFloorBeforeTheFirstUnlock() {
        openWindow(OfflineAdmin.Scope.KIOSK)
        assertTrue(AdminRelockFloor.pending(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))

        owedLockedBoot()
        assertRestrictionFloor()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        assertTrue(kioskIsHome())
        assertTrue(AdminRelockFloor.holdsKiosk(context))
        // Credential-encrypted stores and the host wait for the unlock.
        assertFalse(KioskConfigStore.isHomeRegistered(context))
        assertNull(Shadows.shadowOf(context as Application).nextStartedActivity)
        // Only a verified pass clears the owed restore.
        assertTrue(AdminRelockFloor.pending(context))
    }

    @Test fun aWindowWithoutTheKioskScopeRestoresOnlyTheRestrictions() {
        openWindow(OfflineAdmin.Scope.WIFI, OfflineAdmin.Scope.SETTINGS)
        owedLockedBoot()
        assertRestrictionFloor()
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertFalse(kioskIsHome())
        assertFalse(AdminRelockFloor.holdsKiosk(context))
    }

    @Test fun withoutAnOwedRestoreTheLockedBootChangesNothing() {
        assertFalse(AdminRelockFloor.pending(context))
        lockedBoot()
        assertEquals(AdminRelockBootReceiver.NOT_OWED, AdminRelockBootReceiver.lastOutcome)
        assertFalse(restricted(UserManager.DISALLOW_FACTORY_RESET))
        assertFalse(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertFalse(kioskIsHome())
    }

    /** An unreadable mode marker never skips the floor; only a proven absent one does. */
    @Test fun anUnreadableRemoteIntentStillGetsTheFloor() {
        openWindow(OfflineAdmin.Scope.WIFI)
        ManagementModeStore::class.java.getDeclaredField("markerWriteFailed").apply { isAccessible = true }
            .setBoolean(null, true)
        try {
            assertFalse(ManagementModeStore.hasCommittedRemoteIntent(context))
            assertTrue(AdminRelockBootReceiver.owesRestore(context))
            lockedBoot()
            assertEquals("applied:[]", AdminRelockBootReceiver.lastOutcome)
            assertRestrictionFloor()
        } finally {
            ManagementModeStore::class.java.getDeclaredField("markerWriteFailed").apply { isAccessible = true }
                .setBoolean(null, false)
        }
    }

    private fun unlock() = Shadows.shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(true)

    private fun modeMarkerFault(failed: Boolean) =
        ManagementModeStore::class.java.getDeclaredField("markerWriteFailed").apply { isAccessible = true }
            .setBoolean(null, failed)

    /** A host that starts reads the hold, so the hold is recorded before the host can start. */
    @Test fun theHoldIsRecordedBeforeTheHostStarts() {
        openWindow(OfflineAdmin.Scope.KIOSK)
        unlock()
        val app = Shadows.shadowOf(context as Application)
        var startedBeforeRecord: Boolean? = null
        val errors = mutableListOf<String>()
        KioskController.holdForAdminRelock(context, dpm, admin, true, BooleanSupplier {
            startedBeforeRecord = app.peekNextStartedActivity() != null
            AdminRelockFloor.recordKioskHeld(context)
        }, errors)
        assertEquals(emptyList<String>(), errors)
        assertEquals(false, startedBeforeRecord)
        assertTrue(AdminRelockFloor.holdsKiosk(context))
        assertEquals(KioskHostActivity::class.java.name, app.nextStartedActivity?.component?.className)
    }

    @Test fun aHostWhoseHoldWasNotRecordedIsNotStarted() {
        openWindow(OfflineAdmin.Scope.KIOSK)
        unlock()
        val errors = mutableListOf<String>()
        KioskController.holdForAdminRelock(context, dpm, admin, true, BooleanSupplier { false }, errors)
        assertTrue(errors.toString(), "relock-kiosk-marker-save-failed" in errors)
        assertNull(Shadows.shadowOf(context as Application).nextStartedActivity)
        // The rest of the containment still holds.
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        assertTrue(kioskIsHome())
    }

    /** The held host never releases and finishes, even when the remote-mode marker cannot be read. */
    @Test fun theHeldHostStaysWhenTheModeMarkerIsUnreadable() {
        openWindow(OfflineAdmin.Scope.KIOSK)
        owedLockedBoot()
        assertTrue(AdminRelockFloor.holdsKiosk(context))
        unlock()
        assertFalse(KioskConfigStore.isContainmentState(KioskConfigStore.readState(context)))
        modeMarkerFault(true)
        try {
            assertFalse(ManagementModeStore.hasCommittedRemoteIntent(context))
            Robolectric.buildActivity(KioskHostActivity::class.java).setup().use { host ->
                assertFalse(host.get().isFinishing)
            }
        } finally {
            modeMarkerFault(false)
        }
    }

    /** A relock marker that cannot be read is an owed restore, never an absent one. */
    @Test fun anUnreadableRelockMarkerStillGetsTheFloor() {
        assertTrue(AdminRelockFloor.markerPrefs(context).edit()
            .putString(PreferencesOfflineAdminWindows.MARKER_PENDING, "unreadable").commit())
        assertTrue(AdminRelockFloor.pending(context))
        // The kiosk parts need a readable marker.
        assertFalse(AdminRelockFloor.kioskOwed(context))
        owedLockedBoot()
        assertRestrictionFloor()
    }

    @Test fun anotherBroadcastIsIgnored() {
        openWindow(OfflineAdmin.Scope.KIOSK)
        AdminRelockBootReceiver().onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
        PolicyReconciliationCoordinator.callOnPolicyThread(Supplier { })
        assertNull(AdminRelockBootReceiver.lastOutcome)
        assertFalse(restricted(UserManager.DISALLOW_FACTORY_RESET))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
    }
}
