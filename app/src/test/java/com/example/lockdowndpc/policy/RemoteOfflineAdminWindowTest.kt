package com.example.lockdowndpc.policy

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.content.pm.ResolveInfo
import android.os.UserManager
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskHostActivity
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.DocumentType
import com.example.lockdowndpc.remote.MemoryOfflineAdminWindows
import com.example.lockdowndpc.remote.OfflineAdmin
import com.example.lockdowndpc.remote.OfflineAdminWindow
import com.example.lockdowndpc.remote.PreferencesOfflineAdminWindows
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.Shadows

/**
 * The offline administrator window through the real projection and policy pass:
 * it leaves the fleet kiosk and relaxes only the scoped controls, and the first
 * pass at its deadline brings the kiosk and the controls back. The code itself is
 * covered by OfflineAdminTest; here the window is written directly.
 */
class RemoteOfflineAdminWindowTest : RemotePassFixture() {
    private val school: JsonObject = mapOf(
        "mode" to "MULTI_SITE",
        "sites" to listOf(mapOf("label" to "TEST ONLY", "url" to "https://kiosk.example.org/")),
    )
    private val windows = MemoryOfflineAdminWindows()
    private var now = RemoteTime(3, 1_000)

    private fun hostResolvesHome() {
        val info = ResolveInfo()
        info.activityInfo = ActivityInfo().apply {
            packageName = context.packageName
            name = KioskHostActivity::class.java.name
        }
        Shadows.shadowOf(context.packageManager).addResolveInfoForIntent(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), info)
    }

    private fun engine() = RemoteEngine(harness.journal, f.schema, projection, f::mac,
        adminWindows = windows, clock = { now })

    private fun open(scopes: Set<OfflineAdmin.Scope>, minutes: Int = 30) = assertTrue(windows.write(
        OfflineAdminWindow(scopes, minutes, target().sha256, now.boot, now.elapsed,
            now.elapsed + minutes * 60_000L)))

    private fun projectedPass(engine: RemoteEngine): RemoteEngine.Pass = onPolicyThread { engine.ensureProjected() }

    @Test fun aWindowLeavesTheKioskAndTheDeadlineBringsItBack() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        val debuggingBefore = SystemPolicyStore.isRequested(context, SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB)
        val engine = engine()

        open(OfflineAdmin.Scope.entries.toSet())
        assertTrue(errors().toString(), projectedPass(engine).applied)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        // The home filter's own floor still holds the app controls, so its VPN cannot be force-stopped.
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
        // Never touched by a window: the debugging control stays as the policy set it.
        assertEquals(debuggingBefore, SystemPolicyStore.isRequested(context, SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB))
        // The temporary policy has no committed verification record.
        assertNull(engine.state.verified)
        assertTrue(engine.state.overrides.isEmpty())

        now = RemoteTime(3, 1_000 + 30 * 60_000L)
        assertTrue(errors().toString(), projectedPass(engine).verified)
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
    }

    @Test fun scopedControlsComeBackAfterAReboot() {
        commit(policy(filter = null, extra = mapOf("systemControls" to mapOf("wifi_configuration" to true))))
        assertVerified()
        val settingsBefore = SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS)
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        val engine = engine()
        open(setOf(OfflineAdmin.Scope.WIFI, OfflineAdmin.Scope.SETTINGS), minutes = 5)
        assertTrue(errors().toString(), projectedPass(engine).applied)
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
        // A reboot closes it: the next pass enforces the committed policy again.
        now = RemoteTime(4, 10)
        assertTrue(errors().toString(), projectedPass(engine).verified)
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        assertEquals(settingsBefore, SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
    }

    @Test fun aReanchoredDeviceRestoresItsKioskAfterARestartDuringTheWindow() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        // A legacy re-anchored snapshot has a verified generation, but no separate flag yet.
        harness = f.harness(harness.engine.state.copy(verified = target(),
            reanchorFloors = DocumentType.entries.associateWith { 0L }), projection)
        assertTrue(harness.engine.kioskRecoveryAvailable)
        open(setOf(OfflineAdmin.Scope.KIOSK))
        assertTrue(projectedPass(engine()).applied)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertNull(verified())
        harness.restart()
        assertTrue(harness.engine.kioskRecoveryAvailable)

        now = RemoteTime(now.boot, requireNotNull(windows.read()).expires)
        assertTrue(errors().toString(), projectedPass(engine()).verified)
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
    }

    @Test fun aLegacyWindowCanRestoreAReanchoredKioskWithTheDurableRemoteMode() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        open(setOf(OfflineAdmin.Scope.KIOSK))
        assertTrue(projectedPass(engine()).applied)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        harness = f.harness(harness.engine.state.copy(
            reanchorFloors = DocumentType.entries.associateWith { 0L }), projection)
        assertTrue(ManagementModeStore.commitRemote(context))
        val restarted = RemoteEngine(harness.journal, f.schema, projection, f::mac,
            recoveredModeReady = { ManagementModeStore.read(context) == ManagementMode.REMOTE },
            adminWindows = windows, clock = { now })
        RemotePolicyRuntime.setKioskRecoveryForTests { restarted.kioskRecoveryAvailable }
        assertNull(restarted.state.verified)
        assertFalse(restarted.state.reanchorPolicyVerified)

        now = RemoteTime(now.boot, requireNotNull(windows.read()).expires)
        assertTrue(errors().toString(), projectedPass(restarted).verified)
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(restarted.state.reanchorPolicyVerified)
    }

    @Test fun aJournalFaultDuringRelockRestoresTheLocalFloor() {
        openWindowWithRelaxedControls()
        harness.damageJournal(null)
        val restarted = engine()

        assertTrue(restarted.needsAdminRelock(now, deadline = true))
        val pass = projectedPass(restarted)
        assertFalse(pass.verified)
        assertEquals("journal-lost", pass.failure?.code)
        assertLocalFloor()
        assertTrue(restarted.needsAdminRelock(now, deadline = true))
    }

    @Test fun aRelockWithoutReplacementPolicyRestoresTheLocalFloor() {
        openWindowWithRelaxedControls()
        harness = f.harness(harness.engine.state.copy(policy = null, verified = null,
            reanchorFloors = DocumentType.entries.associateWith { 0L }), projection)
        val restarted = engine()

        val pass = projectedPass(restarted)
        assertFalse(pass.verified)
        assertEquals("remote-policy-unavailable", pass.failure?.code)
        assertLocalFloor()
        assertTrue(restarted.needsAdminRelock(now, deadline = true))
    }

    /** The strict local floor after a kiosk-scope window also brings back lock task and the kiosk HOME. */
    @Test fun aJournalFaultAfterAKioskWindowRestoresTheKioskContainment() {
        hostResolvesHome()
        commit(policy(extra = mapOf("kiosk" to school)))
        assertVerified()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        // The runtime's store: the relock marker lives in device-protected storage.
        val durable = PreferencesOfflineAdminWindows(
            context.getSharedPreferences(PreferencesOfflineAdminWindows.PREFS, Context.MODE_PRIVATE),
            relockMarker = AdminRelockFloor.markerPrefs(context))
        fun durableEngine() = RemoteEngine(harness.journal, f.schema, projection, f::mac,
            adminWindows = durable, clock = { now })
        assertTrue(durable.write(OfflineAdminWindow(setOf(OfflineAdmin.Scope.KIOSK), 30, target().sha256,
            now.boot, now.elapsed, now.elapsed + 30 * 60_000L)))
        assertTrue(errors().toString(), projectedPass(durableEngine()).applied)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertTrue(AdminRelockFloor.kioskOwed(context))
        // An open window is not held: the kiosk is off on purpose.
        assertFalse(AdminRelockFloor.holdsKiosk(context))

        harness.damageJournal(null)
        now = RemoteTime(now.boot, now.elapsed + 30 * 60_000L)
        val pass = projectedPass(durableEngine())
        assertFalse(pass.verified)
        assertEquals("journal-lost", pass.failure?.code)
        assertLocalFloor()
        assertTrue(dpm.isLockTaskPermitted(context.packageName))
        assertTrue(KioskConfigStore.isHomeRegistered(context))
        assertTrue(kioskIsHome())
        assertTrue(AdminRelockFloor.holdsKiosk(context))
        assertTrue(AdminRelockFloor.pending(context))
    }

    private fun kioskIsHome(): Boolean {
        val filters = mutableListOf<IntentFilter>()
        val activities = mutableListOf<ComponentName>()
        Shadows.shadowOf(context.packageManager).getPersistentPreferredActivities(filters, activities, context.packageName)
        val host = ComponentName(context.packageName, KioskHostActivity::class.java.name)
        return activities.indices.any { activities[it] == host && filters[it].hasCategory(Intent.CATEGORY_HOME) }
    }

    private fun openWindowWithRelaxedControls() {
        commit(policy(filter = null, extra = mapOf("systemControls" to mapOf(
            "wifi_configuration" to true, "app_control_settings" to true))))
        assertVerified()
        open(setOf(OfflineAdmin.Scope.WIFI, OfflineAdmin.Scope.SETTINGS))
        assertTrue(errors().toString(), projectedPass(engine()).applied)
        assertFalse(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertFalse(restricted(UserManager.DISALLOW_APPS_CONTROL))
        now = RemoteTime(now.boot, requireNotNull(windows.read()).expires)
    }

    private fun assertLocalFloor() {
        assertTrue(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertTrue(restricted(UserManager.DISALLOW_APPS_CONTROL))
        assertTrue(restricted(UserManager.DISALLOW_FACTORY_RESET))
        assertTrue(restricted(UserManager.DISALLOW_SAFE_BOOT))
    }

    private fun applyScope(scope: OfflineAdmin.Scope) {
        hostResolvesHome()
        commit(policy(filter = null, extra = mapOf("kiosk" to school, "systemControls" to mapOf(
            "factory_reset" to false, "safe_boot" to false, "app_control_settings" to true,
            "developer_options_and_adb" to true))))
        assertVerified()
        open(setOf(scope))
        assertTrue(errors().toString(), projectedPass(engine()).applied)
        assertTrue(restricted(UserManager.DISALLOW_FACTORY_RESET))
        assertTrue(restricted(UserManager.DISALLOW_SAFE_BOOT))
        assertTrue(restricted(UserManager.DISALLOW_DEBUGGING_FEATURES))
    }

    private fun restricted(name: String): Boolean = dpm.getUserRestrictions(admin).getBoolean(name)

    @Test fun kioskScopeKeepsTheStudentControls() {
        applyScope(OfflineAdmin.Scope.KIOSK)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertTrue(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertTrue(restricted(UserManager.DISALLOW_APPS_CONTROL))
    }

    @Test fun wifiScopeKeepsTheKioskAndOtherControls() {
        applyScope(OfflineAdmin.Scope.WIFI)
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertFalse(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertTrue(restricted(UserManager.DISALLOW_APPS_CONTROL))
    }

    @Test fun settingsScopeKeepsTheKioskAndOtherControls() {
        applyScope(OfflineAdmin.Scope.SETTINGS)
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context))
        assertTrue(restricted(UserManager.DISALLOW_CONFIG_WIFI))
        assertFalse(restricted(UserManager.DISALLOW_APPS_CONTROL))
    }

    /** The build gate is off: no offline administrator entry point reaches the journal. */
    @Test fun gateOffRefusesTheOfflineAdminEntryPoints() {
        RemoteTestGate.open(false)
        org.junit.Assume.assumeFalse(RemoteEnrolmentGate.permits())
        val unavailable = RemotePolicyApplier.UNAVAILABLE
        assertEquals(unavailable, RemotePolicyRuntime.adminStatus(context).failure?.code)
        val result = RemotePolicyRuntime.redeemAdminCode(context, "0".repeat(OfflineAdmin.CODE_CHARS))
        assertEquals(RemoteEngine.AdminOutcome.REFUSED, result.outcome)
        assertEquals(unavailable, result.failure?.code)
        assertNull(RemotePolicyRuntime.endAdminWindow(context))
        assertTrue(context.getSharedPreferences(RemotePolicyRuntime.JOURNAL_PREFS, Context.MODE_PRIVATE).all.isEmpty())
    }
}
