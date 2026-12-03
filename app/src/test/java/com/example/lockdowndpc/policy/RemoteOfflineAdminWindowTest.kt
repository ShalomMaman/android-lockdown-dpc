package com.example.lockdowndpc.policy

import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ResolveInfo
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskHostActivity
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.MemoryOfflineAdminWindows
import com.example.lockdowndpc.remote.OfflineAdmin
import com.example.lockdowndpc.remote.OfflineAdminWindow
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
        OfflineAdminWindow(scopes, minutes, requireNotNull(harness.engine.state.policy).hash, now.boot, now.elapsed,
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
        assertTrue(errors().toString(), projectedPass(engine).verified)
        assertEquals(KioskState.OFF, KioskConfigStore.readState(context))
        assertFalse(dpm.isLockTaskPermitted(context.packageName))
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        // The home filter's own floor still holds the app controls, so its VPN cannot be force-stopped.
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
        // Never touched by a window: the debugging control stays as the policy set it.
        assertEquals(debuggingBefore, SystemPolicyStore.isRequested(context, SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB))
        // The generation did not move; the server's verified generation stays the committed one.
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
        assertTrue(errors().toString(), projectedPass(engine).verified)
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        assertFalse(SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
        // A reboot closes it: the next pass enforces the committed policy again.
        now = RemoteTime(4, 10)
        assertTrue(errors().toString(), projectedPass(engine).verified)
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.WIFI_CONFIGURATION))
        assertEquals(settingsBefore, SystemPolicyStore.isRequested(context, SystemPolicyControl.APP_CONTROL_SETTINGS))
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
