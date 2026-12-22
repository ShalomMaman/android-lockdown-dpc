package com.example.lockdowndpc.kiosk

import android.app.ActivityManager
import android.content.ComponentName
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.os.PersistableBundle
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import com.example.lockdowndpc.admin.LockdownAdminReceiver
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState
import com.example.lockdowndpc.policy.AuditEvent
import com.example.lockdowndpc.policy.AuditLog
import com.example.lockdowndpc.wifi.SecurityAwareFakeWifi
import com.example.lockdowndpc.wifi.WifiNetworkSpec
import com.example.lockdowndpc.policy.ManagementModeFixture
import com.example.lockdowndpc.policy.ManagementModeStore
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.security.AdminSession
import com.example.lockdowndpc.wifi.WifiNetworks
import com.example.lockdowndpc.wifi.WifiProvisioningExtras
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowNetworkInfo

/**
 * `kiosk.wifiAccess: "open"`: anyone at a kiosk in lock task may join any Wi-Fi
 * network without a PIN, under the local PIN and under remote management alike,
 * online or offline. `"approved"` (the default) keeps today's behaviour.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32])
class KioskOpenWifiTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val site = KioskSite("School", "https://school.example.org/")
    private val config = KioskConfig.multiSite(listOf(site), emptyList())
    private val added = mutableListOf<String>()

    @Before
    fun fakeAdder() {
        assertTrue(Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 1))
        KioskWifi.install { _, network, _ ->
            added += network.ssid()
            KioskWifi.Outcome(true, "added")
        }
    }

    @After
    fun restore() {
        KioskWifi.install(null)
        AdminSession.lock()
        RemotePolicyRuntime.setKioskRecoveryForTests(null)
    }

    @Test
    fun underTheLocalPinTheEntryFollowsWifiAccessAndLockTaskOnly() = gating(remote = false)

    @Test
    fun underRemoteManagementTheEntryFollowsWifiAccessAndLockTaskOnly() = gating(remote = true)

    private fun gating(remote: Boolean) {
        mode(remote)
        assertTrue(KioskConfigStore.writeConfig(context, config, config.siteUrl(), KioskState.ACTIVE))
        for (access in KioskPresentation.WifiAccess.values()) {
            // kiosk.adminControls: false does not hide it: a fleet policy cannot set that local field.
            for (controls in listOf(KioskPresentation.Controls.DEFAULT,
                KioskPresentation.Controls(false, null, null))) {
                assertTrue(KioskConfigStore.writePresentation(context,
                    KioskPresentation.DEFAULT.withControls(controls).withWifiAccess(access)))
                for (lockTask in listOf(ActivityManager.LOCK_TASK_MODE_NONE, ActivityManager.LOCK_TASK_MODE_LOCKED,
                    ActivityManager.LOCK_TASK_MODE_PINNED)) {
                    lockTask(lockTask)
                    for (up in listOf(true, false)) {
                        network(up)
                        val expected = access == KioskPresentation.WifiAccess.OPEN &&
                            lockTask != ActivityManager.LOCK_TASK_MODE_NONE
                        assertEquals("$access remote=$remote lockTask=$lockTask online=$up",
                            expected, KioskAdminControls.openWifiAvailable(context,
                                KioskConfigStore.readPresentation(context)))
                    }
                }
            }
        }
        // A kiosk that no longer holds the device offers nothing, even with open access in lock task.
        assertTrue(KioskConfigStore.writePresentation(context,
            KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.OPEN)))
        lockTask(ActivityManager.LOCK_TASK_MODE_LOCKED)
        assertTrue(KioskConfigStore.writeConfig(context, config, config.siteUrl(), KioskState.ARMED))
        assertFalse(KioskAdminControls.openWifiAvailable(context, KioskConfigStore.readPresentation(context)))
    }

    @Test
    fun anOpenAddNeedsNoPinIsRecheckedAndIsAuditedWithoutThePassword() {
        mode(remote = true)
        assertTrue(KioskConfigStore.writeConfig(context, config, config.siteUrl(), KioskState.ACTIVE))
        lockTask(ActivityManager.LOCK_TASK_MODE_LOCKED)
        val network = KioskWifi.Network("בית ספר", KioskWifi.Security.WPA2, true)

        // Approved access (the default): nothing is saved, whatever is typed.
        assertEquals(KioskAdminControls.OPEN_WIFI_CLOSED,
            KioskAdminControls.addOpenWifi(context, network, PASSPHRASE).code())
        assertEquals(emptyList<String>(), added)

        assertTrue(KioskConfigStore.writePresentation(context,
            KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.OPEN)))
        val outcome = KioskAdminControls.addOpenWifi(context, network, PASSPHRASE)
        assertTrue(outcome.code, outcome.added())
        assertEquals(listOf("בית ספר"), added)
        // No administrator session was opened for it.
        assertFalse(AdminSession.isUnlocked())
        assertFalse(KioskAdminControls.sessionLive(context))

        // Validated before the save, without echoing the password.
        val short = KioskAdminControls.addOpenWifi(context, network, "short")
        assertFalse(short.added())
        assertEquals(listOf("בית ספר"), added)

        val audit = AuditLog.formatted(context)
        assertTrue(audit, audit.contains("בית ספר"))
        assertTrue(audit, audit.contains("WPA2"))
        assertFalse(audit, audit.contains(PASSPHRASE))
        assertFalse(audit, audit.contains("short:"))
        // Every attempt is audited, the refused one included.
        assertEquals(3, openEntries())

        // Lock task gone: re-checked under the store lock before the save.
        lockTask(ActivityManager.LOCK_TASK_MODE_NONE)
        assertEquals(KioskAdminControls.OPEN_WIFI_CLOSED,
            KioskAdminControls.addOpenWifi(context, network, PASSPHRASE).code())
        assertEquals(1, added.size)
    }

    @Test
    fun anOpenAddNeverSavesOverANetworkTheSchoolApproved() {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        assertTrue(shadowOf(dpm).setDeviceOwner(LockdownAdminReceiver.componentName(context)))
        val extras = PersistableBundle().apply {
            putString(WifiProvisioningExtras.SSID, "School")
            putString(WifiProvisioningExtras.TYPE, "NONE")
        }
        val provisioning = Intent().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)
        assertEquals(KioskProvisioningSeed.Outcome.SEEDED,
            WifiNetworks.seedFromProvisioning(context, provisioning).outcome())

        // A wrong password typed at the tablet cannot replace the approved profile.
        for (security in KioskWifi.Security.values()) {
            val key = if (security == KioskWifi.Security.OPEN) "" else PASSPHRASE
            val outcome = KioskAdminControls.addWhileOpen(context, KioskWifi.Network("School", security, false), key)
            { true }
            assertEquals(security.name, KioskWifi.MANAGED_NETWORK, outcome.code())
        }
        assertEquals(emptyList<String>(), added)
        // Any other name is saved.
        assertTrue(KioskAdminControls.addWhileOpen(context,
            KioskWifi.Network("Library", KioskWifi.Security.OPEN, false), "") { true }.added())
        assertEquals(listOf("Library"), added)
    }

    @Test
    fun repeatedOpenAddsCannotPushTheSecurityLogOut() {
        AuditLog.append(context, AuditEvent.PIN_SET, "earlier PIN event")
        // The real save path, which writes its own Wi-Fi entry for every save.
        val wifi = SecurityAwareFakeWifi()
        KioskWifi.install { ctx, network, _ ->
            added += network.ssid()
            KioskWifi.saveFromSheet(ctx, wifi, WifiNetworkSpec(network.ssid(), WifiNetworkSpec.Security.NONE, false), null)
            KioskWifi.Outcome(true, "added")
        }
        val network = KioskWifi.Network("Cafe", KioskWifi.Security.OPEN, false)
        repeat(25) { KioskAdminControls.addWhileOpen(context, network, "") { true } }
        assertEquals(25, added.size)
        // The day's first ones are in the security log in full, with their saves'
        // own entries; the rest only count.
        assertEquals(OpenWifi.DAILY_LOG_CAP, openEntries())
        assertEquals(OpenWifi.DAILY_LOG_CAP, wifiEntries())
        // Outside a PIN-less action the save's entry is written as before.
        KioskWifi.saveFromSheet(context, wifi, WifiNetworkSpec("Hall", WifiNetworkSpec.Security.NONE, false), null)
        assertEquals(OpenWifi.DAILY_LOG_CAP + 1, wifiEntries())
        val audit = AuditLog.formatted(context)
        assertTrue(audit, audit.contains("earlier PIN event"))
        assertTrue(audit, audit.contains("25"))
    }

    @Test
    fun theLauncherShowsAWifiButtonAtAllTimesThatOpensThePickerWithoutAPin() =
        withOpenWifiHost(twoSites()) { host ->
            // Online: the status next to the battery is a button.
            host.onNetworkChanged()
            assertTrue(host.networkStatus.isClickable)
            host.networkStatus.performClick()
            assertTrue(host.adminSheet.openShowing())
            assertFalse(host.adminSheet.offlineShowing())
            assertFalse(AdminSession.isUnlocked())
            host.adminSheet.dismiss()

            // Offline: still the open picker, not the reconnect-only sheet.
            network(false)
            host.onNetworkChanged()
            assertTrue(host.networkStatus.isClickable)
            host.networkStatus.performClick()
            assertTrue(host.adminSheet.openShowing())
            host.adminSheet.dismiss()

            // Withdrawn: the click re-checks the stored offer and opens nothing.
            assertTrue(KioskConfigStore.writePresentation(context, KioskPresentation.DEFAULT))
            host.networkStatus.performClick()
            assertFalse(host.adminSheet.openShowing())
        }

    @Test
    fun thePageBannerFollowsConnectivityWithOpenWifi() = withOpenWifiHost(twoSites()) { host ->
        (host.tileGrid.getChildAt(0) as ViewGroup).getChildAt(0).performClick()
        shadowOf(host.webView).webViewClient.onPageCommitVisible(host.webView, site.url())

        assertEquals(KioskOfflineState.Phase.VISIBLE, host.offlineState.phase())
        assertEquals(View.GONE, host.offlineBanner.visibility)
        network(false)
        host.onNetworkChanged()
        assertEquals(View.VISIBLE, host.offlineBanner.visibility)
        assertTrue(host.offlineBanner.isClickable)
        network(true)
        host.onNetworkChanged()
        assertEquals(View.GONE, host.offlineBanner.visibility)
    }

    @Test
    fun aSiteWithoutALauncherOffersWifiAboveTheOnlinePage() =
        withOpenWifiHost(KioskConfig.singleSite(site.url())) { host ->
            shadowOf(host.webView).webViewClient.onPageCommitVisible(host.webView, site.url())
            assertEquals(View.GONE, host.offlineBanner.visibility)
            assertTrue(host.singleSiteWifiButton.isShown)
            val page = host.webView.parent as View
            assertEquals(host.singleSiteWifiButton.layoutParams.height,
                (page.layoutParams as FrameLayout.LayoutParams).topMargin)
            host.singleSiteWifiButton.performClick()
            assertTrue(host.adminSheet.openShowing())
        }

    private fun twoSites() = KioskConfig.multiSite(
        listOf(site, KioskSite("Library", "https://library.example.org/")), emptyList())

    private fun withOpenWifiHost(config: KioskConfig, check: (KioskHostActivity) -> Unit) {
        mode(remote = true)
        context.packageManager.setComponentEnabledSetting(ComponentName(context, KioskHostActivity::class.java),
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP)
        RemotePolicyRuntime.setKioskRecoveryForTests { true }
        network(true)
        Robolectric.buildActivity(KioskHostActivity::class.java).create().use { controller ->
            assertTrue(KioskConfigStore.writeConfig(context, config, config.siteUrl(), KioskState.ACTIVE))
            assertTrue(KioskConfigStore.writePresentation(context,
                KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.OPEN)))
            lockTask(ActivityManager.LOCK_TASK_MODE_LOCKED)
            controller.start().postCreate(null).resume().visible().topActivityResumed(true)
            check(controller.get())
        }
    }

    private fun wifiEntries(): Int = AuditLog.codes(context).count {
        it.code() == AuditEvent.WIFI_NETWORK_CHANGED.code() || it.code() == AuditEvent.WIFI_NETWORK_UNVERIFIED.code()
    }

    private fun openEntries(): Int =
        AuditLog.codes(context).count { it.code() == AuditEvent.KIOSK_WIFI_OPEN.code() }

    private fun mode(remote: Boolean) {
        if (remote) {
            ManagementModeFixture.seedRemoteMode(context)
        } else {
            assertTrue(ManagementModeStore.selectLocal(context))
        }
    }

    private fun lockTask(state: Int) {
        shadowOf(context.getSystemService(ActivityManager::class.java)).setLockTaskModeState(state)
    }

    private fun network(up: Boolean) {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val shadow = shadowOf(connectivity)
        shadow.setActiveNetworkInfo(if (up) ShadowNetworkInfo.newInstance(NetworkInfo.DetailedState.CONNECTED,
            ConnectivityManager.TYPE_WIFI, 0, true, NetworkInfo.State.CONNECTED) else null)
        if (up) {
            val capabilities = ShadowNetworkCapabilities.newInstance()
            shadowOf(capabilities).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            shadowOf(capabilities).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            shadow.setNetworkCapabilities(connectivity.activeNetwork, capabilities)
        }
    }

    private companion object {
        const val PASSPHRASE = "correct-horse-42"
    }
}
