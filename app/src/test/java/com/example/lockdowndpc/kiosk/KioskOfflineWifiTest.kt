package com.example.lockdowndpc.kiosk

import android.app.ActivityManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.net.wifi.WifiManager
import android.os.PersistableBundle
import android.view.View
import com.example.lockdowndpc.admin.LockdownAdminReceiver
import com.example.lockdowndpc.policy.ManagementMode
import com.example.lockdowndpc.policy.ManagementModeStore
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.wifi.WifiNetworks
import com.example.lockdowndpc.wifi.WifiProvisioningExtras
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
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowNetworkInfo
import org.robolectric.shadows.ShadowWifiManager

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32])
class KioskOfflineWifiTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val site = KioskSite("School", "https://school.example.org/")

    @Before
    fun saveApprovedProfile() {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        assertTrue(shadowOf(dpm).setDeviceOwner(LockdownAdminReceiver.componentName(context)))
        val extras = PersistableBundle().apply {
            putString(WifiProvisioningExtras.SSID, "School")
            putString(WifiProvisioningExtras.TYPE, "NONE")
        }
        val provisioning = Intent().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)
        assertEquals(KioskProvisioningSeed.Outcome.SEEDED,
            WifiNetworks.seedFromProvisioning(context, provisioning).outcome())
        assertEquals("School", KioskWifi.approved(context).single().ssid())
    }

    @Test
    @Config(shadows = [RadioReadWifiManager::class])
    fun eligibilityLostDuringTheRadioStateReadPreventsTurningItOn() {
        val wifi = context.getSystemService(WifiManager::class.java)
        val radio = Shadow.extract<RadioReadWifiManager>(wifi)
        radio.setWifiState(WifiManager.WIFI_STATE_DISABLED)
        val readsBeforeReconnect = radio.stateReads
        val enableAttemptsBeforeReconnect = radio.enableAttempts

        val result = KioskWifi.StoreReconnector().reconnect(context) {
            radio.stateReads == readsBeforeReconnect
        }

        assertEquals(OfflineWifi.NOT_ELIGIBLE, result.code())
        assertEquals(readsBeforeReconnect + 1, radio.stateReads)
        assertEquals(enableAttemptsBeforeReconnect, radio.enableAttempts)
    }

    @Test
    fun aLoadedRemoteSingleSiteOffersReconnectWhenConnectivityIsLost() {
        checkLoadedSiteReconnect(KioskConfig.singleSite(site.url()))
    }

    @Test
    fun aLoadedRemoteKioskWithOneTileOffersReconnectWhenConnectivityIsLost() {
        checkLoadedSiteReconnect(KioskConfig.multiSite(listOf(site), emptyList()))
    }

    private fun checkLoadedSiteReconnect(config: KioskConfig) {
        assertTrue(context.createDeviceProtectedStorageContext()
            .getSharedPreferences(ManagementModeStore.MARKER_PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(ManagementModeStore.MARKER_KEY, true).commit())
        assertTrue(context.getSharedPreferences(ManagementModeStore.MODE_PREFS, Context.MODE_PRIVATE)
            .edit().putString(ManagementModeStore.MODE_KEY, ManagementMode.REMOTE.name).commit())
        context.packageManager.setComponentEnabledSetting(ComponentName(context, KioskHostActivity::class.java),
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP)
        network(true)
        RemotePolicyRuntime.setKioskRecoveryForTests { true }
        try {
            assertTrue(RemotePolicyRuntime.kioskRecoveryAvailable(context))
            Robolectric.buildActivity(KioskHostActivity::class.java).create().use { controller ->
                // Set up the running kiosk without starting an asynchronous boot policy pass.
                assertTrue(KioskConfigStore.writeConfig(context, config, config.siteUrl(), KioskState.ACTIVE))
                shadowOf(context.getSystemService(ActivityManager::class.java))
                    .setLockTaskModeState(ActivityManager.LOCK_TASK_MODE_LOCKED)
                controller.start().postCreate(null).resume().visible().topActivityResumed(true)
                val host = controller.get()
                shadowOf(host.webView).webViewClient.onPageCommitVisible(host.webView, site.url())
                assertEquals(KioskOfflineState.Phase.VISIBLE, host.offlineState.phase())
                assertEquals(View.GONE, host.offlineBanner.visibility)

                network(false)
                host.onNetworkChanged()

                assertEquals(KioskOfflineState.Phase.VISIBLE, host.offlineState.phase())
                assertEquals(View.GONE, host.offlineView.visibility)
                assertTrue(host.offlineBanner.isShown)
                assertTrue(host.offlineBanner.isClickable)
                host.offlineBanner.performClick()
                assertTrue(host.adminSheet.offlineShowing())

                network(true)
                host.onNetworkChanged()
                assertFalse(host.adminSheet.offlineShowing())
                assertEquals(View.GONE, host.offlineBanner.visibility)

                // The click must still recheck the offer if connectivity returns before the UI refreshes.
                network(false)
                host.onNetworkChanged()
                assertTrue(host.offlineBanner.isClickable)
                network(true)
                host.offlineBanner.performClick()
                assertFalse(host.adminSheet.offlineShowing())
            }
        } finally {
            RemotePolicyRuntime.setKioskRecoveryForTests(null)
        }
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

    @Implements(WifiManager::class)
    class RadioReadWifiManager : ShadowWifiManager() {
        var stateReads = 0
            private set
        var enableAttempts = 0
            private set

        @Implementation
        override fun isWifiEnabled(): Boolean {
            stateReads++
            return super.isWifiEnabled()
        }

        @Implementation
        override fun setWifiEnabled(enabled: Boolean): Boolean {
            if (enabled) enableAttempts++
            return super.setWifiEnabled(enabled)
        }
    }
}
