package com.example.lockdowndpc.policy

import android.app.admin.DevicePolicyManager
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.CancellationSignal
import com.example.lockdowndpc.health.DeviceHealthSnapshot
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.Refused
import com.example.lockdowndpc.remote.RemoteFailure
import com.example.lockdowndpc.remote.RemoteOverride
import java.net.InetAddress
import java.util.concurrent.Executor
import java.util.function.BiPredicate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowNetworkCapabilities

/** PR5: the light family filter in a signed fleet policy, and its status in the signed report. */
@Config(shadows = [RemoteFamilyFilterTest.Resolver::class])
class RemoteFamilyFilterTest : RemotePassFixture() {
    @Implements(DnsResolver::class)
    class Resolver {
        @Implementation
        fun query(
            network: Network, domain: String, flags: Int, executor: Executor,
            cancellation: CancellationSignal, callback: DnsResolver.Callback<List<InetAddress>>
        ) {
            val connectivity = RuntimeEnvironment.getApplication().getSystemService(ConnectivityManager::class.java)
            assertEquals(connectivity.activeNetwork, network)
            executor.execute { callback.onAnswer(listOf(InetAddress.getLoopbackAddress()), 0) }
        }
    }

    private fun connectDefaultResolver(transport: Int = NetworkCapabilities.TRANSPORT_WIFI) {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val network = requireNotNull(connectivity.activeNetwork)
        val shadow = shadowOf(connectivity)
        val capabilities = ShadowNetworkCapabilities.newInstance()
        shadowOf(capabilities).addTransportType(transport)
        shadow.setNetworkCapabilities(network, capabilities)
        shadow.setLinkProperties(network, LinkProperties().apply {
            setDnsServers(listOf(InetAddress.getLoopbackAddress()))
        })
    }

    private fun familyDns(vararg extra: Pair<String, Any?>): JsonObject =
        mapOf("filter" to mapOf("familyDns" to mapOf("enabled" to true, "host" to HOST) + extra))

    private fun refusal(policy: JsonObject): RemoteFailure? = try {
        projection.validate(policy)
        null
    } catch (refused: Refused) {
        refused.failure
    }

    /** The fleet policy's family filter is stored, applied and read back by the strict remote pass. */
    @Test fun familyFilterIsProjectedAppliedAndReadBack() {
        commit(policy(filter = null, extra = familyDns()))
        assertVerified()
        val stored = FamilyFilterStore.read(context)
        assertTrue(stored.enabled())
        assertEquals(HOST, stored.host())
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.privateDnsMode)
        assertEquals(HOST, device.privateDnsHost)
        assertEquals(FamilyFilter.Outcome.APPLIED, FamilyFilterStore.readLastOutcome(context))
        // The family filter's anti-bypass floor applies in a remote pass as locally.
        FamilyFilter.FLOOR.forEach { assertTrue(it.storageKey(), SystemPolicyStore.isRequested(context, it)) }

        // A changed Private DNS is put back by the next pass and read back again.
        device.privateDnsHost = "other.example.org"
        assertVerified()
        assertEquals(HOST, device.privateDnsHost)

        // network-off turns the whole network filter off, the family DNS filter included.
        connectDefaultResolver()
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))
        assertVerified()
        assertFalse(FamilyFilterStore.isEnabled(context))
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.privateDnsMode)
    }

    /** A Private DNS the device does not keep makes the pass unverified. */
    @Test fun privateDnsThatDoesNotReadBackIsUnverified() {
        device.ignorePrivateDnsHost = true
        commit(policy(filter = null, extra = familyDns()))
        assertFalse(pass().verified)
        assertTrue(errors().toString(), "family-filter:dns-readback-mismatch" in errors())
        assertEquals(previous, verified())
        device.ignorePrivateDnsHost = false
        assertVerified()
    }

    @Test fun networkOffReadsBackTheLegacyPrivateDnsPinWithoutChrome() {
        // A DNS-only route could have left a pin after its configuration was removed.
        commit(policy(filter = null, extra = familyDns()))
        assertFalse(FamilyFilterStore.wasAppliedOnDevice(context))
        assertFalse(FamilyFilter.android(dpm, admin, context.packageManager).chromeInstalled())
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = FamilyFilter.DEFAULT_HOST
        device.ignorePrivateDnsAutomatic = true
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

        assertFalse(pass().verified)
        assertTrue(errors().toString(), "home-filter:private-dns-clear-unverified" in errors())
        assertEquals(FamilyFilter.DEFAULT_HOST, device.privateDnsHost)
        assertEquals(previous, verified())

        device.ignorePrivateDnsAutomatic = false
        // The DNS reset stays pending across passes even after the specifier is gone.
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val network = requireNotNull(connectivity.activeNetwork)
        shadowOf(connectivity).setLinkProperties(network, LinkProperties())
        assertFalse(pass().verified)
        assertTrue(errors().toString(), "home-filter:dns-resolution-unverified" in errors())
        assertNull(device.privateDnsHost)
        assertEquals(previous, verified())

        connectDefaultResolver()
        assertVerified()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.privateDnsMode)
        assertNull(device.privateDnsHost)
        assertEquals(target(), verified())
    }

    @Test fun networkOffClearsTheStoredFilterSpecifierEvenInAutomaticMode() {
        commit(policy(filter = null, extra = familyDns()))
        assertVerified()
        val lastVerified = verified()
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC
        device.ignorePrivateDnsAutomatic = true
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

        assertFalse(pass().verified)
        assertTrue(errors().toString(), "home-filter:private-dns-clear-unverified" in errors())
        assertEquals(HOST, device.privateDnsHost)
        assertEquals(lastVerified, verified())

        device.ignorePrivateDnsAutomatic = false
        connectDefaultResolver()
        assertVerified()
        assertNull(device.privateDnsHost)
    }

    @Test fun aPolicyMatchAloneDoesNotOwnPrivateDns() {
        commit(policy(filter = null, extra = familyDns()))
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = HOST
        // Project and verify the existing setting without writing a pin.
        assertVerified()
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

        assertVerified()
        assertEquals(HOST, device.privateDnsHost)
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.privateDnsMode)

        // The legacy exception also requires provider-hostname mode.
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC
        device.privateDnsHost = FamilyFilter.DEFAULT_HOST
        assertVerified()
        assertEquals(FamilyFilter.DEFAULT_HOST, device.privateDnsHost)
    }

    @Test fun replacementRetriesBothNetworkCleanupObligations() {
        commit(policy(filter = null, extra = familyDns()))
        assertVerified()
        val route = FamilyFilter.tailscaleRoute("Ttest", HomeFilterPolicy.DEFAULT_LOGIN_URL, "Fixture", "")
        val dnsSetting = "UseTailscaleDNSSettings"
        assertTrue(HomeFilterStore.projectRemote(context, HomeFilterPolicy.Settings(route, true, null, false)))
        dpm.setApplicationRestrictions(admin, route.vpnPackage(), Bundle().apply { putString(dnsSetting, "always") })
        device.ignorePrivateDnsAutomatic = true
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))
        assertFalse(pass().verified)
        assertEquals(HOST, FamilyFilterStore.pendingPrivateDnsHost(context))
        assertEquals("never", dpm.getApplicationRestrictions(admin, route.vpnPackage()).getString(dnsSetting))

        val replacement = committed(policy(filter = null))
        assertTrue(harness.journal.save(harness.engine.state.copy(policy = replacement, overrides = emptySet())))
        connectDefaultResolver()
        device.ignorePrivateDnsAutomatic = false
        device.ignoreManagedConfigWrite = BiPredicate { pkg, restrictions ->
            pkg == route.vpnPackage() && !restrictions.containsKey(dnsSetting)
        }
        assertFalse(pass().verified)
        assertNull(device.privateDnsHost)
        assertEquals(HOST, FamilyFilterStore.pendingPrivateDnsHost(context))
        assertEquals("never", dpm.getApplicationRestrictions(admin, route.vpnPackage()).getString(dnsSetting))

        device.ignoreManagedConfigWrite = BiPredicate { _, _ -> false }
        assertVerified()
        assertNull(FamilyFilterStore.pendingPrivateDnsHost(context))
        assertFalse(dpm.getApplicationRestrictions(admin, route.vpnPackage()).containsKey(dnsSetting))
    }

    @Test fun aWorkingVpnCanBeTheDefaultDuringFamilyOnlyRecovery() {
        commit(policy(filter = null, extra = familyDns()))
        assertVerified()
        connectDefaultResolver(NetworkCapabilities.TRANSPORT_VPN)
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

        assertVerified()
        assertNull(dpm.getAlwaysOnVpnPackage(admin))
        assertNull(device.privateDnsHost)
    }

    @Test fun networkOffPreservesAnUnrelatedPrivateDnsProviderAfterFamilyFilterWasApplied() {
        commit(policy(filter = null, extra = familyDns()))
        assertVerified()
        assertTrue(FamilyFilterStore.wasAppliedOnDevice(context))
        val unrelated = FamilyFilter.FAMILY_FILTER_HOST.takeUnless { it == HOST } ?: FamilyFilter.ADULT_FILTER_HOST
        device.privateDnsHost = unrelated
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

        assertVerified()
        assertFalse(FamilyFilterStore.isEnabled(context))
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.privateDnsMode)
        assertEquals(unrelated, device.privateDnsHost)
    }

    @Test fun lightProfileIsRefusedAndStandardIsCarried() {
        assertEquals(RemoteFailure(RemotePolicyProjection.LIGHT_UNSUPPORTED, "/policy/profile"),
            refusal(policy(filter = null, extra = familyDns() + ("profile" to "light"))))
        assertNull(refusal(policy(filter = null, extra = familyDns() + ("profile" to "standard"))))
        commit(policy(filter = null, extra = familyDns() + ("profile" to "standard")))
        assertVerified()
        assertFalse(LightProfileStore.isEnabled(context))
    }

    @Test fun familyFilterAndTheFullHomeFilterAreExclusive() {
        // policy() carries the full home filter (proxy) by default.
        assertEquals(RemoteFailure("doc-field-invalid", "/policy/filter/familyDns"), refusal(policy(extra = familyDns())))
        // Off, the family section may sit next to the full filter.
        assertNull(refusal(policy(extra = mapOf("filter" to mapOf("familyDns" to mapOf("enabled" to false))))))
    }

    /** The Tailscale route of the family filter becomes the DNS-only home filter, as locally. */
    @Test fun tailscaleRouteIsProjectedAsTheDnsOnlyHomeFilter() {
        val route = mapOf("tailnet" to "Ttest1", "loginUrl" to "https://login.example.org",
            "organization" to "TEST ONLY")
        commit(policy(filter = null, extra = familyDns("macDns" to MAC, "onMacDown" to "closed", "tailscale" to route)))
        pass()
        val stored = requireNotNull(HomeFilterController.readStored(context))
        assertTrue(stored.enabled())
        assertTrue(stored.config().dnsOnly())
        assertEquals(HomeFilterPolicy.DEFAULT_VPN_PACKAGE, stored.config().vpnPackage())
        assertEquals(FamilyFilter.OnMacDown.CLOSED, FamilyFilterStore.read(context).onMacDown())
        assertEquals(MAC, FamilyFilterStore.read(context).macDns())
    }

    /** `health.familyFilter` in the signed report: the agreed names, DNS names only, never an address. */
    @Test fun reportCarriesTheFamilyFilterWithoutAddresses() {
        val snapshot = DeviceHealthSnapshot.FamilyFilter(true, HOST, "THROUGH_MAC",
            DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, MAC, false, "DOWN", "true", true)
        val report = RemoteHealthReport.familyFilter(snapshot, "closed")
        assertEquals(setOf("enabled", "host", "outcome", "privateDnsMode", "privateDnsHost", "light", "macDnsState",
            "systemDnsFiltered", "vpnConnected", "macDownMode"), report.keys)
        assertEquals(HOST, report["host"])
        assertEquals("", report["privateDnsHost"])
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME.toLong(), report["privateDnsMode"])
        assertEquals("closed", report["macDownMode"])
        assertFalse(report.values.any { it.toString().contains("100.101") })
        assertEquals("", RemoteHealthReport.dnsName("9.9.9.9"))
        assertEquals("", RemoteHealthReport.dnsName("fd7a::1"))
        assertEquals("family-dns.example.org", RemoteHealthReport.dnsName("Family-DNS.Example.org."))
        assertEquals("UNKNOWN", RemoteHealthReport.familyFilter(DeviceHealthSnapshot.FamilyFilter(
            false, "", "bad token!", -1, "", false, "x y", "maybe", false), "unknown")["outcome"])
        assertEquals(mapOf("enabled" to false, "mode" to "UNKNOWN"), RemoteHealthReport.homeFilter(null as HomeFilterPolicy.Settings?))
        assertEquals("OFF", RemoteHealthReport.homeFilter(HomeFilterPolicy.Settings.OFF)["mode"])
    }

    private companion object {
        const val HOST = "family-dns.example.org"
        // TEST ONLY: an address in Tailscale's range, not anyone's Mac.
        const val MAC = "100.101.102.103"
    }
}
