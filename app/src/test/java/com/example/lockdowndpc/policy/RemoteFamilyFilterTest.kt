package com.example.lockdowndpc.policy

import android.app.admin.DevicePolicyManager
import com.example.lockdowndpc.health.DeviceHealthSnapshot
import com.example.lockdowndpc.remote.Generation
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.Refused
import com.example.lockdowndpc.remote.ReleaseLedger
import com.example.lockdowndpc.remote.RemoteFailure
import com.example.lockdowndpc.remote.RemoteOverride
import com.example.lockdowndpc.remote.RemoteProjection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** PR5: the light family filter in a signed fleet policy, and its status in the signed report. */
class RemoteFamilyFilterTest : RemotePassFixture() {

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

    private fun networkOff() =
        assertTrue(harness.journal.save(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF))))

    /** A newer fleet policy: the journal clears every recovery override with it. */
    private fun replaceEndingTheOverride() = assertTrue(harness.journal.save(harness.engine.state.copy(
        policy = committed(policy(filter = null, extra = mapOf("filter" to mapOf("familyDns" to mapOf("enabled" to false))))),
        overrides = emptySet())))

    /** A Private DNS provider this app pinned, recorded as its own before the write. */
    private fun pinnedByThisApp(host: String) {
        assertTrue(FamilyFilterStore.recordOwnedPin(context, host))
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = host
    }

    /**
     * #159: a DNS-only route on a phone without Chrome. The route pins the public family host while
     * its tunnel is down, and the family filter never records an applied setting. network-off clears
     * that pin, reads back automatic mode with no stored provider, and leaves tunnel DNS off.
     */
    @Test fun networkOffClearsThePublicPinOfADnsOnlyRouteWithoutChrome() {
        val route = mapOf("tailnet" to "Ttest1", "loginUrl" to "https://login.example.org",
            "organization" to "TEST ONLY")
        commit(policy(filter = null, extra = familyDns("macDns" to MAC, "tailscale" to route)))
        pass()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.privateDnsMode)
        assertEquals(HOST, device.privateDnsHost)
        assertFalse(FamilyFilterStore.wasAppliedOnDevice(context))

        networkOff()
        assertVerified()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.privateDnsMode)
        assertNull(device.privateDnsHost)
        assertEquals("never", dpm.getApplicationRestrictions(admin, HomeFilterPolicy.DEFAULT_VPN_PACKAGE)
            .getString(HomeFilterPolicy.VPN_DNS))
        assertFalse(FamilyFilterStore.networkOffPending(context))
    }

    /** Ordinary passes leave a pin alone as before; network-off clears only a pin this app recorded. */
    @Test fun networkOffClearsOnlyAPinThisAppInstalled() {
        commit(policy(filter = null))
        pinnedByThisApp(HOST)
        assertVerified()
        assertEquals(HOST, device.privateDnsHost)

        networkOff()
        assertVerified()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.privateDnsMode)
        assertNull(device.privateDnsHost)

        // A provider configured by someone else, even one this app once used, is kept.
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = HOST
        assertVerified()
        assertEquals(HOST, device.privateDnsHost)
        assertFalse(FamilyFilterStore.networkOffPending(context))
    }

    /** A pin from before the ownership record: the built-in provider counts as this app's. */
    @Test fun withoutARecordTheBuiltInProviderIsCleared() {
        commit(policy(filter = null))
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = FamilyFilter.ADULT_FILTER_HOST
        assertVerified()
        networkOff()
        assertVerified()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.privateDnsMode)
        assertNull(device.privateDnsHost)
    }

    /** Without a record, any other provider is someone else's and is kept. */
    @Test fun withoutARecordAnotherProviderIsKept() {
        commit(policy(filter = null))
        device.privateDnsMode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
        device.privateDnsHost = "resolver.example.net"
        assertVerified()
        networkOff()
        assertVerified()
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.privateDnsMode)
        assertEquals("resolver.example.net", device.privateDnsHost)
    }

    /**
     * The obligation is recorded before the pass changes anything. A pass that stops there, then a
     * newer policy without the override, still ends with the pin cleared and read back.
     */
    @Test fun anInterruptedNetworkOffIsFinishedByTheReplacementPolicy() {
        commit(policy(filter = null))
        assertVerified()
        pinnedByThisApp(HOST)
        val stopped = object : RemoteProjection by projection {
            override fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger) = false
        }
        harness = f.harness(harness.engine.state.copy(overrides = setOf(RemoteOverride.NETWORK_OFF)), stopped)
        assertFalse(pass().verified)
        assertTrue(FamilyFilterStore.networkOffPending(context))
        assertEquals(HOST, device.privateDnsHost)

        harness = f.harness(harness.engine.state, projection)
        replaceEndingTheOverride()
        assertVerified()
        assertNull(device.privateDnsHost)
        assertFalse(FamilyFilterStore.networkOffPending(context))
    }

    /** A release Android does not keep stays owed across a replacement policy until it reads back. */
    @Test fun aPrivateDnsReleaseThatDoesNotReadBackSurvivesAReplacementPolicy() {
        commit(policy(filter = null))
        assertVerified()
        pinnedByThisApp(HOST)
        device.ignorePrivateDnsAutomatic = true
        networkOff()
        assertFalse(pass().verified)
        assertTrue(errors().toString(), "home-filter:private-dns-release-unverified" in errors())

        replaceEndingTheOverride()
        assertFalse(pass().verified)
        assertTrue(FamilyFilterStore.networkOffPending(context))
        assertEquals(HOST, device.privateDnsHost)

        device.ignorePrivateDnsAutomatic = false
        assertVerified()
        assertNull(device.privateDnsHost)
        assertFalse(FamilyFilterStore.networkOffPending(context))
    }

    /** A replacement that turns the family filter back on owns Private DNS again, and the obligation ends. */
    @Test fun aReplacementFamilyFilterEndsTheObligation() {
        commit(policy(filter = null))
        assertVerified()
        pinnedByThisApp("old.example.org")
        device.ignorePrivateDnsAutomatic = true
        networkOff()
        assertFalse(pass().verified)
        device.ignorePrivateDnsAutomatic = false

        assertTrue(harness.journal.save(harness.engine.state.copy(
            policy = committed(policy(filter = null, extra = familyDns())), overrides = emptySet())))
        assertVerified()
        assertEquals(HOST, device.privateDnsHost)
        assertFalse(FamilyFilterStore.networkOffPending(context))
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
