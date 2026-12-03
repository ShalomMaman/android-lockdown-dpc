package com.example.lockdowndpc.policy

import com.example.lockdowndpc.remote.Generation
import com.example.lockdowndpc.remote.JournalState
import com.example.lockdowndpc.remote.ReleaseLedger
import com.example.lockdowndpc.remote.RemoteFixtures
import com.example.lockdowndpc.remote.RemoteProjection
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.remote.items
import java.util.function.BooleanSupplier
import java.util.function.Predicate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RemotePolicyReadbackTest {
    private val f = RemoteFixtures
    private val filter = HomeFilterPolicy.Settings(
        HomeFilterPolicy.Config("org.example.vpn", "https://filter.example/proxy.pac", "",
            HomeFilterPolicy.Routing("Tfixture", "https://example.org", "exit", "Fixture"), null),
        true, null, false
    )

    @Test fun everyReadBackVectorUsesActualProtectionAndVisibilityChecks() {
        for (raw in f.vectors("journal").items("readBackCases")) {
            val case = raw.asObject()
            val target = case["target"] as? String ?: "policy-5"
            val faults = case["protections"].asObject()
            val sdk = (case["deviceSdk"] as? Long)?.toInt() ?: 35
            val desiredVisible = case["wouldUnhide"] == true
            var hidden = case["previouslyHidden"] == true
            var filterDebt = case["previousFilter"] != null
            var caDebt = case["previousCa"] != null
            val ca = "fixture-ca"
            val vpn = HomeFilterPolicyTest.FakeGateway()
            vpn.refuseVpn = faults["vpnLockdown"] == "refused"
            val settings = if (filterDebt) {
                vpn.vpnPackage = filter.config().vpnPackage()
                vpn.lockdown = true
                vpn.pacUrl = filter.config().pacUrl()
                vpn.refuseProxy = faults["filterRemoval"] == "refused"
                filter.requestDisable()
            } else filter
            vpn.hasCa = caDebt
            vpn.refuseCa = faults["caRemoval"] == "refused"
            val projection = object : RemoteProjection by f.noProjection {
                override fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger): Boolean {
                    val errors = mutableListOf<String>()
                    if (faults["vpnLockdown"] == "interrupted") throw TestProcessDeath()
                    val device = SystemPolicyEnforcerTest.FakeGateway()
                    val choices = when {
                        faults.containsKey("wifi_configuration") -> {
                            device.refuseAdd.add("no_config_wifi")
                            mapOf(SystemPolicyControl.WIFI_CONFIGURATION to true)
                        }
                        faults.containsKey("date_and_time") -> mapOf(SystemPolicyControl.DATE_AND_TIME to true)
                        else -> emptyMap()
                    }
                    val report = SystemPolicyEnforcer.enforce(sdk, SystemPolicyProfile.PILOT, choices, device)
                    LockdownPolicyController.verifyRemoteControls(report, choices.keys, sdk, errors)
                    val network = HomeFilterController.reconcileRemote(settings, sdk, vpn,
                        if (caDebt) setOf(ca) else emptySet(), emptySet(), BooleanSupplier {
                            caDebt = false
                            filterDebt = false
                            true
                        }, errors)
                    LockdownPolicyController.reconcilePackageVisibility("org.example.reader", !desiredVisible,
                        network && errors.isEmpty() && stillCurrent(),
                        BooleanSupplier { hidden }, Predicate { hidden = it; true }, errors)
                    return network && errors.isEmpty()
                }
            }
            val old = f.generation("policy-1")
            val harness = f.harness(JournalState(policy = f.policy(target), verified = old), projection)
            val verified = try {
                harness.engine.ensureProjected().verified
            } catch (_: TestProcessDeath) {
                harness.restart()
                false
            }
            val evidence = mutableMapOf<String, Any?>("packageHidden" to hidden,
                "verified" to if (harness.engine.state.verified == old) "policy-1" else target)
            if ("previousCa" in case) evidence["retainPreviousCa"] = caDebt
            if ("previousFilter" in case) evidence["retainPreviousFilter"] = filterDebt
            f.check(case, f.result(if (verified) "verified" else "unverified") + evidence)
        }
    }

    @Test fun replacingFilterKeepsTheNewVpnAndProxyWhileCleaningTheOldRouting() {
        val previous = HomeFilterPolicy.Config("org.example.oldvpn", "https://old.example/proxy.pac",
            "", HomeFilterPolicy.Routing("Told", "https://example.org", "old", "Fixture"), null)
        val device = HomeFilterPolicyTest.FakeGateway()
        device.vpnPackage = filter.config().vpnPackage()
        device.pacUrl = filter.config().pacUrl()
        assertTrue(HomeFilterPolicy.reconcileRetiredConfig(previous, filter.config(), device))
        assertEquals(filter.config().vpnPackage(), device.vpnPackage)
        assertEquals(filter.config().pacUrl(), device.pacUrl)
    }

    @Test fun cleanupThatCannotBeRecordedLeavesThePassUnverified() {
        val errors = mutableListOf<String>()
        assertFalse(HomeFilterController.reconcileRemote(HomeFilterPolicy.Settings.OFF, 35,
            HomeFilterPolicyTest.FakeGateway(), emptySet(), emptySet(), BooleanSupplier { false }, errors))
        assertEquals(listOf("journal-write-failed"), errors)
    }

    private val route = FamilyFilter.tailscaleRoute("Tfixture", "https://login.example.org", "Fixture", "")

    /** A device running the DNS-only route: Tailscale is the always-on VPN with the route's settings. */
    private fun dnsOnlyDevice(config: HomeFilterPolicy.Config = route) = HomeFilterPolicyTest.FakeGateway().apply {
        vpnPackage = config.vpnPackage()
        lockdown = true
        noExemptions = true
        blocked = true
        managed.putAll(config.routing().restrictions())
    }

    /** network-off on a DNS-only route: tunnel DNS goes off before the route's settings and the lockdown, and stays off. */
    @Test fun networkOffSwitchesTunnelDnsOffBeforeTheRouteGoesAndLeavesItOff() {
        val vpn = route.vpnPackage()
        val device = object : HomeFilterPolicyTest.FakeGateway() {
            override fun setVpn(packageName: String?): Boolean {
                if (packageName == null) assertEquals("never", managed[HomeFilterPolicy.VPN_DNS])
                return super.setVpn(packageName)
            }

            override fun setManagedConfig(packageName: String, changes: Map<String, Any>, enabled: Boolean): Boolean {
                if (!enabled) assertEquals("never", managed[HomeFilterPolicy.VPN_DNS])
                return super.setManagedConfig(packageName, changes, enabled)
            }
        }.apply {
            vpnPackage = vpn
            lockdown = true
            noExemptions = true
            blocked = true
            managed.putAll(route.routing().restrictions())
        }
        var released = 0
        var finished = false
        val errors = mutableListOf<String>()
        assertTrue(errors.toString(), HomeFilterController.reconcileRemote(
            HomeFilterPolicy.Settings(route, false, null, false), 35, device, emptySet(), emptySet(),
            HomeFilterController.NetworkOff { mayEnd -> assertTrue(mayEnd); released++; true }, BooleanSupplier { finished = true; true }, errors))
        assertEquals(null, device.vpnPackage)
        // Only the tunnel DNS setting is left, so a tunnel the user keeps up resolves through the network.
        assertEquals(mapOf<String, Any>(HomeFilterPolicy.VPN_DNS to "never"), device.managed)
        assertEquals(1, released)
        assertTrue(finished)
    }

    /** Without a pending network-off the teardown is the ordinary one: nothing is added, nothing else is cleared. */
    @Test fun ordinaryTeardownOfADnsOnlyRouteIsUnchanged() {
        val device = dnsOnlyDevice()
        val errors = mutableListOf<String>()
        assertTrue(errors.toString(), HomeFilterController.reconcileRemote(
            HomeFilterPolicy.Settings(route, false, null, false), 35, device, emptySet(), emptySet(),
            BooleanSupplier { true }, errors))
        assertEquals(null, device.vpnPackage)
        assertTrue(device.managed.toString(), device.managed.isEmpty())
    }

    /** A tunnel DNS setting Android does not keep leaves the lockdown and the route in place. */
    @Test fun tunnelDnsThatDoesNotReadBackStopsTheTeardown() {
        val device = dnsOnlyDevice()
        device.ignoreManagedConfig = true
        var released = false
        val errors = mutableListOf<String>()
        assertFalse(HomeFilterController.reconcileRemote(
            HomeFilterPolicy.Settings(route, false, null, false), 35, device, emptySet(), emptySet(),
            HomeFilterController.NetworkOff { _ -> released = true; true }, BooleanSupplier { true }, errors))
        assertTrue(errors.toString(), "home-filter:vpn-dns-off-unverified" in errors)
        assertEquals(route.vpnPackage(), device.vpnPackage)
        assertTrue(device.lockdown)
        assertEquals("always", device.managed[HomeFilterPolicy.VPN_DNS])
        assertFalse(released)
    }

    /**
     * A replacement DNS-only route on the same package while a network-off is still owed: the
     * replacement keeps its own tunnel DNS value, and the Private DNS release waits for a pass with
     * no home filter in force.
     */
    @Test fun sameVpnReplacementKeepsItsTunnelDnsAndDefersTheRelease() {
        val replacement = FamilyFilter.tailscaleRoute("Treplacement", "https://login.example.org", "Fixture", "")
        val device = dnsOnlyDevice()
        var released = false
        val errors = mutableListOf<String>()
        assertTrue(errors.toString(), HomeFilterController.reconcileRemote(
            HomeFilterPolicy.Settings(replacement, true, null, false), 35, device, emptySet(), setOf(route),
            HomeFilterController.NetworkOff { _ -> released = true; true }, BooleanSupplier { true }, errors))
        assertEquals("always", device.managed[HomeFilterPolicy.VPN_DNS])
        assertEquals("required:Treplacement", device.managed["Tailnet"])
        assertEquals(route.vpnPackage(), device.vpnPackage)
        assertTrue(device.lockdown)
        assertFalse(released)
    }

    /**
     * A full filter replacing the DNS-only route on the same package while a network-off is owed
     * sets no tunnel DNS value of its own, so the retiring route's check still runs: tunnel DNS goes
     * off and is read back, and the retired route is forgotten only once the app's version passes.
     */
    @Test fun sameVpnFullReplacementStillSwitchesTunnelDnsOff() {
        val full = HomeFilterPolicy.Config(route.vpnPackage(), "https://filter.example/proxy.pac", "",
            HomeFilterPolicy.Routing("Tfull", "https://login.example.org", "exit", "Fixture"), null)
        for (support in listOf(HomeFilterPolicy.VpnDnsSupport.SUPPORTED, HomeFilterPolicy.VpnDnsSupport.TOO_OLD)) {
            val device = dnsOnlyDevice()
            device.dnsSettingSupport = support
            var released = false
            var finished = false
            val errors = mutableListOf<String>()
            val verified = HomeFilterController.reconcileRemote(
                HomeFilterPolicy.Settings(full, true, null, false), 35, device, emptySet(), setOf(route),
                HomeFilterController.NetworkOff { _ -> released = true; true },
                BooleanSupplier { finished = true; true }, errors)
            assertEquals("never", device.managed[HomeFilterPolicy.VPN_DNS])
            assertEquals("required:Tfull", device.managed["Tailnet"])
            assertEquals("exit", device.managed["ExitNodeID"])
            assertEquals(route.vpnPackage(), device.vpnPackage)
            assertTrue(device.lockdown)
            // A home filter is in force, so the Private DNS release waits.
            assertFalse(released)
            if (support == HomeFilterPolicy.VpnDnsSupport.SUPPORTED) {
                assertTrue(errors.toString(), verified)
                assertTrue(finished)
            } else {
                // The retired route stays recorded, so the next pass checks the app again.
                assertFalse(verified)
                assertEquals(listOf("home-filter:vpn-dns-setting-unsupported"), errors)
                assertFalse(finished)
            }
        }
    }

    /**
     * A Tailscale app too old to read the tunnel DNS setting, or one whose version cannot be read:
     * the teardown still runs, but the pass is unverified, the obligation cannot end and the
     * retired route stays recorded for the next pass.
     */
    @Test fun aVpnAppThatCannotHonourTunnelDnsKeepsTheObligation() {
        for ((support, code) in listOf(
            HomeFilterPolicy.VpnDnsSupport.TOO_OLD to "home-filter:vpn-dns-setting-unsupported",
            HomeFilterPolicy.VpnDnsSupport.UNREADABLE to "home-filter:vpn-version-unreadable")) {
            val device = dnsOnlyDevice()
            device.dnsSettingSupport = support
            val ends = mutableListOf<Boolean>()
            var finished = false
            val errors = mutableListOf<String>()
            assertFalse(HomeFilterController.reconcileRemote(
                HomeFilterPolicy.Settings(route, false, null, false), 35, device, emptySet(), emptySet(),
                HomeFilterController.NetworkOff { mayEnd -> ends.add(mayEnd); true },
                BooleanSupplier { finished = true; true }, errors))
            assertEquals(listOf(code), errors)
            assertEquals(null, device.vpnPackage)
            assertEquals("never", device.managed[HomeFilterPolicy.VPN_DNS])
            assertEquals(listOf(false), ends)
            assertFalse(finished)
        }
        // An app that is not installed runs no tunnel.
        val absent = dnsOnlyDevice()
        absent.dnsSettingSupport = HomeFilterPolicy.VpnDnsSupport.NOT_INSTALLED
        val errors = mutableListOf<String>()
        assertTrue(errors.toString(), HomeFilterController.reconcileRemote(
            HomeFilterPolicy.Settings(route, false, null, false), 35, absent, emptySet(), emptySet(),
            HomeFilterController.NetworkOff { mayEnd -> assertTrue(mayEnd); true }, BooleanSupplier { true }, errors))
    }

    /** A Private DNS release that does not read back keeps the pass unverified and the journal unfinished. */
    @Test fun privateDnsThatIsNotReleasedLeavesThePassUnverified() {
        var finished = false
        val errors = mutableListOf<String>()
        assertFalse(HomeFilterController.reconcileRemote(HomeFilterPolicy.Settings.OFF, 35,
            HomeFilterPolicyTest.FakeGateway(), emptySet(), emptySet(), HomeFilterController.NetworkOff { _ -> false },
            BooleanSupplier { finished = true; true }, errors))
        assertEquals(listOf("home-filter:private-dns-release-unverified"), errors)
        assertFalse(finished)
    }

    @Test fun onlyAControlThatIsOnMustBeInForce() {
        val device = SystemPolicyEnforcerTest.FakeGateway()
        fun errors(sdk: Int, choices: Map<SystemPolicyControl, Boolean>): List<String> {
            val found = mutableListOf<String>()
            val report = SystemPolicyEnforcer.enforce(sdk, SystemPolicyProfile.PILOT, choices, device)
            LockdownPolicyController.verifyRemoteControls(report, choices.keys, sdk, found)
            return found
        }
        val off = SystemPolicyControl.values().associateWith { false }
        // Nothing is asked of an old release, so nothing is missing.
        assertEquals(emptyList<String>(), errors(27, off))
        // A default that this release cannot enforce is still a requested control.
        assertTrue(errors(27, emptyMap()).any { it.startsWith("remote-system-policy:") })
        // A named control must be enforced in full.
        assertTrue(errors(28, off + (SystemPolicyControl.UNKNOWN_SOURCE_INSTALLS to true)).isNotEmpty())
        assertEquals(emptyList<String>(), errors(35, off + (SystemPolicyControl.UNKNOWN_SOURCE_INSTALLS to true)))
    }

    private class TestProcessDeath : Error()
}
