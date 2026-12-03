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
import org.junit.Assert.assertNull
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
                        if (caDebt) setOf(ca) else emptySet(), emptySet(), false, null, BooleanSupplier {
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
            HomeFilterPolicyTest.FakeGateway(), emptySet(), emptySet(), false, null,
            BooleanSupplier { false }, errors))
        assertEquals(listOf("journal-write-failed"), errors)
    }

    private class DnsHandoff(
        private val config: HomeFilterPolicy.Config =
            FamilyFilter.tailscaleRoute("Ttest", HomeFilterPolicy.DEFAULT_LOGIN_URL, "Fixture", "")
    ) : HomeFilterPolicyTest.FakeGateway() {
        val dnsSetting = "UseTailscaleDNSSettings"
        val errors = mutableListOf<String>()
        var tunnelUp = true
        var unrelatedTunnelUp = false
        var dnsWorks = false
        var finalDnsWorks = true
        var refuseDnsRelease = false
        val lookups = mutableListOf<Any?>()
        var finished = false
        private var handoff = HomeFilterPolicy.DnsHandoff.NONE
        private val settings = HomeFilterPolicy.Settings(config, true, null, false).requestDisable()

        init {
            vpnPackage = config.vpnPackage()
            lockdown = true
            managed.putAll(config.routing().restrictions())
        }

        override fun dnsHandoff() = handoff

        override fun saveDnsHandoff(handoff: HomeFilterPolicy.DnsHandoff): Boolean {
            this.handoff = handoff
            return true
        }

        override fun retiringTunnelConnected(tunnel: HomeFilterPolicy.RetiringTunnel): Boolean {
            assertEquals(config.vpnPackage(), tunnel.packageName())
            return tunnelUp
        }

        override fun vpnConnected(): Boolean = tunnelUp || unrelatedTunnelUp

        override fun resolvesNames(): Boolean {
            assertNull(vpnPackage)
            assertFalse(tunnelUp)
            val setting = managed[dnsSetting]
            lookups.add(setting)
            return if (setting == "never") dnsWorks else finalDnsWorks
        }

        override fun setManagedConfig(packageName: String, changes: Map<String, Any>, enabled: Boolean): Boolean {
            if (!enabled && changes[dnsSetting] == "never" && refuseDnsRelease) return false
            return super.setManagedConfig(packageName, changes, enabled)
        }

        fun reconcile(): Boolean {
            errors.clear()
            return HomeFilterController.reconcileRemote(settings, 35, this,
                emptySet(), setOf(config), true, null, BooleanSupplier {
                    finished = true
                    true
                }, errors)
        }
    }

    @Test fun networkOffWaitsForTheVpnToDisconnectAndNamesToResolve() {
        val vpn = DnsHandoff()
        val before = vpn.managed.toMap()
        vpn.ignoreManagedConfig = true
        assertFalse(vpn.reconcile())
        assertEquals(listOf("home-filter:vpn-dns-disable-unverified"), vpn.errors)
        assertEquals(before, vpn.managed)
        assertTrue(vpn.lockdown)

        vpn.ignoreManagedConfig = false
        assertFalse(vpn.reconcile())
        assertNull(vpn.vpnPackage)
        assertEquals(listOf("home-filter:vpn-handoff-pending"), vpn.errors)
        assertEquals(mapOf(vpn.dnsSetting to "never"), vpn.managed)
        assertTrue(vpn.lookups.isEmpty())
        assertFalse(vpn.finished)

        vpn.tunnelUp = false
        vpn.unrelatedTunnelUp = true
        assertFalse(vpn.reconcile())
        assertEquals(listOf("home-filter:dns-resolution-unverified"), vpn.errors)
        assertEquals(mapOf(vpn.dnsSetting to "never"), vpn.managed)
        assertFalse(vpn.finished)

        vpn.dnsWorks = true
        assertTrue(vpn.reconcile())
        assertTrue(vpn.managed.isEmpty())
        assertEquals(listOf("never", "never", null), vpn.lookups)
        assertTrue(vpn.finished)
    }

    @Test fun theLastDnsProbeGatesBothTunnelTeardowns() {
        for (vpn in listOf(DnsHandoff(), DnsHandoff(filter.config()))) {
            vpn.tunnelUp = false
            vpn.dnsWorks = true
            vpn.finalDnsWorks = false

            assertFalse(vpn.reconcile())
            assertEquals(listOf("home-filter:dns-resolution-unverified"), vpn.errors)
            assertNull(vpn.vpnPackage)
            assertNull(vpn.managed[vpn.dnsSetting])
            assertNull(vpn.lookups.last())
            assertFalse(vpn.finished)
            val failedLookups = vpn.lookups.size

            vpn.finalDnsWorks = true
            assertTrue(vpn.reconcile())
            assertTrue(vpn.lookups.size > failedLookups)
            assertTrue(vpn.finished)
        }
    }

    @Test fun networkOffKeepsCleanupPendingWhenTheDnsSettingCannotBeReleased() {
        val vpn = DnsHandoff()
        vpn.tunnelUp = false
        vpn.dnsWorks = true
        vpn.refuseDnsRelease = true

        assertFalse(vpn.reconcile())
        assertEquals(listOf("home-filter:previous-config-removal-unverified"), vpn.errors)
        assertEquals(mapOf(vpn.dnsSetting to "never"), vpn.managed)
        assertFalse(vpn.finished)

        vpn.refuseDnsRelease = false
        assertTrue(vpn.reconcile())
        assertTrue(vpn.managed.isEmpty())
        assertTrue(vpn.finished)
    }

    @Test fun ordinaryTeardownLeavesAnExistingDnsOverrideAlone() {
        val retired = FamilyFilter.tailscaleRoute("Ttest", HomeFilterPolicy.DEFAULT_LOGIN_URL, "Fixture", "")
        val device = HomeFilterPolicyTest.FakeGateway()
        device.managed["UseTailscaleDNSSettings"] = "never"
        val errors = mutableListOf<String>()

        assertTrue(HomeFilterController.reconcileRemote(HomeFilterPolicy.Settings.OFF, 35, device,
            emptySet(), setOf(retired), false, null, BooleanSupplier { true }, errors))
        assertEquals(mapOf("UseTailscaleDNSSettings" to "never"), device.managed)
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
