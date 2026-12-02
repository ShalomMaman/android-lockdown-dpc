package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** wifi.networks applied on the device: saves first, removals last, the QR network kept. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiNetworksApplyTest {
    private final Context context = RuntimeEnvironment.getApplication();

    static final class Fake extends WifiNetworkInstallerTest.FakeWifi implements WifiNetworkInstaller.Saving {
        @Override
        public boolean supports(Security security) {
            return true;
        }
    }

    /** {@link WifiNetworkInstallerTest.ScriptedWifi} as the apply's gateway. */
    static final class ScriptedFake extends WifiNetworkInstallerTest.ScriptedWifi
            implements WifiNetworkInstaller.Saving {
        @Override
        public boolean supports(Security security) {
            return true;
        }
    }

    private static Map<String, Object> network(String ssid, String security, String password) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("ssid", ssid);
        map.put("security", security);
        if (password != null) map.put("password", password);
        return map;
    }

    private WifiPolicyPlan plan(Map<String, Object>... networks) {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(networks), WifiNetworkStore.read(context), errors);
        assertTrue(errors.toString(), errors.isEmpty());
        return plan;
    }

    private Fake withProvisioningNetwork() {
        Fake wifi = new Fake();
        WifiNetworks.save(context, wifi, new WifiNetworkSpec("Enrol", Security.WPA, false),
                "enrol-pass-1".toCharArray(), WifiNetworkStore.Source.PROVISIONING);
        return wifi;
    }

    @Test
    public void aDocumentNeverRemovesTheQrNetwork() {
        Fake wifi = withProvisioningNetwork();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        assertEquals(List.of("Enrol", "Staff"), WifiNetworkStore.read(context).stream()
                .map(WifiNetworkStore.Entry::ssid).toList());
        assertTrue(wifi.ssids.containsValue("Enrol"));
        // An empty list removes the documents' networks only.
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of("Enrol"), WifiNetworkStore.read(context).stream()
                .map(WifiNetworkStore.Entry::ssid).toList());
        assertFalse(wifi.ssids.containsValue("Staff"));
    }

    @Test
    public void aFailedSaveRemovesNothing() {
        Fake wifi = new Fake();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        wifi.refuseAdd = true;
        assertEquals("wifi:save-failed", WifiNetworks.apply(context, plan(network("Lab", "WPA", "lab-pass-12")), wifi));
        assertTrue(wifi.ssids.containsValue("Staff"));
        assertTrue(WifiNetworkStore.read(context).stream().anyMatch(entry -> entry.ssid().equals("Staff")));
    }

    /**
     * Staff saved by an earlier document; the setup wizard's School (id 3, with a
     * proxy) is what the next document saves. That document drops Staff.
     */
    private ScriptedFake staffThenWizardSchool() {
        ScriptedFake wifi = new ScriptedFake();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        wifi.put(3, "School", com.example.lockdowndpc.policy.LockdownPackages.SETUP_WIZARD);
        wifi.proxies.put(3, "proxy.school:3128");
        return wifi;
    }

    private boolean tracked(String ssid) {
        return WifiNetworkStore.read(context).stream().anyMatch(entry -> entry.ssid().equals(ssid));
    }

    /** A confirmed takeover keeps the proxy, and the pass then removes what the document dropped. */
    @Test
    public void aConfirmedTakeoverLetsThePassRemove() {
        ScriptedFake wifi = staffThenWizardSchool();
        assertNull(WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        int school = WifiNetworks.tracked(WifiNetworkStore.read(context), "School").networkId();
        assertEquals("proxy.school:3128", wifi.proxies.get(school));
        assertFalse(wifi.ssids.containsValue("Staff"));
        assertFalse(tracked("Staff"));
    }

    /** Blocker: settings that cannot be carried (a static IP) skip the takeover; nothing is removed. */
    @Test
    public void aSkippedTakeoverRemovesNothingInThatPass() {
        ScriptedFake wifi = staffThenWizardSchool();
        wifi.staticIps.add(3);
        assertEquals(WifiNetworkInstaller.TAKEOVER_SKIPPED,
                WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        assertTrue(WifiNetworks.isWarning(WifiNetworkInstaller.TAKEOVER_SKIPPED));
        assertEquals("School", wifi.ssids.get(3));
        assertTrue(wifi.staticIps.contains(3));
        assertTrue("the fallback stays", wifi.ssids.containsValue("Staff"));
        assertTrue(tracked("Staff"));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** Blocker: the recreated network cannot be enabled; the pass removes nothing. */
    @Test
    public void aTakeoverThatCannotEnableRemovesNothingInThatPass() {
        ScriptedFake wifi = staffThenWizardSchool();
        wifi.refuseConnect = true;
        assertEquals(WifiNetworkInstaller.TAKEOVER_ENABLE_FAILED,
                WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        assertTrue(wifi.ssids.containsValue("School"));
        assertTrue("the fallback stays", wifi.ssids.containsValue("Staff"));
        assertTrue(tracked("Staff"));
        WifiNetworkStore.Entry school = WifiNetworks.tracked(WifiNetworkStore.read(context), "School");
        assertEquals(WifiNetworkInstaller.State.UNVERIFIED, school.state());
    }

    /** Blocker: a restored takeover is reported, and the pass removes nothing. */
    @Test
    public void aRestoredTakeoverIsReportedAndRemovesNothing() {
        ScriptedFake wifi = staffThenWizardSchool();
        wifi.laterAdds.add("ok"); // School's first add, which lands on the wizard's configuration
        wifi.laterAdds.add("refuse");
        assertEquals(WifiNetworkInstaller.TAKEOVER_RESTORED,
                WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        int school = WifiNetworks.tracked(WifiNetworkStore.read(context), "School").networkId();
        assertEquals("proxy.school:3128", wifi.proxies.get(school));
        assertTrue("the fallback stays", wifi.ssids.containsValue("Staff"));
        assertTrue(tracked("Staff"));
    }

    /** Blocker: the remove went through and no re-save did; an error, and the fallback stays. */
    @Test
    public void aLostTakeoverFailsThePassAndKeepsTheFallback() {
        ScriptedFake wifi = staffThenWizardSchool();
        wifi.laterAdds.add("ok"); // School's first add, which lands on the wizard's configuration
        for (int attempt = 0; attempt < WifiNetworkInstaller.RESAVE_ATTEMPTS; attempt++) {
            wifi.laterAdds.add("refuse");
        }
        assertEquals(WifiNetworkInstaller.TAKEOVER_LOST,
                WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        assertFalse(WifiNetworks.isWarning(WifiNetworkInstaller.TAKEOVER_LOST));
        assertFalse(wifi.ssids.containsValue("School"));
        assertTrue("the fallback stays", wifi.ssids.containsValue("Staff"));
        assertTrue(tracked("Staff"));
    }

    @Test
    public void aMissingNetworkIsNotUnchangedAndNoPasswordReachesTheStoreOrTheAuditLog() {
        Fake wifi = new Fake();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        wifi.ssids.clear();
        WifiNetworks.reconcile(context);
        List<String> errors = new ArrayList<>();
        assertNull(WifiPolicyPlan.plan(List.of(network("Staff", "WPA", null)), WifiNetworkStore.read(context), errors));
        assertEquals(List.of("wifi:networks:password-required:0"), errors);
        assertFalse(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).getAll().toString()
                .contains("staff-pass-1"));
        assertFalse(AuditLog.formatted(context).contains("staff-pass-1"));
    }
}
