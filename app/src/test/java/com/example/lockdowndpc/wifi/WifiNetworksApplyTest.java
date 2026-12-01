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
