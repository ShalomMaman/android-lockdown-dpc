package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.junit.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** "Unchanged" and "replace" for the write-only Wi-Fi password. */
public final class WifiPolicyPlanTest {

    private static Map<String, Object> network(String ssid, String security, Boolean hidden, String password) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("ssid", ssid);
        map.put("security", security);
        if (hidden != null) map.put("hidden", hidden);
        if (password != null) map.put("password", password);
        return map;
    }

    private static WifiNetworkStore.Entry stored(String ssid, Security security, boolean hidden) {
        return new WifiNetworkStore.Entry(ssid, security, hidden, WifiNetworkStore.Source.POLICY, 7,
                State.CONFIGURED, "wifi:saved");
    }

    private static final List<WifiNetworkStore.Entry> SAVED = List.of(
            stored("School", Security.WPA, false), stored("Library", Security.SAE, true));

    @Test
    public void aDocumentNeverRemovesANetworkAddedOnTheDeviceOrFromTheQrCode() {
        List<WifiNetworkStore.Entry> saved = List.of(
                stored("School", Security.WPA, false),
                new WifiNetworkStore.Entry("Teacher", Security.WPA, false, WifiNetworkStore.Source.DEVICE, 8,
                        State.CONFIGURED, "wifi:saved"),
                new WifiNetworkStore.Entry("Setup", Security.WPA, false, WifiNetworkStore.Source.PROVISIONING, 9,
                        State.CONFIGURED, "wifi:saved"));
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan none = WifiPolicyPlan.plan(List.of(), saved, errors);
        assertTrue(errors.isEmpty());
        assertEquals(List.of("School"), none.remove.stream().map(WifiNetworkStore.Entry::ssid).toList());
    }

    @Test
    public void aDeviceSourceSurvivesTheStore() {
        WifiNetworkStore.Entry teacher = new WifiNetworkStore.Entry("Teacher", Security.SAE, true,
                WifiNetworkStore.Source.DEVICE, 8, State.CONFIGURED, "wifi:saved");
        assertEquals(List.of(teacher), WifiNetworkStore.decode(WifiNetworkStore.encode(List.of(teacher))));
    }

    @Test
    public void anExportWithoutPasswordsIsUnchanged() {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(
                network("School", "WPA", false, null), network("Library", "SAE", true, null)), SAVED, errors);
        assertTrue(errors.isEmpty());
        assertFalse(plan.changes());
        assertEquals(2, plan.unchanged.size());
    }

    @Test
    public void aPasswordAlwaysReplacesTheSavedNetwork() {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(
                network("School", "WPA", false, "new-pass-123"), network("Library", "SAE", true, null)),
                SAVED, errors);
        assertTrue(errors.toString(), errors.isEmpty());
        assertEquals(1, plan.save.size());
        assertEquals("School", plan.save.get(0).spec().ssid());
        assertEquals("new-pass-123", new String(plan.save.get(0).secret()));
        assertTrue(plan.remove.isEmpty());
        plan.wipe();
        assertArrayEquals(new char[12], plan.save.get(0).secret());
    }

    @Test
    public void theListIsTheWholeSetSoALeftOutNetworkIsRemoved() {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(network("School", "WPA", false, null)), SAVED, errors);
        assertEquals(List.of("Library"), plan.remove.stream().map(WifiNetworkStore.Entry::ssid).toList());
        WifiPolicyPlan none = WifiPolicyPlan.plan(List.of(), SAVED, errors);
        assertEquals(2, none.remove.size());
        assertTrue(errors.isEmpty());
    }

    @Test
    public void aNewOrChangedProtectedNetworkNeedsItsPassword() {
        List<String> errors = new ArrayList<>();
        assertNull(WifiPolicyPlan.plan(List.of(network("Cafe", "WPA", null, null)), SAVED, errors));
        assertEquals(List.of("wifi:networks:password-required:0"), errors);
        errors.clear();
        // Same name, another security or hidden flag: not "unchanged".
        assertNull(WifiPolicyPlan.plan(List.of(network("School", "SAE", false, null)), SAVED, errors));
        assertNull(WifiPolicyPlan.plan(List.of(network("Library", "SAE", false, null)), SAVED, errors));
        assertEquals(List.of("wifi:networks:password-required:0", "wifi:networks:password-required:0"), errors);
    }

    @Test
    public void anOpenNetworkIsSavedOrKeptWithoutAPassword() {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(network("Guest", "NONE", null, null)), List.of(), errors);
        assertEquals(1, plan.save.size());
        assertNull(plan.save.get(0).secret());
        WifiPolicyPlan kept = WifiPolicyPlan.plan(List.of(network("Guest", "NONE", null, null)),
                List.of(stored("Guest", Security.NONE, false)), errors);
        assertFalse(kept.changes());
        assertNull(WifiPolicyPlan.plan(List.of(network("Guest", "NONE", null, "secret-pass")), List.of(), errors));
        assertEquals(List.of("wifi:networks:password-not-allowed:0"), errors);
    }

    @Test
    public void refusalsNameThePositionNeverTheValue() {
        List<String> errors = new ArrayList<>();
        assertNull(WifiPolicyPlan.plan(List.of(
                network("School", "WPA", null, "secret-pass"), network("School", "WPA", null, "secret-pass"),
                network("Cafe", "WPA", null, "short"), network("Bad\nName", "WPA", null, null)), List.of(), errors));
        assertEquals(List.of("wifi:networks:too-many", "wifi:networks:duplicate-ssid:1",
                "wifi:networks:password-length:2", "wifi:networks:ssid-invalid:3"), errors);
        assertFalse(errors.toString().contains("secret-pass"));
        assertFalse(errors.toString().contains("short"));
    }
}
