package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.junit.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class WifiProvisioningExtrasTest {

    private static Map<String, Object> extras(Object... pairs) {
        Map<String, Object> map = new HashMap<>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put((String) pairs[index], pairs[index + 1]);
        }
        return map;
    }

    @Test
    public void noWifiExtrasIsNothingToDo() {
        WifiProvisioningExtras.Parsed parsed = WifiProvisioningExtras.parse(extras("dg.policy", "e30"));
        assertFalse(parsed.present());
        assertNull(parsed.refusal());
        assertFalse(WifiProvisioningExtras.parse(null).present());
    }

    @Test
    public void readsAWpaNetwork() {
        WifiProvisioningExtras.Parsed parsed = WifiProvisioningExtras.parse(extras(
                "dg.wifi.ssid", "School", "dg.wifi.type", "WPA", "dg.wifi.key", "correct horse",
                "dg.wifi.hidden", "true"));
        assertTrue(parsed.present());
        assertEquals(new WifiNetworkSpec("School", Security.WPA, true), parsed.spec());
        assertEquals("correct horse", new String(parsed.secret()));
    }

    @Test
    public void readsAnOpenNetwork() {
        WifiProvisioningExtras.Parsed parsed = WifiProvisioningExtras.parse(extras(
                "dg.wifi.ssid", "Guest", "dg.wifi.type", "NONE"));
        assertEquals(new WifiNetworkSpec("Guest", Security.NONE, false), parsed.spec());
        assertNull(parsed.secret());
    }

    @Test
    public void refusalsAreCodesThatNeverEchoTheValues() {
        assertRefused("security-unsupported", "dg.wifi.ssid", "School", "dg.wifi.type", "WEP",
                "dg.wifi.key", "secret-value-1");
        assertRefused("security-unsupported", "dg.wifi.ssid", "School", "dg.wifi.type", "EAP");
        assertRefused("password-required", "dg.wifi.ssid", "School", "dg.wifi.type", "WPA");
        assertRefused("password-length", "dg.wifi.ssid", "School", "dg.wifi.type", "WPA", "dg.wifi.key", "short");
        assertRefused("password-not-allowed", "dg.wifi.ssid", "School", "dg.wifi.type", "NONE",
                "dg.wifi.key", "secret-value-1");
        assertRefused("ssid", "dg.wifi.type", "WPA", "dg.wifi.key", "secret-value-1");
        assertRefused("type", "dg.wifi.ssid", "School");
        assertRefused("hidden", "dg.wifi.ssid", "School", "dg.wifi.type", "NONE", "dg.wifi.hidden", "yes");
        assertRefused("unexpected-key", "dg.wifi.ssid", "School", "dg.wifi.type", "NONE", "dg.wifi.pass", "x");
        assertRefused("password-type", "dg.wifi.ssid", "School", "dg.wifi.type", "WPA", "dg.wifi.key", 12345678);
    }

    private static void assertRefused(String reason, Object... pairs) {
        WifiProvisioningExtras.Parsed parsed = WifiProvisioningExtras.parse(extras(pairs));
        assertEquals("wifi-provisioning-extras-invalid:" + reason, parsed.refusal());
        assertFalse(parsed.present());
        assertFalse(parsed.refusal().contains("secret-value"));
    }

    @Test
    public void theStoreKeepsNoPassphraseAndSurvivesARoundTrip() {
        List<WifiNetworkStore.Entry> entries = List.of(
                new WifiNetworkStore.Entry("School", Security.WPA, true, WifiNetworkStore.Source.PROVISIONING,
                        12, State.CONFIGURED, "wifi:saved"),
                new WifiNetworkStore.Entry("בית", Security.NONE, false, WifiNetworkStore.Source.POLICY,
                        -1, State.FAILED, "wifi:add-failed"));
        String stored = WifiNetworkStore.encode(entries);
        assertEquals(entries, WifiNetworkStore.decode(stored));
        assertFalse(stored.contains("password"));
        assertFalse(stored.contains("key"));
    }

    @Test
    public void anUnreadableStoreReadsAsEmptyAndABadRecordIsSkipped() {
        assertTrue(WifiNetworkStore.decode("not json").isEmpty());
        assertTrue(WifiNetworkStore.decode("").isEmpty());
        List<WifiNetworkStore.Entry> one = WifiNetworkStore.decode(
                "[{\"ssid\":\"A\",\"security\":\"WEP\",\"source\":\"POLICY\",\"state\":\"CONFIGURED\"},"
                        + "{\"ssid\":\"B\",\"security\":\"WPA\",\"source\":\"POLICY\",\"state\":\"MISSING\",\"id\":3}]");
        assertEquals(1, one.size());
        assertEquals("B", one.get(0).ssid());
    }

    @Test
    public void readBackTracksAppearanceAndDisappearance() {
        WifiNetworkStore.Entry saved = new WifiNetworkStore.Entry("School", Security.WPA, false,
                WifiNetworkStore.Source.PROVISIONING, 5, State.CONFIGURED, "wifi:saved");
        assertEquals(saved, WifiNetworks.readBack(saved, Map.of(5, "School")));
        WifiNetworkStore.Entry gone = WifiNetworks.readBack(saved, Map.of(6, "Other"));
        assertEquals(State.MISSING, gone.state());
        assertEquals(State.CONFIGURED, WifiNetworks.readBack(gone, Map.of(9, "School")).state());
        assertEquals(9, WifiNetworks.readBack(gone, Map.of(9, "School")).networkId());
        assertEquals(State.UNVERIFIED, WifiNetworks.readBack(saved, null).state());
        WifiNetworkStore.Entry failed = saved.withState(State.FAILED, -1, "wifi:add-failed");
        assertEquals(failed, WifiNetworks.readBack(failed, Map.of(5, "School")));
    }
}
