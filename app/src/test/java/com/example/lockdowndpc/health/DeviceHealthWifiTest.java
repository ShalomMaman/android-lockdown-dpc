package com.example.lockdowndpc.health;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.R;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

/** The device owner's saved Wi-Fi networks in the health report: SSID and state, never a password. */
public final class DeviceHealthWifiTest {
    private static final DeviceHealthReport.Strings STRINGS = (id, args) -> {
        String name = id == R.string.health_section_wifi ? "section"
                : id == R.string.health_wifi_configured ? "configured"
                : id == R.string.health_wifi_missing ? "missing"
                : id == R.string.health_wifi_failed ? "failed"
                : id == R.string.health_wifi_unverified ? "unverified" : "other";
        return name + Arrays.toString(args);
    };

    @Test
    public void eachNetworkIsOneLineWithItsState() {
        StringBuilder report = new StringBuilder();
        DeviceHealthReport.appendWifiNetworks(report, List.of(
                new DeviceHealthSnapshot.WifiNetwork("School", "CONFIGURED", "wifi:saved"),
                new DeviceHealthSnapshot.WifiNetwork("Lab", "MISSING", "wifi:readback-missing"),
                new DeviceHealthSnapshot.WifiNetwork("Guest", "FAILED", "wifi:add-failed"),
                new DeviceHealthSnapshot.WifiNetwork("Old", "UNVERIFIED", "")), STRINGS);
        String text = report.toString();
        assertTrue(text.startsWith("section[]"));
        assertTrue(text.contains("configured[⁨School⁩]"));
        assertTrue(text.contains("missing[⁨Lab⁩]"));
        assertTrue(text.contains("failed[⁨Guest⁩, ⁦wifi:add-failed⁩]"));
        assertTrue(text.contains("unverified[⁨Old⁩]"));
    }

    @Test
    public void noSavedNetworkAddsNoSection() {
        StringBuilder report = new StringBuilder();
        DeviceHealthReport.appendWifiNetworks(report, List.of(), STRINGS);
        assertEquals("", report.toString());
    }

    @Test
    public void anOlderSnapshotReadsAsNoNetworks() {
        DeviceHealthSnapshot snapshot = DeviceHealthSnapshot.unreadable();
        assertTrue(snapshot.wifiNetworks().isEmpty());
        assertFalse(new DeviceHealthSnapshot.WifiNetwork(null, null, null).ssid() == null);
    }
}
