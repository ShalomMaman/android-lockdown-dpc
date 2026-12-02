package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * A takeover re-creates a configuration only when the platform's description names
 * its IP assignment DHCP: a static IP, or a description without that line, is
 * never re-created (the original stays, reported wifi:takeover-skipped).
 */
public class AndroidWifiGatewayCarriedTest {

    @Test
    public void onlyAnExplicitDhcpAssignmentCanBeCarried() {
        assertTrue(AndroidWifiGateway.dhcpDescribed("ID: 3 SSID: \"School\"\nIP assignment: DHCP\nProxy settings: NONE\n"));
        assertTrue(AndroidWifiGateway.dhcpDescribed("IpConfiguration:\nIP assignment: UNASSIGNED\nProxy settings: STATIC\n"));
    }

    @Test
    public void aStaticOrUnreadableAssignmentIsNeverCarried() {
        assertFalse(AndroidWifiGateway.dhcpDescribed("IP assignment: STATIC\nStatic configuration: ...\n"));
        assertFalse(AndroidWifiGateway.dhcpDescribed("ID: 3 SSID: \"School\"\nProxy settings: NONE\n"));
        assertFalse(AndroidWifiGateway.dhcpDescribed(""));
        assertFalse(AndroidWifiGateway.dhcpDescribed("IP assignment: DHCP\nIP assignment: STATIC\n"));
    }
}
