package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import android.net.wifi.WifiConfiguration;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

/** KeyMgmt.NONE is open only without WEP keys; WEP is never read as open. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class AndroidWifiGatewaySecurityTest {
    private static WifiConfiguration config() {
        WifiConfiguration config = new WifiConfiguration();
        config.allowedKeyManagement.clear();
        return config;
    }

    @Test
    public void keyManagementNoneWithoutWepKeysIsOpen() {
        WifiConfiguration open = config();
        open.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
        assertEquals(WifiNetworkSpec.Security.NONE, AndroidWifiGateway.securityOf(open));
    }

    @Test
    public void keyManagementNoneWithWepKeysIsNotOpen() {
        WifiConfiguration wep = config();
        wep.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
        wep.wepKeys[0] = "\"abcde\"";
        assertNull(AndroidWifiGateway.securityOf(wep));
    }

    @Test
    public void keyManagementNoneWithSharedKeyAuthIsNotOpen() {
        WifiConfiguration wep = config();
        wep.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
        wep.allowedAuthAlgorithms.set(WifiConfiguration.AuthAlgorithm.SHARED);
        assertNull(AndroidWifiGateway.securityOf(wep));
    }

    @Test
    public void wpaPskIsStillWpa() {
        WifiConfiguration wpa = config();
        wpa.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
        assertEquals(WifiNetworkSpec.Security.WPA, AndroidWifiGateway.securityOf(wpa));
    }
}
