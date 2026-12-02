package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.net.wifi.WifiConfiguration;

import java.util.List;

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

    private static WifiConfiguration listed(int id, int keyMgmt) {
        WifiConfiguration c = config();
        c.networkId = id;
        c.allowedKeyManagement.set(keyMgmt);
        return c;
    }

    @Test
    public void anIdListedWithTwoSecurityTypesIsAmbiguousInEitherOrder() {
        WifiConfiguration psk = listed(7, WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration sae = listed(7, WifiConfiguration.KeyMgmt.SAE);
        WifiConfiguration other = listed(8, WifiConfiguration.KeyMgmt.WPA_PSK);
        assertFalse(AndroidWifiGateway.uniqueSecurities(List.of(psk, sae, other)).containsKey(7));
        assertFalse(AndroidWifiGateway.uniqueSecurities(List.of(sae, psk, other)).containsKey(7));
        assertEquals(WifiNetworkSpec.Security.WPA, AndroidWifiGateway.uniqueSecurities(List.of(sae, psk, other)).get(8));
    }

    @Test
    public void anIdListedTwiceWithTheSameTypeOrAnUnclassifiedEntryNextToATypedOne() {
        WifiConfiguration a = listed(7, WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration b = listed(7, WifiConfiguration.KeyMgmt.WPA_PSK);
        assertEquals(WifiNetworkSpec.Security.WPA, AndroidWifiGateway.uniqueSecurities(List.of(a, b)).get(7));
        WifiConfiguration none = config();
        none.networkId = 7;
        assertTrue(AndroidWifiGateway.uniqueSecurities(List.of(none, a)).isEmpty());
        assertTrue(AndroidWifiGateway.uniqueSecurities(List.of(a, none)).isEmpty());
    }
}
