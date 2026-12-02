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

    private static WifiConfiguration named(int id, String ssid, int keyMgmt) {
        WifiConfiguration c = listed(id, keyMgmt);
        c.SSID = AndroidWifiGateway.quote(ssid);
        return c;
    }

    @Test
    public void aNullReadIsNoListingAndALegacyEmptyReadIsNoListingEither() {
        assertNull(AndroidWifiGateway.listingOf(null, false));
        assertNull(AndroidWifiGateway.listingOf(null, true));
        // Android 10 and 11 return an empty list without location access: unreadable.
        assertNull(AndroidWifiGateway.listingOf(List.of(), true));
        // Android 12+: an empty answer is a listing, which presence() still never trusts.
        assertTrue(AndroidWifiGateway.listingOf(List.of(), false).isEmpty());
    }

    @Test
    public void oneReadCarriesTheNameAndEveryTypeInEitherOrder() {
        WifiConfiguration psk = named(7, "Staff", WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration sae = named(7, "Staff", WifiConfiguration.KeyMgmt.SAE);
        for (List<WifiConfiguration> order : List.of(List.of(psk, sae), List.of(sae, psk))) {
            WifiNetworkInstaller.Listed entry = AndroidWifiGateway.listingOf(order, false).get(7);
            assertEquals("Staff", entry.ssid());
            assertEquals(java.util.EnumSet.of(WifiNetworkSpec.Security.WPA, WifiNetworkSpec.Security.SAE),
                    entry.securities());
            assertFalse(entry.confirmed());
        }
        WifiNetworkInstaller.Listed single = AndroidWifiGateway.listingOf(List.of(psk), false).get(7);
        assertTrue(single.confirmed());
    }

    @Test
    public void anUnclassifiedEntryNextToATypedOneIsNotConfirmedInEitherOrder() {
        WifiConfiguration psk = named(7, "Staff", WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration wep = named(7, "Staff", WifiConfiguration.KeyMgmt.NONE);
        wep.wepKeys[0] = "\"abcde\"";
        for (List<WifiConfiguration> order : List.of(List.of(psk, wep), List.of(wep, psk))) {
            WifiNetworkInstaller.Listed entry = AndroidWifiGateway.listingOf(order, false).get(7);
            assertTrue(entry.unclassified());
            assertFalse(entry.confirmed());
        }
    }

    @Test
    public void anIdListedUnderTwoNamesHasNoName() {
        WifiConfiguration a = named(7, "Staff", WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration b = named(7, "Lab", WifiConfiguration.KeyMgmt.WPA_PSK);
        assertNull(AndroidWifiGateway.listingOf(List.of(a, b), false).get(7).ssid());
    }

    /** A gateway over a fixed platform read, as AndroidWifiGateway would see it. */
    private static final class Read implements WifiNetworkInstaller.Gateway {
        final List<WifiConfiguration> configs;
        final boolean legacy;
        int removeCalls;

        Read(List<WifiConfiguration> configs, boolean legacy) {
            this.configs = configs;
            this.legacy = legacy;
        }

        @Override public int add(WifiNetworkSpec spec, char[] secret) { return -1; }
        @Override public boolean remove(int networkId) { removeCalls++; return true; }
        @Override public boolean enable(int networkId, boolean connect) { return false; }
        @Override public java.util.Map<Integer, String> ownNetworks() { return null; }
        @Override public java.util.Map<Integer, WifiNetworkInstaller.Listed> listing() {
            return AndroidWifiGateway.listingOf(configs, legacy);
        }
        @Override public boolean listingComplete() { return !legacy; }
    }

    private static WifiNetworkInstaller.Presence presence(List<WifiConfiguration> configs, boolean legacy,
                                                          boolean idsFromThisBoot) {
        return WifiNetworkInstaller.presence(new Read(configs, legacy), "Staff", 7,
                WifiNetworkSpec.Security.WPA, idsFromThisBoot);
    }

    @Test
    public void theConvertedListingDecidesPresence() {
        WifiConfiguration staff = named(7, "Staff", WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiConfiguration staffSae = named(7, "Staff", WifiConfiguration.KeyMgmt.SAE);
        WifiConfiguration lab = named(8, "Lab", WifiConfiguration.KeyMgmt.WPA_PSK);
        WifiNetworkInstaller.Presence present = WifiNetworkInstaller.Presence.PRESENT;
        WifiNetworkInstaller.Presence absent = WifiNetworkInstaller.Presence.ABSENT;
        WifiNetworkInstaller.Presence unknown = WifiNetworkInstaller.Presence.UNKNOWN;

        assertEquals(present, presence(List.of(staff, lab), false, true));
        assertEquals(present, presence(List.of(staff, lab), false, false));
        assertEquals(absent, presence(List.of(lab), false, true));
        assertEquals(unknown, presence(null, false, true));
        assertEquals(unknown, presence(List.of(), false, true));
        assertEquals(unknown, presence(List.of(), true, true));
        assertEquals(unknown, presence(List.of(staff, staffSae), false, true));
        assertEquals(unknown, presence(List.of(staffSae, staff), false, true));
        // Android 8 to 11: confirms the id within its boot, never absence, never after a reboot.
        assertEquals(present, presence(List.of(staff, lab), true, true));
        assertEquals(unknown, presence(List.of(staff, lab), true, false));
        assertEquals(unknown, presence(List.of(lab), true, true));
    }
}
