package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.wifi.SecurityAwareFakeWifi;
import com.example.lockdowndpc.wifi.WifiNetworkSpec;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;
import com.example.lockdowndpc.wifi.WifiNetworkStore;
import com.example.lockdowndpc.wifi.WifiNetworks;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.List;

/** The kiosk sheet changing a network's security never loses the old configuration's id. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class KioskWifiReplaceTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Test
    public void aFailedRemovalOfTheOldSecurityIsReportedKeptAndRetried() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        WifiNetworks.Saved first = KioskWifi.saveFromSheet(context, wifi,
                new WifiNetworkSpec("Hall", Security.WPA, false), "hall-pass-1".toCharArray());
        int oldId = first.result().networkId();

        wifi.refuseRemove = true;
        WifiNetworks.Saved second = KioskWifi.saveFromSheet(context, wifi,
                new WifiNetworkSpec("Hall", Security.SAE, false), "hall-pass-2".toCharArray());
        assertFalse("the cleanup failure is reported", second.replacedRemoved());
        int newId = second.result().networkId();
        assertEquals(newId, WifiNetworks.tracked(WifiNetworkStore.read(context), "Hall").networkId());
        assertEquals(List.of(oldId), WifiNetworkStore.readPendingRemovals(context).stream()
                .map(WifiNetworkStore.Entry::networkId).toList());
        assertTrue(wifi.ssids.containsKey(oldId));

        wifi.refuseRemove = false;
        assertTrue(WifiNetworks.reconcile(context, wifi).isEmpty());
        assertTrue(WifiNetworkStore.readPendingRemovals(context).isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
        assertTrue(wifi.ssids.containsKey(newId));
    }

    @Test
    public void aSuccessfulReplacementLeavesNothingPending() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        KioskWifi.saveFromSheet(context, wifi, new WifiNetworkSpec("Hall", Security.WPA, false),
                "hall-pass-1".toCharArray());
        WifiNetworks.Saved saved = KioskWifi.saveFromSheet(context, wifi,
                new WifiNetworkSpec("Hall", Security.SAE, false), "hall-pass-2".toCharArray());
        assertTrue(saved.replacedRemoved());
        assertTrue(WifiNetworkStore.readPendingRemovals(context).isEmpty());
        assertNull(wifi.idOf("Hall", Security.WPA));
    }

    @Test
    public void aRejectedReplacementFromTheSheetKeepsTheOldEntryAndPendingRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        KioskWifi.saveFromSheet(context, wifi, new WifiNetworkSpec("Hall", Security.WPA, false),
                "hall-pass-1".toCharArray());
        WifiNetworkStore.Entry before = WifiNetworks.tracked(WifiNetworkStore.read(context), "Hall");

        wifi.refuseAdd = true;
        WifiNetworks.Saved saved = KioskWifi.saveFromSheet(context, wifi,
                new WifiNetworkSpec("Hall", Security.SAE, false), "hall-pass-2".toCharArray());
        assertEquals(-1, saved.result().networkId());
        assertEquals(before, WifiNetworks.tracked(WifiNetworkStore.read(context), "Hall"));
        assertEquals(List.of(before.networkId()), WifiNetworkStore.readPendingRemovals(context).stream()
                .map(WifiNetworkStore.Entry::networkId).toList());
        assertTrue(wifi.ssids.containsKey(before.networkId()));
    }

    @Test
    public void theSheetWarnsWhenASaveLeavesTheOldConfigurationPending() {
        assertEquals(R.string.kiosk_admin_wifi_replaced_pending,
                KioskAdminSheet.joinNotice(new KioskWifi.Outcome(true, KioskWifi.REPLACED_PENDING)));
        assertEquals(R.string.kiosk_admin_wifi_failed,
                KioskAdminSheet.joinNotice(new KioskWifi.Outcome(false, "wifi:add-failed")));
        assertEquals(0, KioskAdminSheet.joinNotice(new KioskWifi.Outcome(true, "wifi:saved")));
    }
}
