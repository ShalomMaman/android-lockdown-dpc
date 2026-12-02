package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.provider.Settings;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.List;
import java.util.Map;

/**
 * No ownership code is final against conclusive evidence: Android 12+'s own list
 * resolves an entry recorded as another app's, and on Android 8 to 11 an unreadable
 * read never turns an unproven entry into one a later read calls another app's.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiOwnershipConclusiveTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 3));
    }

    private static WifiNetworkStore.Entry staff(int id, State state, String code) {
        return new WifiNetworkStore.Entry("Staff", Security.WPA, false, WifiNetworkStore.Source.POLICY, id,
                state, code);
    }

    @Test
    public void android12OwnListResolvesAnOwnedElsewhereEntry() {
        for (State state : List.of(State.CONFIGURED, State.UNVERIFIED)) {
            WifiNetworkStore.Entry elsewhere = staff(7, state, WifiNetworkInstaller.OWNED_ELSEWHERE);
            assertEquals(staff(9, State.CONFIGURED, "wifi:saved"),
                    WifiNetworks.readBack(elsewhere, Map.of(9, "Staff"), true, false));
            assertEquals(staff(7, State.CONFIGURED, "wifi:saved"),
                    WifiNetworks.readBack(elsewhere, Map.of(7, "Staff"), true, false));
        }
        // An earlier build's codes for "not proven ours" resolve the same way.
        assertEquals(staff(9, State.CONFIGURED, "wifi:saved"),
                WifiNetworks.readBack(staff(7, State.CONFIGURED, "wifi:not-owned"), Map.of(9, "Staff"), true, false));
    }

    @Test
    public void android12OwnListWithoutTheSsidKeepsAnOwnedElsewhereEntry() {
        WifiNetworkStore.Entry elsewhere = staff(7, State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE);
        assertSame(elsewhere, WifiNetworks.readBack(elsewhere, Map.of(9, "Guest"), true, false));
        assertSame(elsewhere, WifiNetworks.readBack(elsewhere, Map.of(), true, false));
        assertSame(elsewhere, WifiNetworks.readBack(elsewhere, null, true, false));
    }

    @Test
    public void android8To11NeverResolvesAnOwnedElsewhereEntry() {
        WifiNetworkStore.Entry elsewhere = staff(7, State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE);
        // Every app's networks: the SSID listed proves nothing about who saved it.
        assertSame(elsewhere, WifiNetworks.readBack(elsewhere, Map.of(7, "Staff"), false, true));
        assertSame(elsewhere, WifiNetworks.readBack(elsewhere, Map.of(9, "Staff"), false, false));
    }

    @Test
    public void reconcileOnAndroid12ResolvesAnOwnedElsewhereEntry() {
        assertTrue(WifiNetworkStore.write(context,
                List.of(staff(7, State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE))));
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(9, "Staff");
        wifi.securities.put(9, Security.WPA);
        List<String> notes = WifiNetworks.reconcile(context, wifi);
        assertFalse(notes.contains(WifiNetworkInstaller.OWNED_ELSEWHERE));
        assertEquals(List.of(staff(9, State.CONFIGURED, "wifi:saved")), WifiNetworkStore.read(context));
    }

    @Test
    public void anUnreadableReadKeepsAMissingEntryUnproven() {
        WifiNetworkStore.Entry missing = staff(5, State.MISSING, "wifi:readback-missing");
        WifiNetworkStore.Entry afterUnreadable = WifiNetworks.readBack(missing, null, false, false);
        assertEquals(staff(5, State.UNVERIFIED, WifiNetworkInstaller.READBACK_UNPROVEN), afterUnreadable);
        // Another unreadable read changes nothing.
        assertSame(afterUnreadable, WifiNetworks.readBack(afterUnreadable, null, false, false));
        // A plain saved entry still reads as unavailable, as before.
        assertEquals(staff(5, State.UNVERIFIED, "wifi:readback-unavailable"),
                WifiNetworks.readBack(staff(5, State.CONFIGURED, "wifi:saved"), null, false, false));
    }

    @Test
    public void unreadableThenAnotherIdOn8To11StaysUnprovenAndNotRemovable() {
        // Missing on a pass, then Android 8 to 11 with no readable list.
        assertTrue(WifiNetworkStore.write(context, List.of(staff(5, State.MISSING, "wifi:readback-missing"))));
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyUnreadable = true;
        WifiNetworks.reconcile(context, wifi);
        assertEquals(List.of(staff(5, State.UNVERIFIED, WifiNetworkInstaller.READBACK_UNPROVEN)),
                WifiNetworkStore.read(context));

        // Then a readable list of every app's networks shows the SSID under another id,
        // another app's configuration.
        wifi.legacyUnreadable = false;
        wifi.legacyReadable = true;
        wifi.foreignSsids.put(8, "Staff");
        wifi.foreignSecurities.put(8, Security.WPA);
        List<String> notes = WifiNetworks.reconcile(context, wifi);
        WifiNetworkStore.Entry now = WifiNetworkStore.read(context).get(0);
        assertEquals(staff(8, State.UNVERIFIED, WifiNetworkInstaller.READBACK_UNPROVEN), now);
        assertFalse(notes.contains(WifiNetworkInstaller.OWNED_ELSEWHERE));

        // Unproven: never this app's, never removable by its id.
        assertFalse(WifiNetworkInstaller.provenOwn(now.state(), now.code()));
        assertFalse(WifiNetworkStore.mayRecordRemoval(now));
        assertFalse(WifiNetworkInstaller.uninstall(wifi, now.ssid(), now.networkId(), now.security(), false));
        WifiNetworkStore.Pending record = WifiNetworkStore.recordPendingRemoval(context, now);
        assertEquals(-1, record.idBoot());
        assertFalse(record.ownProven());
        WifiNetworks.reconcile(context, wifi);
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.foreignSsids.containsKey(8));
        assertEquals(1, WifiNetworkStore.readPending(context).size());
        assertTrue(WifiNetworkStore.dropPending(context, record));

        // Android 12+: this app's own list shows the SSID, so the entry is this app's.
        SecurityAwareFakeWifi upgraded = new SecurityAwareFakeWifi();
        upgraded.ssids.put(8, "Staff");
        upgraded.securities.put(8, Security.WPA);
        WifiNetworks.reconcile(context, upgraded);
        assertEquals(List.of(staff(8, State.CONFIGURED, "wifi:saved")), WifiNetworkStore.read(context));
    }
}
