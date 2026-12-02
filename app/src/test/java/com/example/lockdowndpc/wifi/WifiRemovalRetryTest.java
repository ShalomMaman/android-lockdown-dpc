package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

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

/** A removal that cannot be confirmed keeps its stored id, and a later pass retries it. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiRemovalRetryTest {
    private final Context context = RuntimeEnvironment.getApplication();

    private static Map<String, Object> network(String ssid, String security, String password) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("ssid", ssid);
        map.put("security", security);
        if (password != null) map.put("password", password);
        return map;
    }

    @SafeVarargs
    private WifiPolicyPlan plan(Map<String, Object>... networks) {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(networks), WifiNetworkStore.read(context), errors);
        assertTrue(errors.toString(), errors.isEmpty());
        return plan;
    }

    private WifiNetworkStore.Entry stored(String ssid) {
        return WifiNetworks.tracked(WifiNetworkStore.read(context), ssid);
    }

    @Test
    public void uninstallTreatsAnEmptyOwnershipReadAsAmbiguous() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int id = wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        wifi.ownReadEmpty = true;
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "Staff", id));
        assertFalse(WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id));
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));
    }

    @Test
    public void anEmptyOwnershipReadKeepsTheRemovedNetworkTrackedUntilALaterPass() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();

        wifi.ownReadEmpty = true;
        // A pass in between must not forget the id either.
        WifiNetworks.reconcile(context, wifi);
        assertEquals(id, stored("Staff").networkId());
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertNotNull("the tracking entry is kept", stored("Staff"));
        assertEquals(id, stored("Staff").networkId());
        assertTrue(wifi.ssids.containsKey(id));

        wifi.ownReadEmpty = false;
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertNull(stored("Staff"));
        assertFalse(wifi.ssids.containsKey(id));
    }

    @Test
    public void aPolicySecurityChangeKeepsTheOldIdUntilItsRemovalSucceeds() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = stored("Staff").networkId();

        wifi.refuseRemove = true;
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        int newId = wifi.idOf("Staff", Security.SAE);
        assertEquals(newId, stored("Staff").networkId());
        assertEquals(List.of(oldId), pendingIds());
        assertEquals(List.of("wifi:remove-pending"), WifiNetworks.reconcile(context, wifi));
        assertTrue(wifi.ssids.containsKey(oldId));

        wifi.refuseRemove = false;
        assertTrue(WifiNetworks.reconcile(context, wifi).isEmpty());
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
        assertTrue("the replacement stays", wifi.ssids.containsKey(newId));
    }

    @Test
    public void aPendingConfigurationTheStoreTracksAgainIsNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int wpaId = stored("Staff").networkId();
        wifi.refuseRemove = true;
        WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi);
        // Back to WPA before the old configuration could be removed: it is live again.
        WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi);
        wifi.refuseRemove = false;
        WifiNetworks.reconcile(context, wifi);
        assertEquals(wpaId, stored("Staff").networkId());
        assertTrue(wifi.ssids.containsKey(wpaId));
        assertTrue(pendingIds().isEmpty());
        assertNull(wifi.idOf("Staff", Security.SAE));
    }

    @Test
    public void aReplacedIdRemovedOnTheImmediateRetryIsNotReportedPending() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = stored("Staff").networkId();

        // The first cleanup is refused; the retry in the same pass succeeds.
        wifi.refuseRemovesLeft = 1;
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
    }

    @Test
    public void aPendingReplacementNeverStopsTheDocumentsOtherRemovals() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context,
                plan(network("Staff", "WPA", "staff-pass-1"), network("Lab", "WPA", "lab-pass-12")), wifi));
        int oldId = stored("Staff").networkId();
        int labId = stored("Lab").networkId();

        // Staff changes security and its old configuration cannot be removed (the
        // cleanup and its retry are refused); Lab leaves the document.
        wifi.refuseRemovesLeft = 2;
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(List.of(oldId), pendingIds());
        assertTrue(wifi.ssids.containsKey(oldId));
        assertNull("the other removal still ran", stored("Lab"));
        assertFalse(wifi.ssids.containsKey(labId));
    }

    @Test
    public void aRejectedReplacementSaveKeepsTheOldTrackedEntry() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        WifiNetworkStore.Entry before = stored("Staff");

        wifi.refuseAdd = true;
        assertEquals("wifi:save-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(before, stored("Staff"));
        assertTrue(wifi.ssids.containsKey(before.networkId()));
        assertEquals(0, wifi.removeCalls);

        // A later document dropping Staff still knows which configuration to remove.
        wifi.refuseAdd = false;
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertFalse(wifi.ssids.containsKey(before.networkId()));
    }

    @Test
    public void aRejectedReplacementSaveKeepsThePendingRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        WifiNetworkStore.Entry previous = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false),
                "staff-pass-1".toCharArray()), WifiNetworkInstaller.State.CONFIGURED, "wifi:saved");
        assertTrue(WifiNetworkStore.put(context, previous));

        wifi.refuseAdd = true;
        WifiNetworks.Saved saved = WifiNetworks.saveReplacing(context, wifi, previous,
                new WifiNetworkSpec("Staff", Security.SAE, false), "staff-pass-2".toCharArray(),
                WifiNetworkStore.Source.POLICY);
        assertEquals(WifiNetworkInstaller.State.FAILED, saved.result().state());
        assertEquals(previous, stored("Staff"));
        assertEquals(List.of(previous.networkId()), pendingIds());
        // Tracked again, so a retry forgets the record and never removes the live configuration.
        assertEquals(0, WifiNetworks.retryPendingRemovals(context, wifi));
        assertTrue(pendingIds().isEmpty());
        assertTrue(wifi.ssids.containsKey(previous.networkId()));
    }

    @Test
    public void aPendingReplacementIsRetriedByIdWhereTheSavedListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyUnreadable = true;
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = wifi.idOf("Staff", Security.WPA);

        wifi.refuseRemove = true;
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(List.of(oldId), pendingIds());

        wifi.refuseRemove = false;
        assertEquals(List.of(), WifiNetworks.reconcile(context, wifi).stream()
                .filter("wifi:remove-pending"::equals).toList());
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
    }

    private List<Integer> pendingIds() {
        return WifiNetworkStore.readPendingRemovals(context).stream().map(WifiNetworkStore.Entry::networkId).toList();
    }
}
