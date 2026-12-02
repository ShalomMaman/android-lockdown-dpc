package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A configuration this app cannot prove it created is never recorded as its own and
 * never enters a removal record; a pending record without ownership provenance is
 * never removed by its id alone.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiOwnershipProvenanceTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 3));
    }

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

    /** Android 8 to 11, where the platform's add can land on another app's configuration. */
    private static final class LegacyWifi extends SecurityAwareFakeWifi {
        LegacyWifi() {
            legacyReadable = true;
        }

        @Override
        public int add(WifiNetworkSpec spec, char[] secret) {
            for (Map.Entry<Integer, String> foreign : foreignSsids.entrySet()) {
                if (foreign.getValue().equals(spec.ssid()) && foreignSecurities.get(foreign.getKey()) == spec.security()) {
                    return foreign.getKey();
                }
            }
            return super.add(spec, secret);
        }
    }

    @Test
    public void anEarlierOwnRecordIsNoProofForTheNewIdASaveReturns() {
        LegacyWifi wifi = new LegacyWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int ours = stored("Staff").networkId();
        assertEquals("wifi:saved", stored("Staff").code());

        // Ours is deleted; the setup wizard saves the same network under a new id.
        wifi.ssids.remove(ours);
        wifi.securities.remove(ours);
        wifi.foreignSsids.put(50, "Staff");
        wifi.foreignSecurities.put(50, Security.WPA);

        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        assertEquals(50, stored("Staff").networkId());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, stored("Staff").code());

        // The document drops it: never removed, never pending.
        int removeCalls = wifi.removeCalls;
        WifiNetworks.apply(context, plan(network("Other", "WPA", "other-pass-1")), wifi);
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.foreignSsids.containsKey(50));
        assertTrue(WifiNetworkStore.readPending(context).isEmpty());
        assertNull(stored("Staff"));
    }

    /** A recorded id proves ownership only within the boot it was recorded in: ids are reissued after a reboot. */
    @Test
    public void anOwnRecordFromAnEarlierBootIsNoProofForTheSameId() {
        LegacyWifi wifi = new LegacyWifi();
        WifiNetworkSpec staff = new WifiNetworkSpec("Staff", Security.WPA, false);
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        WifiNetworkStore.Entry ours = stored("Staff");
        assertEquals("wifi:saved", ours.code());

        // Within the same boot an update in place under the recorded id stays ours.
        WifiNetworks.Saved same = WifiNetworks.saveReplacing(context, wifi, ours, staff,
                "staff-pass-1".toCharArray(), WifiNetworkStore.Source.POLICY);
        assertEquals(ours.networkId(), same.result().networkId());
        assertTrue(WifiNetworkInstaller.provenOwn(same.result().state(), same.result().code()));

        // After a reboot the platform hands that id to another app's configuration.
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 4));
        int id = ours.networkId();
        wifi.ssids.remove(id);
        wifi.securities.remove(id);
        wifi.foreignSsids.put(id, "Staff");
        wifi.foreignSecurities.put(id, Security.WPA);

        WifiNetworks.Saved after = WifiNetworks.saveReplacing(context, wifi, stored("Staff"), staff,
                "staff-pass-1".toCharArray(), WifiNetworkStore.Source.POLICY);
        assertEquals(id, after.result().networkId());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, after.result().code());
        assertFalse(WifiNetworkInstaller.provenOwn(after.result().state(), after.result().code()));
    }

    @Test
    public void anOwnedElsewhereOrUnsavedEntryNeverEntersAPendingRecord() {
        WifiNetworkStore.Entry elsewhere = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 12, State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE);
        assertFalse(WifiNetworkStore.addPendingRemoval(context, elsewhere));
        assertFalse(WifiNetworkStore.addPendingRemoval(context,
                elsewhere.withState(State.CONFIGURED, 12, "wifi:not-owned")));
        assertFalse(WifiNetworkStore.addPendingRemoval(context,
                elsewhere.withState(State.FAILED, -1, "wifi:add-failed")));
        assertTrue(WifiNetworkStore.readPending(context).isEmpty());

        WifiNetworkStore.Entry ours = elsewhere.withState(State.CONFIGURED, 12, "wifi:saved");
        assertTrue(WifiNetworkStore.addPendingRemoval(context, ours));
        assertTrue(WifiNetworkStore.readPending(context).get(0).ownProven());
    }

    @Test
    public void aSameBootPendingRecordWithoutProvenanceIsNeverRemovedByIdAlone() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int id = wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        WifiNetworkStore.Entry old = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, id, State.CONFIGURED, "wifi:pending-removal");
        // As an earlier build wrote it: this boot's id, no ownership provenance.
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(new WifiNetworkStore.Pending(old, 3))));
        assertFalse(WifiNetworkStore.readPending(context).get(0).ownProven());

        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));
        assertEquals(1, WifiNetworkStore.readPending(context).size());

        // The same record with provenance takes the current-boot id path (#209).
        assertTrue(WifiNetworkStore.writePendingRemovals(context,
                List.of(new WifiNetworkStore.Pending(old, 3, true))));
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(1, wifi.removeCalls);
        assertFalse(wifi.ssids.containsKey(id));
    }

    @Test
    public void provenanceSurvivesTheStore() {
        WifiNetworkStore.Entry old = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 12, State.CONFIGURED, "wifi:pending-removal");
        WifiNetworkStore.Entry other = new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 13, State.CONFIGURED, "wifi:pending-removal");
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(
                new WifiNetworkStore.Pending(old, 3, true), new WifiNetworkStore.Pending(other, 3))));
        List<WifiNetworkStore.Pending> read = WifiNetworkStore.readPending(context);
        assertTrue(read.get(0).ownProven());
        assertFalse(read.get(1).ownProven());
    }

    @Test
    public void aLegacyReadBackUnderAnotherIdIsNotRecordedAsOurs() {
        WifiNetworkStore.Entry saved = new WifiNetworkStore.Entry("School", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 5, State.CONFIGURED, "wifi:saved");
        WifiNetworkStore.Entry moved = WifiNetworks.readBack(saved, Map.of(9, "School"), false);
        assertEquals(9, moved.networkId());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, moved.code());
        assertFalse(WifiNetworkInstaller.provenOwn(moved.state(), moved.code()));
        // Under its own id, or from this app's own list (Android 12+), it stays ours.
        assertEquals(saved, WifiNetworks.readBack(saved, Map.of(5, "School"), false));
        assertEquals("wifi:saved", WifiNetworks.readBack(saved, Map.of(9, "School"), true).code());
    }

    @Test
    public void aLaterExceptionKeepsTheWarningsAlreadyReported() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi() {
            @Override
            public boolean supports(Security security) {
                if (security == Security.SAE) {
                    throw new IllegalStateException("unreadable");
                }
                return true;
            }

            @Override
            public Map<Integer, String> ownNetworks() {
                // Android 12+: the ownership read does not list the add's id.
                return new java.util.HashMap<>();
            }
        };
        WifiNetworks.Applied applied = WifiNetworks.applyAll(context, plan(
                network("School", "WPA", "school-pass-1"), network("Lab", "SAE", "lab-pass-12")), wifi);
        assertEquals(List.of("wifi:failed:IllegalStateException"), applied.errors());
        assertEquals(List.of(WifiNetworkInstaller.OWNED_ELSEWHERE), applied.warnings());
        assertEquals(List.of("wifi:failed:IllegalStateException", WifiNetworkInstaller.OWNED_ELSEWHERE),
                applied.codes());
    }
}
