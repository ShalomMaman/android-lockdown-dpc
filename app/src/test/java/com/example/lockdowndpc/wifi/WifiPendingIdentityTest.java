package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.provider.Settings;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.json.JSONArray;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Every pending removal is a record of its own, with its own identity: records with
 * the same fields are never merged, and each is dropped only by that identity.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiPendingIdentityTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 3));
    }

    /** Listed again on Android 8 to 11 without proof: recorded with an unknown id boot. */
    private static WifiNetworkStore.Entry unproven(int id) {
        return new WifiNetworkStore.Entry("Staff", Security.WPA, false, WifiNetworkStore.Source.POLICY, id,
                State.UNVERIFIED, WifiNetworkInstaller.READBACK_UNPROVEN);
    }

    private List<WifiNetworkStore.Pending> pending() {
        return WifiNetworkStore.readPending(context);
    }

    private static Set<Long> seqs(List<WifiNetworkStore.Pending> records) {
        Set<Long> seqs = new HashSet<>();
        for (WifiNetworkStore.Pending record : records) {
            assertTrue(record.seq() >= 0);
            seqs.add(record.seq());
        }
        return seqs;
    }

    @Test
    public void unknownBootDuplicatesBothSurviveAndAreDroppedOneByOne() {
        WifiNetworkStore.Pending first = WifiNetworkStore.recordPendingRemoval(context, unproven(5));
        WifiNetworkStore.Pending second = WifiNetworkStore.recordPendingRemoval(context, unproven(5));
        assertNotNull(first);
        assertNotNull(second);
        assertEquals(-1, first.idBoot());
        assertEquals(-1, second.idBoot());
        assertNotEquals(first.seq(), second.seq());
        assertEquals(2, pending().size());

        assertTrue(WifiNetworkStore.dropPending(context, first));
        assertEquals(1, pending().size());
        assertEquals(second.seq(), pending().get(0).seq());
        // Dropping the same record again forgets nothing else, though the fields match.
        assertTrue(WifiNetworkStore.dropPending(context, first));
        assertEquals(1, pending().size());

        assertTrue(WifiNetworkStore.dropPending(context, second));
        assertTrue(pending().isEmpty());
    }

    @Test
    public void identicalRecordsWrittenTogetherKeepTheirOwnIdentities() {
        WifiNetworkStore.Entry legacy = unproven(5).withState(State.UNVERIFIED, 5, "wifi:pending-removal");
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(
                new WifiNetworkStore.Pending(legacy, -1), new WifiNetworkStore.Pending(legacy, -1))));
        List<WifiNetworkStore.Pending> read = pending();
        assertEquals(2, read.size());
        assertEquals(2, seqs(read).size());
        assertTrue(WifiNetworkStore.dropPending(context, read.get(1)));
        assertEquals(List.of(read.get(0)), pending());
    }

    @Test
    public void aRecordNeverStoredDropsNothing() {
        assertNotNull(WifiNetworkStore.recordPendingRemoval(context, unproven(5)));
        WifiNetworkStore.Pending sameFields = new WifiNetworkStore.Pending(
                pending().get(0).entry(), -1, false);
        assertTrue(WifiNetworkStore.dropPending(context, sameFields));
        assertEquals(1, pending().size());
    }

    @Test
    public void aKnownBootRecordUnderAnotherSecurityIsAppendedNotMerged() {
        WifiNetworkStore.Entry wpa = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 5, State.CONFIGURED, "wifi:saved");
        assertTrue(WifiNetworkStore.put(context, wpa));
        WifiNetworkStore.Pending first = WifiNetworkStore.recordPendingRemoval(context, wpa);
        WifiNetworkStore.Pending sae = WifiNetworkStore.recordPendingRemoval(context,
                new WifiNetworkStore.Entry("Staff", Security.SAE, false, WifiNetworkStore.Source.POLICY, 5,
                        State.CONFIGURED, "wifi:saved"));
        assertNotNull(first);
        assertNotNull(sae);
        assertEquals(2, pending().size());
        // Only an exact copy in the same known id boot is the same record.
        assertEquals(first, WifiNetworkStore.recordPendingRemoval(context, wpa));
        assertEquals(2, pending().size());
    }

    @Test
    public void recordsFromAnEarlierBuildAreGivenIdentitiesOnce() throws Exception {
        // As an earlier build wrote them: no identity; two with exactly the same fields,
        // and one hand-copied with another's identity.
        String record = "{\"ssid\":\"Staff\",\"security\":\"WPA\",\"hidden\":false,\"source\":\"POLICY\","
                + "\"id\":5,\"state\":\"CONFIGURED\",\"code\":\"wifi:pending-removal\"";
        String stored = "[" + record + "}," + record + "}," + record + ",\"seq\":0}]";
        assertTrue(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit()
                .putString("pending_removals", stored).commit());

        List<WifiNetworkStore.Pending> read = pending();
        assertEquals(3, read.size());
        assertEquals(3, seqs(read).size());
        // Persisted: the identities are the same on every later read.
        assertEquals(read, pending());
        JSONArray raw = new JSONArray(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE)
                .getString("pending_removals", ""));
        for (int index = 0; index < raw.length(); index++) {
            assertTrue(raw.getJSONObject(index).has(WifiNetworkStore.SEQ_FIELD));
            // Migration never invents an id boot or provenance.
            assertEquals(-1, raw.getJSONObject(index).getInt(WifiNetworkStore.ID_BOOT_FIELD));
            assertFalse(raw.getJSONObject(index).has(WifiNetworkStore.OWN_PROVEN_FIELD));
        }

        // A new record never reuses one of them.
        WifiNetworkStore.Pending added = WifiNetworkStore.recordPendingRemoval(context, unproven(5));
        assertNotNull(added);
        assertFalse(seqs(read).contains(added.seq()));
        // Each migrated record is dropped by its own identity alone.
        assertTrue(WifiNetworkStore.dropPending(context, read.get(0)));
        assertEquals(3, pending().size());
        assertFalse(seqs(pending()).contains(read.get(0).seq()));
    }

    @Test
    public void aPresentListingRemovesEachDuplicateByItsOwnEvidence() {
        assertNotNull(WifiNetworkStore.recordPendingRemoval(context, unproven(5)));
        assertNotNull(WifiNetworkStore.recordPendingRemoval(context, unproven(5)));
        // Android 12+, refusing the removal: PRESENT for both, neither removed, both kept.
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.WPA);
        // Another of this app's networks, so a complete own list is never empty.
        wifi.ssids.put(6, "Guest");
        wifi.securities.put(6, Security.WPA);
        wifi.refuseRemove = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(2, pending().size());
        // UNKNOWN (an empty ownership read) keeps both.
        wifi.refuseRemove = false;
        wifi.ownReadEmpty = true;
        WifiNetworks.reconcile(context, wifi);
        assertEquals(2, pending().size());
        // A complete read: the first is PRESENT and removed, the second then ABSENT.
        wifi.ownReadEmpty = false;
        WifiNetworks.reconcile(context, wifi);
        assertTrue(pending().isEmpty());
        assertFalse(wifi.ssids.containsKey(5));
        assertTrue(wifi.ssids.containsKey(6));
    }

    @Test
    public void anInPlaceUpdateNeverDropsALegacyRecordWithTheSameFields() {
        WifiNetworkStore.Entry wpa = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, 5, State.CONFIGURED, "wifi:saved");
        assertTrue(WifiNetworkStore.put(context, wpa));
        // A record an earlier build wrote for the same SSID, id and security, with no
        // id boot and no provenance.
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(
                new WifiNetworkStore.Pending(wpa.withState(State.CONFIGURED, 5, "wifi:pending-removal"), -1))));
        long legacySeq = pending().get(0).seq();
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi() {
            @Override
            public int add(WifiNetworkSpec spec, char[] secret) {
                ssids.put(5, spec.ssid());
                securities.put(5, spec.security());
                return 5;
            }
        };
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.WPA);
        synchronized (WifiNetworkStore.class) {
            WifiNetworks.Saved saved = WifiNetworks.saveReplacing(context, wifi, wpa,
                    new WifiNetworkSpec("Staff", Security.SAE, false), "staff-pass-2".toCharArray(),
                    WifiNetworkStore.Source.POLICY);
            assertTrue(saved.replacedRemoved());
        }
        // The in-place update drops only the record this save wrote, by its identity.
        assertEquals(1, pending().size());
        assertEquals(legacySeq, pending().get(0).seq());
        assertEquals(-1, pending().get(0).idBoot());
        assertFalse(pending().get(0).ownProven());
    }
}
