package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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

/**
 * Pending removals for the same SSID and id from different id boots are separate
 * records: a newer one never overwrites an older one, and each is removed only by
 * its own conclusive evidence.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiPendingRecordsTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        boot(3);
    }

    private void boot(int count) {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, count));
    }

    private static WifiNetworkStore.Entry staff(int id, Security security) {
        return new WifiNetworkStore.Entry("Staff", security, false, WifiNetworkStore.Source.POLICY, id,
                State.CONFIGURED, "wifi:saved");
    }

    private List<WifiNetworkStore.Pending> pending() {
        return WifiNetworkStore.readPending(context);
    }

    private WifiNetworkStore.Pending withBoot(int boot) {
        return pending().stream().filter(record -> record.idBoot() == boot).findFirst().orElse(null);
    }

    /** Boot 3: WPA under id 5 pending. Boot 4: SAE handed id 5 again, then pending too. */
    private void twoRecordsForTheSameSsidAndId() {
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.WPA)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.WPA)));
        boot(4);
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.SAE)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.SAE)));
    }

    @Test
    public void aLaterRecordNeverReplacesOneFromAnotherIdBoot() {
        twoRecordsForTheSameSsidAndId();
        assertEquals(2, pending().size());
        assertEquals(Security.WPA, withBoot(3).entry().security());
        assertEquals(Security.SAE, withBoot(4).entry().security());
        assertTrue(withBoot(3).ownProven());
        assertTrue(withBoot(4).ownProven());
    }

    @Test
    public void aRecordWithoutAnIdBootIsNeverReplaced() {
        // As an earlier build wrote it: no id boot, no provenance.
        WifiNetworkStore.Entry legacy = staff(5, Security.WPA).withState(State.CONFIGURED, 5, "wifi:pending-removal");
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(new WifiNetworkStore.Pending(legacy, -1))));
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.WPA)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.WPA)));
        assertEquals(2, pending().size());
        assertFalse(withBoot(-1).ownProven());
        assertTrue(withBoot(3).ownProven());
    }

    @Test
    public void theSameRecordAgainIsNotDuplicated() {
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.WPA)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.WPA)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.WPA)));
        assertEquals(1, pending().size());
    }

    @Test
    public void eachRecordKeepsItsOwnIdBootThroughTheStore() {
        WifiNetworkStore.Entry entry = staff(5, Security.WPA);
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(
                new WifiNetworkStore.Pending(entry, 3, true), new WifiNetworkStore.Pending(entry, 4, false),
                new WifiNetworkStore.Pending(entry, -1, false))));
        List<WifiNetworkStore.Pending> read = pending();
        assertEquals(3, read.size());
        assertEquals(3, read.get(0).idBoot());
        assertTrue(read.get(0).ownProven());
        assertEquals(4, read.get(1).idBoot());
        assertFalse(read.get(1).ownProven());
        assertEquals(-1, read.get(2).idBoot());
    }

    @Test
    public void unknownEvidenceKeepsBothPending() {
        twoRecordsForTheSameSsidAndId();
        // Both configurations long gone from the store's view; the listing times out.
        WifiNetworkStore.write(context, List.of());
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.SAE);
        wifi.ownReadEmpty = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(0, wifi.removeCalls);
        assertEquals(2, pending().size());
    }

    @Test
    public void eachRecordIsRemovedOnlyByItsOwnEvidence() {
        twoRecordsForTheSameSsidAndId();
        WifiNetworkStore.write(context, List.of());
        // Android 12+: the complete own list holds the SAE configuration under id 5.
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.SAE);
        WifiNetworks.reconcile(context, wifi);
        // SAE (boot 4) was PRESENT and removed; WPA (boot 3) was ABSENT from the
        // complete list and is forgotten. Neither decided the other.
        assertFalse(wifi.ssids.containsKey(5));
        assertEquals(1, wifi.removeCalls);
        assertTrue(pending().isEmpty());
    }

    @Test
    public void sameBootIdEvidenceRemovesOnlyItsOwnRecord() {
        twoRecordsForTheSameSsidAndId();
        WifiNetworkStore.write(context, List.of());
        // Android 8 to 11 with no readable listing: only the record whose id was
        // issued in this boot (4) may use the id alone; the boot-3 record stays.
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.SAE);
        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(1, wifi.removeCalls);
        assertEquals(1, pending().size());
        assertEquals(3, pending().get(0).idBoot());
        assertEquals(Security.WPA, pending().get(0).entry().security());
    }

    @Test
    public void aPresentListingRemovesOnlyTheMatchingRecord() {
        twoRecordsForTheSameSsidAndId();
        WifiNetworkStore.write(context, List.of());
        boot(5);
        // Android 12+: id 5 now holds WPA (the boot-3 record's type); SAE is not listed.
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ssids.put(5, "Staff");
        wifi.securities.put(5, Security.WPA);
        wifi.refuseRemove = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        // The SAE record is ABSENT and forgotten; the WPA record is PRESENT, its
        // removal refused, so it alone stays pending.
        assertEquals(1, pending().size());
        assertEquals(Security.WPA, pending().get(0).entry().security());
        assertEquals(3, pending().get(0).idBoot());
    }

    @Test
    public void anInPlaceUpdateDropsOnlyThisBootsRecord() {
        // Boot 3's WPA record under id 5 stays pending; in boot 4 a WPA entry under
        // id 5 is replaced by SAE and the platform updates it in place (same id).
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.WPA)));
        assertTrue(WifiNetworkStore.addPendingRemoval(context, staff(5, Security.WPA)));
        boot(4);
        assertTrue(WifiNetworkStore.put(context, staff(5, Security.WPA)));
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
            WifiNetworks.Saved saved = WifiNetworks.saveReplacing(context, wifi,
                    WifiNetworks.tracked(WifiNetworkStore.read(context), "Staff"),
                    new WifiNetworkSpec("Staff", Security.SAE, false), "staff-pass-2".toCharArray(),
                    WifiNetworkStore.Source.POLICY);
            assertTrue(saved.replacedRemoved());
        }
        assertEquals(1, pending().size());
        assertEquals(3, pending().get(0).idBoot());
    }
}
