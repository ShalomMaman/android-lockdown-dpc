package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.provider.Settings;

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

/** A removal that cannot be confirmed keeps its stored id, and a later pass retries it. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiRemovalRetryTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        boot(3);
    }

    private void boot(int count) {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, count));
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

    @Test
    public void uninstallTreatsAnEmptyOwnershipReadAsAmbiguous() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int id = wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        wifi.ownReadEmpty = true;
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "Staff", id, Security.WPA));
        assertFalse(WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id, Security.WPA));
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
        assertNull("handed to the pending retry", stored("Staff"));
        assertEquals("the id is kept", List.of(id), pendingIds());
        assertTrue(wifi.ssids.containsKey(id));
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));

        wifi.ownReadEmpty = false;
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertTrue(pendingIds().isEmpty());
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

    /** Android 10 and 11, same boot: the replaced configuration goes by its id from this boot. */
    @Test
    public void aReplacementInTheRecordingBootIsRemovedByIdWhereTheSavedListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int oldId = wifi.idOf("Staff", Security.WPA);

        // The new SAE save cannot be proven this app's own on these releases: a warning.
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
        assertNotNull("the replacement stays", wifi.idOf("Staff", Security.SAE));
    }

    /** Android 10 and 11: an id recorded in an earlier boot is never the key on its own. */
    @Test
    public void aReplacementOfAnIdFromAnEarlierBootStaysPendingWhereTheSavedListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int oldId = wifi.idOf("Staff", Security.WPA);

        boot(4);
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(List.of(oldId), pendingIds());
        assertTrue(wifi.ssids.containsKey(oldId));

        // Every later pass keeps the record and the warning, and removes nothing by id.
        int afterSave = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(afterSave, wifi.removeCalls);
        assertEquals(List.of(oldId), pendingIds());
        assertTrue(wifi.ssids.containsKey(oldId));
    }

    // ---- Document removals on Android 10 and 11 (no readable listing) ----------

    /** API 29/30, empty listing, id recorded in this boot: the dropped network is removed. */
    @Test
    public void aDocumentRemovalInTheRecordingBootRemovesByIdWhereTheListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int id = stored("Staff").networkId();
        int removeCalls = wifi.removeCalls;

        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertNull(stored("Staff"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls + 1, wifi.removeCalls);
        assertFalse(wifi.ssids.containsKey(id));
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
    }

    /** The same, but the platform refuses: the record stays pending and the next pass retries. */
    @Test
    public void aRefusedIdRemovalInTheRecordingBootStaysPendingThenClears() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int id = stored("Staff").networkId();

        wifi.refuseRemove = true;
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of(id), pendingIds());
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(wifi.ssids.containsKey(id));

        wifi.refuseRemove = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(id));
    }

    /** API 29/30, empty listing, id from an earlier boot: pending and reported by every pass. */
    @Test
    public void aDocumentRemovalAfterARebootStaysPendingAndReportedWhereTheListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int id = stored("Staff").networkId();
        int removeCalls = wifi.removeCalls;

        boot(4);
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertNull("the document no longer keeps it", stored("Staff"));
        assertEquals(List.of(id), pendingIds());
        assertEquals(3, WifiNetworkStore.readPending(context).get(0).idBoot());
        for (int pass = 0; pass < 2; pass++) {
            assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        }
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));

        // Once the complete Android 12+ list confirms it, the recurring pass removes it.
        wifi.legacyUnreadable = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(id));
    }

    /** A tracked entry from an older build has no recorded boot: never removed by id alone. */
    @Test
    public void aDocumentRemovalOfALegacyEntryStaysPendingWhereTheListIsUnreadable() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        savedWhileTheListReads(wifi);
        int id = stored("Staff").networkId();
        // As an earlier build stored it: no boot for the id.
        context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit().remove("id_boots").commit();
        assertEquals(-1, WifiNetworkStore.idBoot(context, stored("Staff")));
        int removeCalls = wifi.removeCalls;

        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of(id), pendingIds());
        assertEquals(-1, WifiNetworkStore.readPending(context).get(0).idBoot());
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));
    }

    /** A readable Android 8/9 listing that is ambiguous never authorises removal, even in this boot. */
    @Test
    public void aDocumentRemovalAgainstAReadableAmbiguousLegacyListingIsNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyReadable = true;
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();
        wifi.alsoListedAs.put(id, Security.SAE);
        int removeCalls = wifi.removeCalls;

        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of(id), pendingIds());
        for (int pass = 0; pass < 2; pass++) {
            assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        }
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));
    }

    @Test
    public void aRejectedReplacementSaveInADocumentKeepsThePendingRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        WifiNetworkStore.Entry before = stored("Staff");

        wifi.refuseAdd = true;
        assertEquals("wifi:save-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        // As the kiosk sheet leaves it: old entry tracked, pending record kept.
        assertEquals(before, stored("Staff"));
        assertEquals(List.of(before.networkId()), pendingIds());
        assertTrue(wifi.ssids.containsKey(before.networkId()));
        assertEquals(0, wifi.removeCalls);
    }

    /** The old WPA configuration's removal is refused, so it is left pending in boot 3. */
    private int[] replaceWithPendingRemoval(SecurityAwareFakeWifi wifi) {
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = wifi.idOf("Staff", Security.WPA);
        wifi.refuseRemove = true;
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        wifi.refuseRemove = false;
        assertEquals(List.of(oldId), pendingIds());
        return new int[] {oldId, wifi.idOf("Staff", Security.SAE)};
    }

    @Test
    public void afterARebootAPendingIdIsNeverRemovedFromAnUnreadableList() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        int removeCalls = wifi.removeCalls;

        // Reboot: the working replacement now carries the old configuration's id.
        boot(4);
        wifi.swapIds(ids[0], ids[1]);
        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals(Security.SAE, wifi.securities.get(ids[0]));
        assertEquals(1, pendingIds().size());
    }

    @Test
    public void afterARebootTheExactListedNetworkIsRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        boot(4);
        // A refused removal keeps the record, even if a later read no longer lists it.
        wifi.refuseRemove = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(List.of(ids[0]), pendingIds());

        wifi.refuseRemove = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(ids[0]));
        assertTrue("the working replacement stays", wifi.ssids.containsKey(ids[1]));
    }

    @Test
    public void afterARebootSwappedIdsKeepTheRecordAndBothNetworks() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        int removeCalls = wifi.removeCalls;

        // Reboot: the working replacement now carries the old configuration's id.
        boot(4);
        wifi.swapIds(ids[0], ids[1]);
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals("nothing is matched by SSID and security", removeCalls, wifi.removeCalls);
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals(Security.SAE, wifi.securities.get(ids[0]));
        assertEquals(Security.WPA, wifi.securities.get(ids[1]));
    }

    @Test
    public void afterARebootANetworkMissingFromTheCompleteOwnListIsGone() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        boot(4);
        wifi.ssids.remove(ids[0]);
        wifi.securities.remove(ids[0]);
        int removeCalls = wifi.removeCalls;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(pendingIds().isEmpty());
        assertTrue(wifi.ssids.containsKey(ids[1]));
    }

    @Test
    public void afterARebootANetworkMissingFromALegacyListKeepsTheRecordAndTheWarning() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        boot(4);
        wifi.legacyReadable = true;
        wifi.ssids.remove(ids[0]);
        wifi.securities.remove(ids[0]);
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals(List.of(ids[0]), pendingIds());
    }

    @Test
    public void afterARebootAnIdTheStoreTracksForAnotherNetworkIsNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        // Reboot: the old configuration's id now names another tracked network.
        boot(4);
        wifi.ssids.put(ids[0], "Lab");
        wifi.securities.put(ids[0], Security.WPA);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        int removeCalls = wifi.removeCalls;
        // The complete list of this app's networks carries Staff/WPA nowhere: the old
        // configuration is gone, so the record clears without any removal.
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals("Lab", wifi.ssids.get(ids[0]));
    }

    @Test
    public void aLegacyRecordWithoutTheBootFieldIsNeverRemovedByAnIdMatch() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        // The format earlier builds stored: entries only, no boot field. Same boot count,
        // but the record's boot is unknown.
        WifiNetworkStore.Entry old = WifiNetworkStore.readPendingRemovals(context).get(0);
        assertTrue(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit()
                .putString("pending_removals", WifiNetworkStore.encode(List.of(old))).commit());
        assertEquals(-1, WifiNetworkStore.readPending(context).get(0).idBoot());

        wifi.ssids.put(ids[0], "Lab");
        wifi.securities.put(ids[0], Security.WPA);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        int removeCalls = wifi.removeCalls;
        // The complete list of this app's networks carries Staff/WPA nowhere: the old
        // configuration is gone, so the record clears without any removal.
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals("Lab", wifi.ssids.get(ids[0]));
    }

    @Test
    public void afterARebootAnOpenLookingNetworkInTheLegacyListIsNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyReadable = true;
        WifiNetworkStore.Entry open = new WifiNetworkStore.Entry("Cafe", Security.NONE, false,
                WifiNetworkStore.Source.POLICY, wifi.add(new WifiNetworkSpec("Cafe", Security.NONE, false),
                new char[0]), WifiNetworkInstaller.State.CONFIGURED, "wifi:saved");
        assertTrue(WifiNetworkStore.put(context, open));
        wifi.refuseRemove = true;
        WifiNetworks.saveReplacing(context, wifi, open, new WifiNetworkSpec("Cafe", Security.WPA, false),
                "cafe-pass-12".toCharArray(), WifiNetworkStore.Source.POLICY);
        wifi.refuseRemove = false;
        assertEquals(List.of(open.networkId()), pendingIds());

        // Reboot: the old open network is gone, and another app's WEP network of the
        // same name (which reads as open) now carries its id.
        boot(4);
        wifi.ssids.remove(open.networkId());
        wifi.securities.remove(open.networkId());
        wifi.foreignSsids.put(open.networkId(), "Cafe");
        wifi.foreignSecurities.put(open.networkId(), Security.NONE);
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals(List.of(open.networkId()), pendingIds());
        assertEquals("Cafe", wifi.foreignSsids.get(open.networkId()));
    }

    @Test
    public void afterARebootAnUnknownSecurityKeepsThePendingRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        int removeCalls = wifi.removeCalls;

        boot(4);
        wifi.securities.remove(ids[0]);
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals(List.of(ids[0]), pendingIds());
    }

    @Test
    public void aPendingRecordWithoutABootIsNotRetriedByIdAlone() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        // As an earlier build stored it: no boot.
        WifiNetworkStore.Entry old = WifiNetworkStore.readPendingRemovals(context).get(0);
        assertTrue(WifiNetworkStore.writePendingRemovals(context, List.of(new WifiNetworkStore.Pending(old, -1))));
        int removeCalls = wifi.removeCalls;

        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
    }

    @Test
    public void anUnreadableBootCountIsNeverTheSameBoot() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        int removeCalls = wifi.removeCalls;

        assertTrue(Settings.Global.putString(context.getContentResolver(), Settings.Global.BOOT_COUNT, null));
        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
    }

    @Test
    public void trackingTheSameSsidAndSecurityUnderADifferentIdKeepsTheRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        List<WifiNetworkStore.Pending> pending = WifiNetworkStore.readPending(context);
        int removeCalls = wifi.removeCalls;

        trackStaffWpa(ids[1]);
        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(pending, WifiNetworkStore.readPending(context));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
        assertTrue(wifi.ssids.containsKey(ids[1]));
    }

    @Test
    public void afterARebootConfirmingTheTrackedConfigurationUnderADifferentIdKeepsTheRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        List<WifiNetworkStore.Pending> pending = WifiNetworkStore.readPending(context);
        int removeCalls = wifi.removeCalls;

        boot(4);
        wifi.ssids.remove(ids[0]);
        wifi.securities.remove(ids[0]);
        wifi.securities.put(ids[1], Security.WPA);
        trackStaffWpa(ids[1]);

        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(pending, WifiNetworkStore.readPending(context));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[1]));
    }

    @Test
    public void trackingTheSameIdInItsRecordingBootClearsOnlyThatRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        List<WifiNetworkStore.Pending> earlierBoot = WifiNetworkStore.readPending(context);
        int removeCalls = wifi.removeCalls;

        boot(4);
        trackStaffWpa(ids[0]);
        assertTrue(WifiNetworkStore.addPendingRemoval(context, stored("Staff")));
        assertEquals(2, WifiNetworkStore.readPending(context).size());

        wifi.ownReadEmpty = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(earlierBoot, WifiNetworkStore.readPending(context));
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
    }

    private void trackStaffWpa(int id) {
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, id, WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
    }

    @Test
    public void afterARebootATrackedNetworkKeepsTheWarningUntilTheOwnershipReadConfirmsIt() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        // Reboot: the store tracks Staff with the old security again, but the
        // ownership read cannot confirm it (it comes back empty).
        boot(4);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        int removeCalls = wifi.removeCalls;
        wifi.ownReadEmpty = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals("a tracked network is never removed", removeCalls, wifi.removeCalls);

        // The complete own list confirms the pending configuration at the tracked id.
        wifi.ownReadEmpty = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
    }

    @Test
    public void reapplyingAValidPolicyAfterARebootOnAnOlderReleaseOnlyWarns() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        WifiNetworkStore.Entry before = stored("Staff");
        wifi.refuseAdd = true;
        assertEquals("wifi:save-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        wifi.refuseAdd = false;
        assertEquals(List.of(before.networkId()), pendingIds());

        // Reboot on Android 8 to 11: ownership cannot be read, the original stays tracked.
        boot(4);
        wifi.legacyReadable = true;
        int removeCalls = wifi.removeCalls;
        // No password: the entry is unchanged, so nothing is saved again and only the
        // warning path (the pending record for a still-tracked network) runs.
        assertNull("the original network is kept: no failure, later sections run",
                WifiNetworks.apply(context, plan(network("Staff", "WPA", null)), wifi));
        assertEquals(before.networkId(), stored("Staff").networkId());
        assertEquals("the warning stays", List.of(before.networkId()), pendingIds());
        assertEquals("a tracked network is never removed", removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(before.networkId()));
    }

    @Test
    public void aNetworkListedAsWpa2AndWpa3UnderOneIdKeepsTheWarning() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        boot(4);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        // The platform lists the tracked id with the WPA3 type first, WPA2 as well.
        wifi.securities.put(ids[0], Security.SAE);
        wifi.alsoListedAs.put(ids[0], Security.WPA);
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals(removeCalls, wifi.removeCalls);
        // Deletion stays strict: the same ambiguous listing never authorises a removal.
        assertEquals(WifiNetworkInstaller.Presence.UNKNOWN,
                WifiNetworkInstaller.presence(wifi, "Staff", ids[0], Security.WPA, false));
    }

    /** Lists the id under both types, whichever entry the platform returns first. */
    private int ambiguousStaff(SecurityAwareFakeWifi wifi, Security primary, Security extra) {
        int id = wifi.add(new WifiNetworkSpec("Staff", primary, false), "staff-pass-1".toCharArray());
        wifi.alsoListedAs.put(id, extra);
        return id;
    }

    @Test
    public void uninstallNeverRemovesAnIdListedUnderConflictingSecurities() {
        for (Security[] order : new Security[][] {{Security.WPA, Security.SAE}, {Security.SAE, Security.WPA}}) {
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            int id = ambiguousStaff(wifi, order[0], order[1]);
            assertFalse(WifiNetworkInstaller.uninstall(wifi, "Staff", id, Security.WPA));
            assertEquals(0, wifi.removeCalls);
            assertTrue(wifi.ssids.containsKey(id));
        }
    }

    @Test
    public void uninstallReplacedNeverRemovesAnIdListedUnderConflictingSecurities() {
        for (Security[] order : new Security[][] {{Security.WPA, Security.SAE}, {Security.SAE, Security.WPA}}) {
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            int id = ambiguousStaff(wifi, order[0], order[1]);
            assertFalse(WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id, Security.WPA));
            assertEquals(0, wifi.removeCalls);
            assertTrue(wifi.ssids.containsKey(id));
        }
    }

    @Test
    public void afterARebootAnAmbiguousListingNeverAuthorisesRemovalInEitherOrder() {
        for (Security[] order : new Security[][] {{Security.WPA, Security.SAE}, {Security.SAE, Security.WPA}}) {
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            int id = ambiguousStaff(wifi, order[0], order[1]);
            assertEquals(WifiNetworkInstaller.Presence.UNKNOWN,
                    WifiNetworkInstaller.presence(wifi, "Staff", id, Security.WPA, false));
            assertFalse(WifiNetworkInstaller.uninstallReplacedAfterReboot(wifi, "Staff", id, Security.WPA));
            assertEquals(0, wifi.removeCalls);
        }
    }

    @Test
    public void aDocumentRemovalOfAnAmbiguousIdStaysPendingAndReported() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();
        wifi.alsoListedAs.put(id, Security.SAE);
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of(id), pendingIds());
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));

        wifi.alsoListedAs.clear();
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(id));
    }

    @Test
    public void aReplacementWhoseOldIdIsAmbiguousStaysPendingThenClearsOnceUnambiguous() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = stored("Staff").networkId();
        wifi.alsoListedAs.put(oldId, Security.SAE);

        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(List.of(oldId), pendingIds());
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(oldId));
        // The same boot's retry agrees with the post-reboot retry: still pending.
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        boot(4);
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(0, wifi.removeCalls);

        wifi.alsoListedAs.clear();
        boot(4);
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
    }

    private SecurityAwareFakeWifi staffWithSecurityRead(String mode) {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        switch (mode) {
            case "empty" -> wifi.securityReadEmpty = true;
            case "null" -> wifi.securityReadNull = true;
            default -> wifi.securityReadThrows = true;
        }
        return wifi;
    }

    @Test
    public void aSecurityReadThatTimesOutNeverAuthorisesRemovalOnEitherPath() {
        for (String mode : new String[] {"empty", "null", "throws"}) {
            SecurityAwareFakeWifi wifi = staffWithSecurityRead(mode);
            int id = wifi.idOf("Staff", Security.WPA);
            assertFalse(mode, WifiNetworkInstaller.uninstall(wifi, "Staff", id, Security.WPA));
            assertFalse(mode, WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id, Security.WPA));
            assertEquals(mode, 0, wifi.removeCalls);
            assertTrue(mode, wifi.ssids.containsKey(id));
        }
    }

    @Test
    public void aSecurityReadThatTimesOutKeepsTheRecordPendingThenClears() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();

        wifi.securityReadEmpty = true;
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertEquals(List.of(id), pendingIds());
        assertEquals(0, wifi.removeCalls);

        wifi.securityReadEmpty = false;
        assertTrue(WifiNetworks.reconcile(context, wifi).isEmpty());
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(id));
    }

    @Test
    public void aReplacementKeepsItsOldIdPendingWhenTheSecurityReadTimesOut() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int oldId = stored("Staff").networkId();

        wifi.securityReadEmpty = true;
        assertEquals("wifi:remove-failed",
                WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi));
        assertEquals(List.of(oldId), pendingIds());
        assertEquals(0, wifi.removeCalls);
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));

        wifi.securityReadEmpty = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertFalse(wifi.ssids.containsKey(oldId));
    }

    // ---- Every removal path against every kind of listing ----------------------

    /** What the single listing shows for the configuration about to be removed. */
    private enum Listing {
        PRESENT, ABSENT, UNKNOWN_NULL, UNKNOWN_EMPTY, UNKNOWN_EMPTY_LEGACY, LEGACY_PRESENT, LEGACY_ABSENT,
        AMBIGUOUS_TYPES, AMBIGUOUS_UNCLASSIFIED
    }

    private enum Expect { REMOVED, ALREADY_GONE, KEPT }

    /** Shapes the fake's next listing for {@code id} (Staff, WPA). */
    private static void listAs(SecurityAwareFakeWifi wifi, int id, Listing listing) {
        switch (listing) {
            case PRESENT -> { }
            case ABSENT, LEGACY_ABSENT -> {
                wifi.ssids.remove(id);
                wifi.securities.remove(id);
                // Something else stays listed, so the listing is not empty.
                wifi.ssids.put(99, "Lab");
                wifi.securities.put(99, Security.WPA);
                wifi.legacyReadable = listing == Listing.LEGACY_ABSENT;
            }
            case UNKNOWN_NULL -> wifi.securityReadNull = true;
            case UNKNOWN_EMPTY -> wifi.ownReadEmpty = true;
            // Android 10 and 11 return an empty list without location access; the
            // gateway turns that into null (AndroidWifiGatewaySecurityTest).
            case UNKNOWN_EMPTY_LEGACY -> wifi.legacyUnreadable = true;
            case LEGACY_PRESENT -> wifi.legacyReadable = true;
            case AMBIGUOUS_TYPES -> wifi.alsoListedAs.put(id, Security.SAE);
            case AMBIGUOUS_UNCLASSIFIED -> wifi.unclassifiedAlso.add(id);
        }
    }

    private static Expect expected(Listing listing, boolean afterReboot) {
        return switch (listing) {
            case PRESENT -> Expect.REMOVED;
            case ABSENT -> Expect.ALREADY_GONE;
            // A listing of every app's networks confirms an id only within the boot that recorded it.
            case LEGACY_PRESENT -> afterReboot ? Expect.KEPT : Expect.REMOVED;
            // Android 10 and 11 list nothing: an id from the recording boot is the key on its own.
            case UNKNOWN_EMPTY_LEGACY -> afterReboot ? Expect.KEPT : Expect.REMOVED;
            default -> Expect.KEPT;
        };
    }

    private void reset() {
        context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit().clear().commit();
        context.getSharedPreferences("wifi_provisioning", Context.MODE_PRIVATE).edit().clear().commit();
        boot(3);
    }

    /** Installer level: each entry point, each listing. */
    @Test
    public void everyInstallerRemovalPathRemovesOnlyOnPresent() {
        for (Listing listing : Listing.values()) {
            for (int path = 0; path < 3; path++) {
                SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
                int id = wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
                wifi.add(new WifiNetworkSpec("Staff", Security.SAE, false), "staff-pass-2".toCharArray());
                listAs(wifi, id, listing);
                boolean afterReboot = path == 2;
                boolean gone = switch (path) {
                    case 0 -> WifiNetworkInstaller.uninstall(wifi, "Staff", id, Security.WPA);
                    case 1 -> WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id, Security.WPA);
                    default -> WifiNetworkInstaller.uninstallReplacedAfterReboot(wifi, "Staff", id, Security.WPA);
                };
                Expect expect = expected(listing, afterReboot);
                String label = listing + " path " + path;
                assertEquals(label, expect != Expect.KEPT, gone);
                assertEquals(label, expect == Expect.REMOVED ? 1 : 0, wifi.removeCalls);
                if (expect == Expect.KEPT && listing != Listing.LEGACY_ABSENT) {
                    assertTrue(label, wifi.ssids.containsKey(id));
                }
            }
        }
    }

    /**
     * A document dropping a network: it goes once the removal is confirmed, and
     * otherwise becomes a pending removal the later passes retry and report.
     */
    @Test
    public void aDocumentRemovalDropsTheNetworkOnlyOnPresentOrAbsentElsePending() {
        for (Listing listing : Listing.values()) {
            reset();
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            assertNull(listing.name(), WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
            int id = stored("Staff").networkId();
            listAs(wifi, id, listing);
            int removeCalls = wifi.removeCalls;
            String result = WifiNetworks.apply(context, plan(), wifi);
            Expect expect = expected(listing, false);
            if (expect == Expect.KEPT) {
                assertEquals(listing.name(), "wifi:remove-failed", result);
                assertNull(listing.name(), stored("Staff"));
                assertEquals(listing.name(), List.of(id), pendingIds());
                assertEquals(listing.name(), removeCalls, wifi.removeCalls);
                assertTrue(listing.name(), WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
                assertEquals(listing.name(), removeCalls, wifi.removeCalls);
            } else {
                assertNull(listing.name(), result);
                assertNull(listing.name(), stored("Staff"));
                assertEquals(listing.name(), removeCalls + (expect == Expect.REMOVED ? 1 : 0), wifi.removeCalls);
                assertFalse(listing.name(), wifi.ssids.containsKey(id));
            }
        }
    }

    /** A security change: the old configuration's pending record goes only on PRESENT or ABSENT. */
    @Test
    public void aSecurityChangeDropsThePendingRecordOnlyOnPresentOrAbsent() {
        for (Listing listing : Listing.values()) {
            reset();
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            assertNull(listing.name(), WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
            int oldId = stored("Staff").networkId();
            listAs(wifi, oldId, listing);
            String result = WifiNetworks.apply(context, plan(network("Staff", "SAE", "staff-pass-2")), wifi);
            Expect expect = expected(listing, false);
            if (expect == Expect.KEPT) {
                assertEquals(listing.name(), "wifi:remove-failed", result);
                assertEquals(listing.name(), List.of(oldId), pendingIds());
                if (listing != Listing.LEGACY_ABSENT) {
                    assertTrue(listing.name(), wifi.ssids.containsKey(oldId));
                }
                assertTrue(listing.name(), WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
            } else {
                // Android 10 and 11 cannot prove the new SAE save is this app's own.
                assertEquals(listing.name(), listing == Listing.UNKNOWN_EMPTY_LEGACY
                        ? WifiNetworkInstaller.OWNED_ELSEWHERE : null, result);
                assertTrue(listing.name(), pendingIds().isEmpty());
                assertFalse(listing.name(), wifi.ssids.containsKey(oldId));
            }
        }
    }

    /** The retry of a pending record, in the boot that recorded it and after a reboot. */
    @Test
    public void thePendingRetryDropsTheRecordOnlyOnPresentOrAbsentInEitherBoot() {
        for (boolean afterReboot : new boolean[] {false, true}) {
            for (Listing listing : Listing.values()) {
                reset();
                SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
                int[] ids = replaceWithPendingRemoval(wifi);
                if (afterReboot) {
                    boot(4);
                }
                listAs(wifi, ids[0], listing);
                int removeCalls = wifi.removeCalls;
                List<String> notes = WifiNetworks.reconcile(context, wifi);
                Expect expect = expected(listing, afterReboot);
                String label = listing + (afterReboot ? " after reboot" : " same boot");
                if (expect == Expect.KEPT) {
                    assertTrue(label, notes.contains("wifi:remove-pending"));
                    assertEquals(label, List.of(ids[0]), pendingIds());
                    assertEquals(label, removeCalls, wifi.removeCalls);
                } else {
                    assertFalse(label, notes.contains("wifi:remove-pending"));
                    assertTrue(label, pendingIds().isEmpty());
                    assertEquals(label, removeCalls + (expect == Expect.REMOVED ? 1 : 0), wifi.removeCalls);
                    assertFalse(label, wifi.ssids.containsKey(ids[0]));
                }
                assertTrue("the replacement stays: " + label, wifi.ssids.containsKey(ids[1]));
            }
        }
    }

    // ---- Upgrades and id boots -------------------------------------------------

    /**
     * Earlier builds stored a {@code boot} field meaning the boot the removal was
     * queued in, not the boot the id was issued in. Upgraded, such a record never
     * removes by id alone, even when that field equals the current boot.
     */
    @Test
    public void anUpgradedRecordWithOnlyTheQueueingBootIsNeverRemovedByIdAlone() throws Exception {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        WifiNetworkStore.Entry old = WifiNetworkStore.readPendingRemovals(context).get(0);
        org.json.JSONArray upgraded = new org.json.JSONArray(WifiNetworkStore.encode(List.of(old)));
        upgraded.getJSONObject(0).put("boot", 3);
        assertTrue(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit()
                .putString("pending_removals", upgraded.toString()).commit());
        assertEquals(-1, WifiNetworkStore.readPending(context).get(0).idBoot());
        int removeCalls = wifi.removeCalls;

        wifi.legacyUnreadable = true;
        for (int pass = 0; pass < 2; pass++) {
            assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        }
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));
    }

    /** The same record carrying the id's boot as {@code idBoot} = this boot is removed by id. */
    @Test
    public void aRecordWhoseIdBootIsThisBootIsRemovedByIdWhereTheListIsUnreadable() throws Exception {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        org.json.JSONObject stored = new org.json.JSONArray(context.getSharedPreferences("wifi_networks",
                Context.MODE_PRIVATE).getString("pending_removals", "")).getJSONObject(0);
        assertEquals(3, stored.getInt("idBoot"));
        assertFalse("never the queueing-boot field of older builds", stored.has("boot"));
        int removeCalls = wifi.removeCalls;

        wifi.legacyUnreadable = true;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls + 1, wifi.removeCalls);
        assertFalse(wifi.ssids.containsKey(ids[0]));
        assertTrue(wifi.ssids.containsKey(ids[1]));
    }

    /**
     * A tracked entry whose id matches the pending one by number but was not issued
     * in this boot proves nothing: the record stays pending and reported, and nothing
     * is removed. Once the tracked id is confirmed in this boot, it counts as live.
     */
    @Test
    public void aStaleBootTrackedIdMatchingByNumberNeverClearsThePendingRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        boot(2);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        boot(3);
        assertEquals(3, WifiNetworkStore.readPending(context).get(0).idBoot());
        assertEquals(2, WifiNetworkStore.idBoot(context, stored("Lab")));
        int removeCalls = wifi.removeCalls;

        wifi.legacyUnreadable = true;
        for (int pass = 0; pass < 2; pass++) {
            assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        }
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals(removeCalls, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(ids[0]));

        // The same tracked entry with its id confirmed in this boot is the live network.
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls, wifi.removeCalls);
    }

    /**
     * Android 10 and 11: Staff (WPA) saved while the saved list was readable, so the
     * save is provably this app's own; then the list becomes unreadable (no location
     * access). A save made while it is unreadable is reported wifi:owned-elsewhere
     * and never removed ({@link #aNetworkSavedWhileTheListIsUnreadableIsNeverRemoved}).
     */
    private void savedWhileTheListReads(SecurityAwareFakeWifi wifi) {
        wifi.legacyReadable = true;
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        wifi.legacyReadable = false;
        wifi.legacyUnreadable = true;
    }

    /** Android 10 and 11, no readable list: the save is a warning, and a document dropping it never removes it. */
    @Test
    public void aNetworkSavedWhileTheListIsUnreadableIsNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyUnreadable = true;
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, stored("Staff").code());
        assertTrue(WifiNetworks.reconcile(context, wifi).contains(WifiNetworkInstaller.OWNED_ELSEWHERE));

        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertNull("no longer tracked", stored("Staff"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));
    }

    /** Android 12+: another app's network of the same name and security is kept, enabled, and never removed. */
    @Test
    public void anotherAppsNetworkIsKeptWarnedAndNeverRemoved() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.ownReadEmpty = true;
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworks.apply(context, plan(network("School", "WPA", "school-pass-1")), wifi));
        int id = stored("School").networkId();
        // A security change of a network that is not this app's leaves its old configuration alone.
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworks.apply(context, plan(network("School", "SAE", "school-pass-2")), wifi));
        assertTrue(pendingIds().isEmpty());
        assertTrue(wifi.ssids.containsKey(id));
        assertEquals(0, wifi.removeCalls);
    }

    /** A failed save does not hide the warning of another save in the same pass. */
    @Test
    public void aSaveFailureNeverMasksAnOwnedElsewhereWarning() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyUnreadable = true;
        wifi.refuseAddFor.add("Lab");
        WifiNetworks.Applied applied = WifiNetworks.applyAll(context,
                plan(network("School", "WPA", "school-pass-1"), network("Lab", "WPA", "lab-pass-12")), wifi);
        assertEquals(List.of("wifi:save-failed"), applied.errors());
        assertEquals(List.of(WifiNetworkInstaller.OWNED_ELSEWHERE), applied.warnings());
        assertEquals(List.of("wifi:save-failed", WifiNetworkInstaller.OWNED_ELSEWHERE), applied.codes());
        assertEquals(0, wifi.removeCalls);
    }

    private List<Integer> pendingIds() {
        return WifiNetworkStore.readPendingRemovals(context).stream().map(WifiNetworkStore.Entry::networkId).toList();
    }
}
