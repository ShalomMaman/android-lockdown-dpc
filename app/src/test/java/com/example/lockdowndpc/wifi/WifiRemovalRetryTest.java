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
    public void afterARebootANetworkNoLongerListedKeepsTheRecordAndTheWarning() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        boot(4);
        wifi.ssids.remove(ids[0]);
        wifi.securities.remove(ids[0]);
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals(List.of(ids[0]), pendingIds());
    }

    @Test
    public void afterARebootAnIdTheStoreTracksForAnotherNetworkNeverClearsTheRecord() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);

        // Reboot: the old configuration's id now names another tracked network.
        boot(4);
        wifi.ssids.put(ids[0], "Lab");
        wifi.securities.put(ids[0], Security.WPA);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(List.of(ids[0]), pendingIds());
        assertEquals(removeCalls, wifi.removeCalls);
        assertEquals("Lab", wifi.ssids.get(ids[0]));
    }

    @Test
    public void aLegacyRecordWithoutTheBootFieldIsNeverClearedByAnIdMatch() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        // The format earlier builds stored: entries only, no boot field. Same boot count,
        // but the record's boot is unknown.
        WifiNetworkStore.Entry old = WifiNetworkStore.readPendingRemovals(context).get(0);
        assertTrue(context.getSharedPreferences("wifi_networks", Context.MODE_PRIVATE).edit()
                .putString("pending_removals", WifiNetworkStore.encode(List.of(old))).commit());
        assertEquals(-1, WifiNetworkStore.readPending(context).get(0).boot());

        wifi.ssids.put(ids[0], "Lab");
        wifi.securities.put(ids[0], Security.WPA);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Lab", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        int removeCalls = wifi.removeCalls;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(List.of(ids[0]), pendingIds());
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

        // The ownership read lists the tracked network: confirmed, warning gone.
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
    public void aNetworkListedAsWpa2AndWpa3UnderOneIdConfirmsTheWarning() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        int[] ids = replaceWithPendingRemoval(wifi);
        boot(4);
        assertTrue(WifiNetworkStore.put(context, new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, ids[0], WifiNetworkInstaller.State.CONFIGURED, "wifi:saved")));
        // The platform lists the tracked id with the WPA3 type first, WPA2 as well.
        wifi.securities.put(ids[0], Security.SAE);
        wifi.alsoListedAs.put(ids[0], Security.WPA);
        int removeCalls = wifi.removeCalls;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertTrue(pendingIds().isEmpty());
        assertEquals(removeCalls, wifi.removeCalls);
        // Deletion stays strict: the same ambiguous listing never authorises a removal.
        assertFalse(WifiNetworkInstaller.ownedAs(wifi, "Staff", ids[0], Security.WPA));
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
            assertFalse(WifiNetworkInstaller.uninstall(wifi, "Staff", id));
            assertEquals(0, wifi.removeCalls);
            assertTrue(wifi.ssids.containsKey(id));
        }
    }

    @Test
    public void uninstallReplacedNeverRemovesAnIdListedUnderConflictingSecurities() {
        for (Security[] order : new Security[][] {{Security.WPA, Security.SAE}, {Security.SAE, Security.WPA}}) {
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            int id = ambiguousStaff(wifi, order[0], order[1]);
            assertFalse(WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id));
            assertEquals(0, wifi.removeCalls);
            assertTrue(wifi.ssids.containsKey(id));
        }
    }

    @Test
    public void afterARebootAnAmbiguousListingNeverAuthorisesRemovalInEitherOrder() {
        for (Security[] order : new Security[][] {{Security.WPA, Security.SAE}, {Security.SAE, Security.WPA}}) {
            SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
            int id = ambiguousStaff(wifi, order[0], order[1]);
            assertFalse(WifiNetworkInstaller.ownedAs(wifi, "Staff", id, Security.WPA));
            assertFalse(WifiNetworkInstaller.uninstallReplacedAfterReboot(wifi, "Staff", id, Security.WPA));
            assertEquals(0, wifi.removeCalls);
        }
    }

    @Test
    public void aDocumentRemovalOfAnAmbiguousIdKeepsTheEntryAndReportsFailure() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        assertNull(WifiNetworks.apply(context, plan(network("Staff", "WPA", "staff-pass-1")), wifi));
        int id = stored("Staff").networkId();
        wifi.alsoListedAs.put(id, Security.SAE);
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, plan(), wifi));
        assertNotNull(stored("Staff"));
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(id));

        wifi.alsoListedAs.clear();
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertNull(stored("Staff"));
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
            assertFalse(mode, WifiNetworkInstaller.uninstall(wifi, "Staff", id));
            assertFalse(mode, WifiNetworkInstaller.uninstallReplaced(wifi, "Staff", id));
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
        assertNotNull(stored("Staff"));
        assertEquals(0, wifi.removeCalls);

        wifi.securityReadEmpty = false;
        assertNull(WifiNetworks.apply(context, plan(), wifi));
        assertNull(stored("Staff"));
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

    private List<Integer> pendingIds() {
        return WifiNetworkStore.readPendingRemovals(context).stream().map(WifiNetworkStore.Entry::networkId).toList();
    }
}
