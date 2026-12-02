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
import java.util.List;
import java.util.Map;

/**
 * A missing network listed again on Android 8 to 11 without proof that it is this
 * app's is recorded {@link WifiNetworks#READBACK_UNPROVEN}: uncertain, never removed
 * on that basis, and resolved by a later conclusive read (an id recorded in this
 * boot, or this app's own list on Android 12+), so it is never left behind.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiReadbackUnprovenTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        boot(3);
    }

    private void boot(int count) {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, count));
    }

    private static WifiNetworkStore.Entry staff(int id, State state, String code) {
        return new WifiNetworkStore.Entry("Staff", Security.WPA, false, WifiNetworkStore.Source.POLICY, id, state, code);
    }

    private WifiNetworkStore.Entry stored(String ssid) {
        return WifiNetworks.tracked(WifiNetworkStore.read(context), ssid);
    }

    private WifiPolicyPlan emptyPlan() {
        List<String> errors = new ArrayList<>();
        WifiPolicyPlan plan = WifiPolicyPlan.plan(List.of(), WifiNetworkStore.read(context), errors);
        assertTrue(errors.toString(), errors.isEmpty());
        return plan;
    }

    /** Android 8 to 11: every app's networks listed; {@code ours} under {@code id} as saved by this app. */
    private static SecurityAwareFakeWifi legacyWith(int id) {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyReadable = true;
        wifi.ssids.put(id, "Staff");
        wifi.securities.put(id, Security.WPA);
        return wifi;
    }

    /** A missing entry from an earlier boot, listed again on Android 8 to 11: unproven. */
    private SecurityAwareFakeWifi unprovenAfterReboot(int id) {
        assertTrue(WifiNetworkStore.put(context, staff(id, State.MISSING, "wifi:readback-missing")));
        boot(4);
        SecurityAwareFakeWifi wifi = legacyWith(id);
        WifiNetworks.reconcile(context, wifi);
        assertEquals(WifiNetworks.READBACK_UNPROVEN, stored("Staff").code());
        return wifi;
    }

    @Test
    public void unprovenIsNeitherOwnedElsewhereNorProvenOurs() {
        WifiNetworkStore.Entry now = WifiNetworks.readBack(staff(5, State.MISSING, "wifi:readback-missing"),
                Map.of(5, "Staff"), false, false);
        assertEquals(State.UNVERIFIED, now.state());
        assertEquals(5, now.networkId());
        assertFalse("not sticky", WifiNetworkInstaller.ownershipUnproven(now.code()));
        assertFalse("never removable on that basis", WifiNetworkInstaller.provenOwn(now.state(), now.code()));
        assertFalse(WifiNetworkStore.mayRecordRemoval(now));
        assertFalse(WifiNetworks.isWarning(now.code()));
    }

    @Test
    public void aMissingEntryListedUnderAnotherIdWithoutProofIsUnprovenToo() {
        // A missing entry keeps no id (-1) once a non-empty list lacked it.
        WifiNetworkStore.Entry now = WifiNetworks.readBack(staff(-1, State.MISSING, "wifi:readback-missing"),
                Map.of(9, "Staff"), false, false);
        assertEquals(WifiNetworks.READBACK_UNPROVEN, now.code());
        assertEquals(9, now.networkId());
        // A saved entry under another id is unchanged: another app's.
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, WifiNetworks.readBack(
                staff(5, State.CONFIGURED, "wifi:saved"), Map.of(9, "Staff"), false, false).code());
    }

    @Test
    public void unprovenStaysUnprovenOnInconclusiveReads() {
        WifiNetworkStore.Entry unproven = staff(5, State.UNVERIFIED, WifiNetworks.READBACK_UNPROVEN);
        assertEquals(unproven, WifiNetworks.readBack(unproven, Map.of(5, "Staff"), false, false));
        assertEquals(unproven, WifiNetworks.readBack(unproven, null, false, false));
        // Listed under another id after a reboot: still uncertain, never made sticky.
        WifiNetworkStore.Entry moved = WifiNetworks.readBack(unproven, Map.of(8, "Staff"), false, false);
        assertEquals(WifiNetworks.READBACK_UNPROVEN, moved.code());
        assertEquals(8, moved.networkId());
        assertEquals(State.MISSING, WifiNetworks.readBack(unproven, Map.of(7, "Other"), false, false).state());
    }

    @Test
    public void aSameBootIdMatchResolvesUnproven() {
        WifiNetworkStore.Entry unproven = staff(5, State.UNVERIFIED, WifiNetworks.READBACK_UNPROVEN);
        WifiNetworkStore.Entry now = WifiNetworks.readBack(unproven, Map.of(5, "Staff"), false, true);
        assertEquals(State.CONFIGURED, now.state());
        assertEquals("wifi:saved", now.code());
    }

    @Test
    public void androidTwelveOwnListResolvesUnproven() {
        WifiNetworkStore.Entry unproven = staff(5, State.UNVERIFIED, WifiNetworks.READBACK_UNPROVEN);
        WifiNetworkStore.Entry ours = WifiNetworks.readBack(unproven, Map.of(5, "Staff"), true, false);
        assertEquals(State.CONFIGURED, ours.state());
        assertEquals("wifi:saved", ours.code());
        // Not in this app's own list: missing, still not recorded as another app's.
        WifiNetworkStore.Entry absent = WifiNetworks.readBack(unproven, Map.of(9, "Other"), true, false);
        assertEquals(State.MISSING, absent.state());
        assertFalse(WifiNetworkInstaller.ownershipUnproven(absent.code()));
    }

    @Test
    public void unprovenKeepsTheSetupWizardVisible() {
        // Android 12+: every saved network is this app's own.
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi() {
            @Override
            public Map<Integer, String> allNetworks() {
                return new java.util.HashMap<>(ssids);
            }
        };
        wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        assertFalse(SetupNetworkGuard.mayDeleteNetwork(wifi, List.of(
                new SetupNetworkGuard.Tracked(true, State.CONFIGURED, "wifi:saved"))));
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, List.of(
                new SetupNetworkGuard.Tracked(true, State.UNVERIFIED, WifiNetworks.READBACK_UNPROVEN))));
    }

    @Test
    public void upgradeToAndroidTwelveConfirmsTheUnprovenEntry() {
        SecurityAwareFakeWifi wifi = unprovenAfterReboot(21);
        // The same tablet after an OS upgrade: this app's own list names id 21.
        wifi.legacyReadable = false;
        List<String> notes = WifiNetworks.reconcile(context, wifi);
        assertEquals(State.CONFIGURED, stored("Staff").state());
        assertEquals("wifi:saved", stored("Staff").code());
        assertTrue(notes.toString(), notes.isEmpty());
    }

    @Test
    public void droppedWhileUnprovenIsNeverRemovedOnAndroidElevenAndIsRemovedAfterTheUpgrade() {
        SecurityAwareFakeWifi wifi = unprovenAfterReboot(21);
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, emptyPlan(), wifi));
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(21));
        // Kept as a pending removal without provenance or id boot, so only a
        // confirming listing removes it, and reported until then.
        List<WifiNetworkStore.Pending> pending = WifiNetworkStore.readPending(context);
        assertEquals(1, pending.size());
        assertEquals(21, pending.get(0).entry().networkId());
        assertEquals(-1, pending.get(0).idBoot());
        assertFalse(pending.get(0).ownProven());
        assertNull(stored("Staff"));

        // Still Android 11, still unproven: never removed by the id alone.
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        wifi.legacyReadable = false;
        wifi.legacyUnreadable = true;
        assertTrue(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertEquals(0, wifi.removeCalls);

        // Upgraded: this app's own list confirms the id, so it is removed, not left behind.
        wifi.legacyUnreadable = false;
        assertFalse(WifiNetworks.reconcile(context, wifi).contains("wifi:remove-pending"));
        assertFalse(wifi.ssids.containsKey(21));
        assertTrue(WifiNetworkStore.readPending(context).isEmpty());
    }

    @Test
    public void anotherAppsNetworkLeftUnprovenIsForgottenNotRemovedAfterTheUpgrade() {
        assertTrue(WifiNetworkStore.put(context, staff(21, State.MISSING, "wifi:readback-missing")));
        boot(4);
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyReadable = true;
        wifi.foreignSsids.put(21, "Staff");
        wifi.foreignSecurities.put(21, Security.WPA);
        WifiNetworks.reconcile(context, wifi);
        assertEquals(WifiNetworks.READBACK_UNPROVEN, stored("Staff").code());
        assertEquals("wifi:remove-failed", WifiNetworks.apply(context, emptyPlan(), wifi));
        // Upgraded: this app's own list (complete, with another network of this app)
        // does not carry it, so the record is dropped and the other app's network stays.
        wifi.legacyReadable = false;
        wifi.ssids.put(30, "Lab");
        wifi.securities.put(30, Security.WPA);
        WifiNetworks.reconcile(context, wifi);
        assertEquals(0, wifi.removeCalls);
        assertTrue(WifiNetworkStore.readPending(context).isEmpty());
    }

    @Test
    public void aSecurityChangeOfAnUnprovenEntryIsSavedAndTheOldOneIsNeverRemovedByIdAlone() {
        SecurityAwareFakeWifi wifi = unprovenAfterReboot(21);
        WifiNetworkStore.Entry previous = stored("Staff");
        WifiNetworks.Saved saved;
        synchronized (WifiNetworkStore.class) {
            saved = WifiNetworks.saveReplacing(context, wifi, previous, new WifiNetworkSpec("Staff", Security.SAE, false),
                    "staff-pass-2".toCharArray(), WifiNetworkStore.Source.POLICY);
        }
        assertFalse(saved.result().state() == State.FAILED);
        assertFalse(saved.replacedRemoved());
        assertTrue(wifi.ssids.containsKey(21));
        List<WifiNetworkStore.Pending> pending = WifiNetworkStore.readPending(context);
        assertEquals(1, pending.size());
        assertFalse(pending.get(0).ownProven());
        assertEquals(-1, pending.get(0).idBoot());
    }
}
