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
import java.util.Map;

/**
 * A stored network id is evidence only when it was recorded in the current boot: an
 * id from an earlier boot, or a record without its id's boot, never counts.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WifiIdBootEvidenceTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void bootCount() {
        boot(3);
    }

    private void boot(int count) {
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, count));
    }

    private void unknownBoot() {
        assertTrue(Settings.Global.putString(context.getContentResolver(), Settings.Global.BOOT_COUNT, null));
    }

    private List<Integer> pendingIds() {
        return WifiNetworkStore.readPendingRemovals(context).stream().map(WifiNetworkStore.Entry::networkId).toList();
    }

    private WifiNetworkStore.Entry stored(String ssid) {
        return WifiNetworks.tracked(WifiNetworkStore.read(context), ssid);
    }

    /** Android 8 to 11, no readable listing; the platform hands the SAE save the old WPA id. */
    private static SecurityAwareFakeWifi sameIdForTheReplacement() {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi() {
            @Override
            public int add(WifiNetworkSpec spec, char[] secret) {
                Integer old = idOf(spec.ssid(), Security.WPA);
                if (spec.security() == Security.SAE && old != null) {
                    securities.put(old, Security.SAE);
                    return old;
                }
                return super.add(spec, secret);
            }
        };
        return wifi;
    }

    private WifiNetworkStore.Entry staffSaved(SecurityAwareFakeWifi wifi) {
        int id = wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        WifiNetworkStore.Entry previous = new WifiNetworkStore.Entry("Staff", Security.WPA, false,
                WifiNetworkStore.Source.POLICY, id, State.CONFIGURED, "wifi:saved");
        assertTrue(WifiNetworkStore.put(context, previous));
        wifi.legacyUnreadable = true;
        return previous;
    }

    private WifiNetworks.Saved replaceWithSae(SecurityAwareFakeWifi wifi, WifiNetworkStore.Entry previous,
                                              boolean removeNow) {
        return WifiNetworks.saveReplacing(context, wifi, previous, new WifiNetworkSpec("Staff", Security.SAE, false),
                "staff-pass-2".toCharArray(), WifiNetworkStore.Source.POLICY, removeNow);
    }

    // (a) saveReplacing: the returned id equal to the previous one.

    @Test
    public void anEqualIdFromThisBootIsAnUpdateInPlace() {
        SecurityAwareFakeWifi wifi = sameIdForTheReplacement();
        WifiNetworkStore.Entry previous = staffSaved(wifi);
        WifiNetworks.Saved saved = replaceWithSae(wifi, previous, true);
        assertEquals(previous.networkId(), saved.result().networkId());
        assertTrue(saved.replacedRemoved());
        assertTrue(pendingIds().isEmpty());
    }

    @Test
    public void anEqualIdFromAnEarlierBootKeepsThePendingRemoval() {
        SecurityAwareFakeWifi wifi = sameIdForTheReplacement();
        WifiNetworkStore.Entry previous = staffSaved(wifi);
        boot(4);
        WifiNetworks.Saved saved = replaceWithSae(wifi, previous, true);
        assertEquals(previous.networkId(), saved.result().networkId());
        assertFalse("not confirmed gone", saved.replacedRemoved());
        assertEquals(List.of(previous.networkId()), pendingIds());
        // UNKNOWN (no listing): nothing is removed, the saved network stays.
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(previous.networkId()));
    }

    @Test
    public void anEqualIdFromAnEarlierBootStaysPendingWhenTheRemovalIsDeferred() {
        SecurityAwareFakeWifi wifi = sameIdForTheReplacement();
        WifiNetworkStore.Entry previous = staffSaved(wifi);
        boot(4);
        WifiNetworks.Saved saved = replaceWithSae(wifi, previous, false);
        assertTrue(saved.replacedDeferred());
        assertEquals(List.of(previous.networkId()), pendingIds());
        assertEquals(0, wifi.removeCalls);
    }

    @Test
    public void anEqualIdWithoutARecordedBootKeepsThePendingRemoval() {
        SecurityAwareFakeWifi wifi = sameIdForTheReplacement();
        unknownBoot();
        WifiNetworkStore.Entry previous = staffSaved(wifi);
        assertEquals("legacy record without idBoot", -1, WifiNetworkStore.idBoot(context, previous));
        boot(3);
        WifiNetworks.Saved saved = replaceWithSae(wifi, previous, true);
        assertFalse(saved.replacedRemoved());
        assertEquals(List.of(previous.networkId()), pendingIds());
        assertEquals(0, wifi.removeCalls);
        assertTrue(wifi.ssids.containsKey(previous.networkId()));
    }

    @Test
    public void anEqualIdFromAnEarlierBootWithAnUnknownBootNowKeepsThePendingRemoval() {
        SecurityAwareFakeWifi wifi = sameIdForTheReplacement();
        WifiNetworkStore.Entry previous = staffSaved(wifi);
        unknownBoot();
        WifiNetworks.Saved saved = replaceWithSae(wifi, previous, true);
        assertFalse(saved.replacedRemoved());
        assertEquals(List.of(previous.networkId()), pendingIds());
        assertEquals(0, wifi.removeCalls);
    }

    // (b) readBack on Android 8 to 11 (a list of every app's networks).

    private static WifiNetworkStore.Entry staff(int id, State state, String code) {
        return new WifiNetworkStore.Entry("Staff", Security.WPA, false, WifiNetworkStore.Source.POLICY, id, state, code);
    }

    @Test
    public void theRecordedIdFromThisBootIsStillOurs() {
        WifiNetworkStore.Entry missing = staff(5, State.MISSING, "wifi:readback-missing");
        WifiNetworkStore.Entry now = WifiNetworks.readBack(missing, Map.of(5, "Staff"), false, true);
        assertEquals(State.CONFIGURED, now.state());
        assertEquals("wifi:saved", now.code());
    }

    @Test
    public void theRecordedIdFromAnUnprovenBootNeverPromotesAMissingEntry() {
        WifiNetworkStore.Entry missing = staff(5, State.MISSING, "wifi:readback-missing");
        WifiNetworkStore.Entry now = WifiNetworks.readBack(missing, Map.of(5, "Staff"), false, false);
        // Uncertain, not another app's: a later conclusive read may still confirm it.
        assertEquals(WifiNetworks.READBACK_UNPROVEN, now.code());
        assertEquals(State.UNVERIFIED, now.state());
        assertFalse(WifiNetworkInstaller.ownershipUnproven(now.code()));
        assertFalse("never removable on that basis", WifiNetworkInstaller.provenOwn(now.state(), now.code()));
        assertFalse(WifiNetworkStore.mayRecordRemoval(now));
        // The boot-unknown overload is the same.
        assertEquals(now, WifiNetworks.readBack(missing, Map.of(5, "Staff"), false));
    }

    @Test
    public void theRecordedIdFromAnUnprovenBootKeepsTheRecordAsItWas() {
        WifiNetworkStore.Entry saved = staff(5, State.CONFIGURED, "wifi:saved");
        assertEquals(saved, WifiNetworks.readBack(saved, Map.of(5, "Staff"), false, false));
        WifiNetworkStore.Entry unverified = staff(5, State.UNVERIFIED, "wifi:readback-unavailable");
        assertEquals(unverified, WifiNetworks.readBack(unverified, Map.of(5, "Staff"), false, false));
        WifiNetworkStore.Entry elsewhere = staff(5, State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE);
        assertEquals(elsewhere, WifiNetworks.readBack(elsewhere, Map.of(5, "Staff"), false, false));
    }

    @Test
    public void androidTwelveOwnListIsUnchanged() {
        WifiNetworkStore.Entry missing = staff(5, State.MISSING, "wifi:readback-missing");
        WifiNetworkStore.Entry now = WifiNetworks.readBack(missing, Map.of(5, "Staff"), true, false);
        assertEquals(State.CONFIGURED, now.state());
        assertEquals("wifi:saved", now.code());
        assertEquals("wifi:saved", WifiNetworks.readBack(missing, Map.of(9, "Staff"), true, false).code());
    }

    private SecurityAwareFakeWifi legacyListWithStaff(int id) {
        SecurityAwareFakeWifi wifi = new SecurityAwareFakeWifi();
        wifi.legacyReadable = true;
        wifi.foreignSsids.put(id, "Staff");
        wifi.foreignSecurities.put(id, Security.WPA);
        return wifi;
    }

    @Test
    public void reconcileInTheRecordingBootRestoresTheEntry() {
        assertTrue(WifiNetworkStore.put(context, staff(21, State.MISSING, "wifi:readback-missing")));
        WifiNetworks.reconcile(context, legacyListWithStaff(21));
        assertEquals("wifi:saved", stored("Staff").code());
        assertEquals(State.CONFIGURED, stored("Staff").state());
    }

    @Test
    public void reconcileAfterARebootDoesNotClaimTheSameIdAsOurs() {
        assertTrue(WifiNetworkStore.put(context, staff(21, State.MISSING, "wifi:readback-missing")));
        boot(4);
        WifiNetworks.reconcile(context, legacyListWithStaff(21));
        WifiNetworkStore.Entry now = stored("Staff");
        assertEquals(WifiNetworks.READBACK_UNPROVEN, now.code());
        assertEquals(State.UNVERIFIED, now.state());
        assertFalse(WifiNetworkStore.mayRecordRemoval(now));
        assertFalse(WifiNetworkInstaller.provenOwn(now.state(), now.code()));
    }

    @Test
    public void reconcileOfALegacyRecordWithoutIdBootDoesNotClaimTheSameIdAsOurs() {
        unknownBoot();
        assertTrue(WifiNetworkStore.put(context, staff(21, State.MISSING, "wifi:readback-missing")));
        boot(3);
        assertEquals(-1, WifiNetworkStore.idBoot(context, stored("Staff")));
        WifiNetworks.reconcile(context, legacyListWithStaff(21));
        WifiNetworkStore.Entry now = stored("Staff");
        assertEquals(WifiNetworks.READBACK_UNPROVEN, now.code());
        assertEquals(State.UNVERIFIED, now.state());
        assertFalse(WifiNetworkStore.mayRecordRemoval(now));
        assertFalse(WifiNetworkInstaller.provenOwn(now.state(), now.code()));
    }
}
