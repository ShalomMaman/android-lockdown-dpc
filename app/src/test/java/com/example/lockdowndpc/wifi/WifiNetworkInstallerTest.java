package com.example.lockdowndpc.wifi;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.policy.LockdownPackages;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;
import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import org.junit.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class WifiNetworkInstallerTest {

    /**
     * The platform's saved networks: one configuration per SSID, each with the app
     * that created it. An update keeps the creator, as WifiConfigManager does.
     */
    static class FakeWifi implements WifiNetworkInstaller.Gateway {
        static final String US = "dpc";
        final Map<Integer, String> ssids = new LinkedHashMap<>();
        final Map<Integer, String> creators = new HashMap<>();
        final List<String> calls = new ArrayList<>();
        final List<String> secretsSeen = new ArrayList<>();
        boolean creatorKnown = true;
        boolean savedReadable = true;
        /** Android 12 and later, where the ownership read itself fails. */
        boolean ownReadFails;
        boolean refuseAdd;
        boolean refuseRemove;
        int nextId = 10;

        @Override
        public int add(WifiNetworkSpec spec, char[] secret) {
            calls.add("add");
            secretsSeen.add(secret == null ? "" : new String(secret));
            if (refuseAdd) {
                return -1;
            }
            for (Map.Entry<Integer, String> entry : ssids.entrySet()) {
                if (entry.getValue().equals(spec.ssid())) {
                    return entry.getKey();
                }
            }
            int id = nextId++;
            ssids.put(id, spec.ssid());
            creators.put(id, US);
            return id;
        }

        @Override
        public boolean remove(int networkId) {
            calls.add("remove");
            if (refuseRemove) {
                return false;
            }
            creators.remove(networkId);
            return ssids.remove(networkId) != null;
        }

        @Override
        public boolean enable(int networkId, boolean connect) {
            calls.add(connect ? "connect" : "enable");
            return ssids.containsKey(networkId);
        }

        @Override
        public boolean ownershipKnowable() {
            return creatorKnown;
        }

        @Override
        public Map<Integer, String> ownNetworks() {
            if (!creatorKnown) {
                return null;
            }
            if (ownReadFails) {
                throw new SecurityException("unreadable");
            }
            Map<Integer, String> own = new HashMap<>();
            ssids.forEach((id, ssid) -> {
                if (US.equals(creators.get(id))) {
                    own.put(id, ssid);
                }
            });
            return own;
        }

        @Override
        public Map<Integer, String> savedNetworks() {
            if (!savedReadable) {
                return null;
            }
            return new HashMap<>(ssids);
        }
    }

    private static final WifiNetworkSpec SCHOOL = new WifiNetworkSpec("School", Security.WPA, false);

    @Test
    public void savesANewNetworkAsItsOwnAndReadsItBack() {
        FakeWifi wifi = new FakeWifi();
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(State.CONFIGURED, result.state());
        assertEquals("wifi:saved", result.code());
        assertEquals(List.of("add", "enable"), wifi.calls);
        assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
    }

    /** The setup wizard saved the network; hiding the wizard would delete it. */
    @Test
    public void takesOverANetworkAnotherAppCreated() {
        FakeWifi wifi = new FakeWifi();
        wifi.ssids.put(3, "School");
        wifi.creators.put(3, LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(State.CONFIGURED, result.state());
        // The device may have been connected through the deleted configuration: rejoin now.
        assertEquals(List.of("add", "remove", "add", "connect"), wifi.calls);
        assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
        assertFalse(wifi.ssids.containsKey(3));
    }

    /** Before Android 12 the creator is unknowable, so the network is always re-created as ours. */
    @Test
    public void recreatesWhenTheCreatorIsUnknowable() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.ssids.put(3, "School");
        wifi.creators.put(3, LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(List.of("add", "remove", "add", "connect"), wifi.calls);
        assertEquals(State.CONFIGURED, result.state());
        assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
    }

    @Test
    public void aNetworkThatCannotBeTakenOverIsReportedNotOwned() {
        FakeWifi wifi = new FakeWifi();
        wifi.refuseRemove = true;
        wifi.ssids.put(3, "School");
        wifi.creators.put(3, LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(State.UNVERIFIED, result.state());
        assertEquals("wifi:not-owned", result.code());
    }

    @Test
    public void anUnknowableCreatorThatCannotBeTakenOverIsNotClaimedAsSaved() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.refuseRemove = true;
        wifi.ssids.put(3, "School");
        wifi.creators.put(3, LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(State.UNVERIFIED, result.state());
        assertEquals("wifi:not-owned", result.code());
    }

    @Test
    public void aNetworkAlreadyOursIsUpdatedInPlaceWithoutADisconnect() {
        FakeWifi wifi = new FakeWifi();
        wifi.ssids.put(3, "School");
        wifi.creators.put(3, FakeWifi.US);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(List.of("add", "enable"), wifi.calls);
        assertEquals(3, result.networkId());
    }

    @Test
    public void aRefusedAddFailsWithACodeAndNoValue() {
        FakeWifi wifi = new FakeWifi();
        wifi.refuseAdd = true;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(State.FAILED, result.state());
        assertEquals("wifi:add-failed", result.code());
        assertFalse(result.toString().contains("correct horse"));
    }

    @Test
    public void anInvalidPassphraseNeverReachesThePlatform() {
        FakeWifi wifi = new FakeWifi();
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "short".toCharArray());
        assertEquals(State.FAILED, result.state());
        assertEquals("wifi:password-length", result.code());
        assertTrue(wifi.calls.isEmpty());
    }

    /** The stored id now names another network: removing by id alone would delete that one. */
    @Test
    public void uninstallLeavesAnotherNetworkThatNowHoldsTheStoredId() {
        FakeWifi wifi = new FakeWifi();
        wifi.ssids.put(12, "Library");
        wifi.creators.put(12, FakeWifi.US);
        // No network of this app carries "School" any more, so it is already gone.
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("Library", wifi.ssids.get(12));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** The stored id now names another network while this SSID lives under a new id: neither is removed. */
    @Test
    public void uninstallNeverGuessesWhenTheSsidMovedToAnotherId() {
        FakeWifi wifi = new FakeWifi();
        wifi.ssids.put(12, "Library");
        wifi.creators.put(12, FakeWifi.US);
        wifi.ssids.put(13, "School");
        wifi.creators.put(13, FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("Library", wifi.ssids.get(12));
        assertEquals("School", wifi.ssids.get(13));
        assertFalse(wifi.calls.contains("remove"));
    }

    @Test
    public void uninstallRemovesTheNetworkWhileTheIdStillNamesIt() {
        FakeWifi wifi = new FakeWifi();
        wifi.ssids.put(12, "School");
        wifi.creators.put(12, FakeWifi.US);
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertFalse(wifi.ssids.containsKey(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /** Before Android 12 the creator is unknowable: the saved list still has to confirm the SSID. */
    @Test
    public void uninstallChecksTheSavedListWhereTheCreatorIsUnknown() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.ssids.put(12, "Library");
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("Library", wifi.ssids.get(12));
        assertTrue(wifi.calls.isEmpty());
    }

    /**
     * Android 10 and 11: neither list is readable, so the id cannot be checked. The
     * stored id is still removed, as before the SSID check existed.
     */
    @Test
    public void uninstallRemovesByIdWhereNoListIsReadable() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        wifi.ssids.put(12, "School");
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertFalse(wifi.ssids.containsKey(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /** Unreadable lists and a refused removal: nothing confirms the network is gone. */
    @Test
    public void uninstallReportsARefusedRemovalWhereNoListIsReadable() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        wifi.refuseRemove = true;
        wifi.ssids.put(12, "School");
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("School", wifi.ssids.get(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /** Before Android 12 with a readable saved list, a mismatched id is still left alone. */
    @Test
    public void uninstallLeavesAMismatchedIdWhereOnlyTheSavedListIsReadable() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.ssids.put(12, "Library");
        wifi.ssids.put(13, "School");
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("Library", wifi.ssids.get(12));
        assertEquals("School", wifi.ssids.get(13));
        assertFalse(wifi.calls.contains("remove"));
    }

    /**
     * Android 12 and later: the ownership read fails. The saved list shows the
     * stored id under the same SSID, but nothing is removed and the failure is reported.
     */
    @Test
    public void uninstallRemovesNothingWhenTheOwnershipReadFails() {
        FakeWifi wifi = new FakeWifi();
        wifi.ownReadFails = true;
        wifi.ssids.put(12, "School");
        wifi.creators.put(12, "other-app");
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("School", wifi.ssids.get(12));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** Android 12 and later with both lists unreadable: still no removal by id. */
    @Test
    public void uninstallRemovesNothingWhenNoListIsReadableOnAndroid12() {
        FakeWifi wifi = new FakeWifi();
        wifi.ownReadFails = true;
        wifi.savedReadable = false;
        wifi.ssids.put(12, "School");
        wifi.creators.put(12, FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12));
        assertEquals("School", wifi.ssids.get(12));
        assertTrue(wifi.calls.isEmpty());
    }

    /** A failed ownership read is never reported as a verified network. */
    @Test
    public void readBackIsUnverifiedWhenTheOwnershipReadFails() {
        FakeWifi wifi = new FakeWifi();
        wifi.ownReadFails = true;
        wifi.ssids.put(12, "School");
        assertEquals(State.UNVERIFIED, WifiNetworkInstaller.readBack(wifi, "School", 12));
        assertNull(WifiNetworkInstaller.visibleNetworks(wifi));
    }

    @Test
    public void readBackFindsTheNetworkByNameEvenUnderANewId() {
        Map<Integer, String> own = Map.of(42, "School");
        assertEquals(42, WifiNetworkInstaller.find(own, "School", 7));
        assertEquals(-1, WifiNetworkInstaller.find(own, "Other", 42));
        assertEquals(-1, WifiNetworkInstaller.find(null, "School", 42));
    }

    @Test
    public void openNetworksTakeNoPassphraseAndWpaNeedsOne() {
        assertNull(WifiNetworkSpec.passphraseProblem(Security.NONE, null));
        assertEquals("password-not-allowed", WifiNetworkSpec.passphraseProblem(Security.NONE, "x".toCharArray()));
        assertEquals("password-required", WifiNetworkSpec.passphraseProblem(Security.WPA, null));
        assertEquals("password-required", WifiNetworkSpec.passphraseProblem(Security.SAE, new char[0]));
        assertNull(WifiNetworkSpec.passphraseProblem(Security.WPA, "a".repeat(64).toCharArray()));
        assertEquals("password-length", WifiNetworkSpec.passphraseProblem(Security.SAE, "a".repeat(64).toCharArray()));
        assertEquals("password-not-ascii", WifiNetworkSpec.passphraseProblem(Security.WPA, "סיסמהארוכה1".toCharArray()));
    }

    @Test
    public void onlyOpenWpaAndWpa3AreSupported() {
        assertEquals(Security.WPA, Security.fromWire("WPA"));
        assertEquals(Security.SAE, Security.fromWire("SAE"));
        assertNull(Security.fromWire("WEP"));
        assertNull(Security.fromWire("EAP"));
        assertNull(Security.fromWire("wpa"));
    }

    @Test
    public void ssidRules() {
        assertNull(WifiNetworkSpec.ssidProblem("בית ספר"));
        assertEquals("ssid-missing", WifiNetworkSpec.ssidProblem(""));
        assertEquals("ssid-too-long", WifiNetworkSpec.ssidProblem("א".repeat(17)));
        assertEquals("ssid-invalid", WifiNetworkSpec.ssidProblem("a\nb"));
    }

    @Test
    public void wipeOverwritesThePassphrase() {
        char[] secret = "correct horse".toCharArray();
        WifiNetworkSpec.wipe(secret);
        assertArrayEquals(new char[13], secret);
        WifiNetworkSpec.wipe(null);
    }

    @Test
    public void theSetupWizardIsLeftAloneUntilSetupCompletes() {
        assertTrue(LockdownPackages.leftAloneDuringSetup(LockdownPackages.SETUP_WIZARD, false));
        assertFalse(LockdownPackages.leftAloneDuringSetup(LockdownPackages.SETUP_WIZARD, true));
        assertFalse(LockdownPackages.leftAloneDuringSetup("com.android.documentsui", false));
        assertTrue(LockdownPackages.KIOSK_ESCAPE_SURFACES.contains(LockdownPackages.SETUP_WIZARD));
    }
}
