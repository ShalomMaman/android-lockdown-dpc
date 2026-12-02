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
        final Map<Integer, Security> securities = new HashMap<>();
        final List<String> calls = new ArrayList<>();
        final List<String> secretsSeen = new ArrayList<>();
        boolean creatorKnown = true;
        boolean savedReadable = true;
        /** Android 12 and later, where the ownership read itself fails. */
        boolean ownReadFails;
        boolean refuseAdd;
        boolean refuseRemove;
        boolean refuseConnect;
        /** Refuses to enable at all (auto-join), as a platform that rejects the id. */
        boolean refuseEnable;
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
            securities.put(id, spec.security());
            return id;
        }

        @Override
        public boolean remove(int networkId) {
            calls.add("remove");
            if (refuseRemove) {
                return false;
            }
            creators.remove(networkId);
            securities.remove(networkId);
            return ssids.remove(networkId) != null;
        }

        @Override
        public boolean enable(int networkId, boolean connect) {
            calls.add(connect ? "connect" : "enable");
            return !refuseEnable && !(connect && refuseConnect) && ssids.containsKey(networkId);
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

        /** False: the whole saved list cannot be read (getConfiguredNetworks refused or empty). */
        boolean allReadable = true;

        @Override
        public Map<Integer, String> allNetworks() {
            return allReadable && !ssids.isEmpty() ? new HashMap<>(ssids) : null;
        }

        /** One read: this app's networks where ownership is knowable, else the saved list. */
        @Override
        public Map<Integer, WifiNetworkInstaller.Listed> listing() {
            Map<Integer, String> names = creatorKnown ? ownNetworks() : savedNetworks();
            if (names == null) {
                return null;
            }
            Map<Integer, WifiNetworkInstaller.Listed> out = new HashMap<>();
            names.forEach((id, ssid) -> {
                java.util.Set<Security> set = java.util.EnumSet.noneOf(Security.class);
                if (securities.get(id) != null) {
                    set.add(securities.get(id));
                }
                out.put(id, new WifiNetworkInstaller.Listed(ssid, set, false));
            });
            return out;
        }

        @Override
        public boolean listingComplete() {
            return creatorKnown;
        }

        void put(int id, String ssid, String creator) {
            ssids.put(id, ssid);
            securities.put(id, Security.WPA);
            if (creator != null) {
                creators.put(id, creator);
            }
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

    private static FakeWifi wizardSavedSchool(boolean android12) {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = android12;
        wifi.put(3, "School", LockdownPackages.SETUP_WIZARD);
        return wifi;
    }

    private static final String PASS = "correct horse";

    /**
     * The setup wizard saved the network; hiding the wizard would delete it. The
     * installer keeps it as it is, still the wizard's, enables it and warns: on every
     * Android level (8 to 11 with the saved list readable or not, and 12+).
     */
    @Test
    public void anotherAppsNetworkIsNeverRemovedOnAnyAndroidLevel() {
        for (int level = 0; level < 3; level++) {
            FakeWifi wifi = wizardSavedSchool(level == 2);
            wifi.savedReadable = level != 0;
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
            String label = "level " + level;
            assertEquals(label, List.of("add", "enable"), wifi.calls);
            assertEquals(label, WifiNetworkInstaller.OWNED_ELSEWHERE, result.code());
            assertEquals(label, State.CONFIGURED, result.state());
            assertEquals(label, 3, result.networkId());
            assertEquals(label, LockdownPackages.SETUP_WIZARD, wifi.creators.get(3));
            assertEquals(label, "School", wifi.ssids.get(3));
        }
    }

    /** Even a refused remove or a refused re-save cannot matter: neither is ever attempted. */
    @Test
    public void anOwnedElsewhereSaveNeverRemovesEvenWhenTheRemoveWouldSucceed() {
        for (boolean android12 : new boolean[] {false, true}) {
            FakeWifi wifi = wizardSavedSchool(android12);
            WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
            WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
            assertFalse(wifi.calls.contains("remove"));
            assertTrue(wifi.ssids.containsKey(3));
        }
    }

    /** Kept and warned even when Android refuses to enable it: never FAILED. */
    @Test
    public void anOwnedElsewhereNetworkThatCannotBeEnabledIsUnverifiedNotFailed() {
        FakeWifi wifi = wizardSavedSchool(true);
        wifi.refuseEnable = true;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertEquals(State.UNVERIFIED, result.state());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, result.code());
        assertTrue(wifi.ssids.containsKey(3));
    }

    /** Android 12+: an ownership read that fails proves nothing, so nothing is removed. */
    @Test
    public void anUnreadableOwnershipIsOwnedElsewhere() {
        FakeWifi wifi = new FakeWifi();
        wifi.ownReadFails = true;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, result.code());
        assertFalse(wifi.calls.contains("remove"));
    }

    /** Android 8 to 11 with a readable list: a new id that appears with the add is this app's own. */
    @Test
    public void beforeAndroid12ANewConfigurationIsProvenByTheListing() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(3, "Other", LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertEquals("wifi:saved", result.code());
        assertEquals(State.CONFIGURED, result.state());
    }

    /** Android 10 and 11 without location access: nothing can be proven, so even a new save warns. */
    @Test
    public void beforeAndroid12AnUnreadableListProvesNothing() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, result.code());
        assertFalse(wifi.calls.contains("remove"));
    }

    /** Android 8 to 11: an update in place of a configuration recorded as this app's own keeps that creator. */
    @Test
    public void beforeAndroid12AnUpdateOfARecordedOwnNetworkIsSaved() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(3, "School", FakeWifi.US);
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray()).code());
        assertEquals("wifi:saved", WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray(), 3).code());
        assertFalse(wifi.calls.contains("remove"));
    }

    /**
     * Android 8 to 11: a record for the same SSID and security proves only its own
     * id. A save that lands on another id (the recorded configuration was deleted
     * and another app saved the network again) is not proven this app's.
     */
    @Test
    public void beforeAndroid12AnEarlierRecordIsNoProofForANewId() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(7, "School", LockdownPackages.SETUP_WIZARD);
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray(), 3);
        assertEquals(7, result.networkId());
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE, result.code());
        assertFalse(WifiNetworkInstaller.provenOwn(result.state(), result.code()));
        assertFalse(wifi.calls.contains("remove"));
        // With the listing unreadable (Android 10 and 11) the same holds.
        wifi.savedReadable = false;
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray(), 3).code());
    }

    /** A pending record without ownership provenance never takes the current-boot id-only path. */
    @Test
    public void aListingOnlyRemovalNeverRemovesByIdAlone() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        wifi.put(12, "School", null);
        assertFalse(WifiNetworkInstaller.uninstallListedOnly(wifi, "School", 12, Security.WPA, true));
        assertTrue(wifi.calls.isEmpty());
        assertEquals("School", wifi.ssids.get(12));
        // A readable listing that confirms it within the boot still removes it.
        wifi.savedReadable = true;
        assertTrue(WifiNetworkInstaller.uninstallListedOnly(wifi, "School", 12, Security.WPA, true));
        assertFalse(wifi.ssids.containsKey(12));
    }

    /** The proof flag never overrides the Android 12+ ownership read. */
    @Test
    public void onAndroid12ARecordedOwnershipNeverOverridesTheOwnershipRead() {
        FakeWifi wifi = wizardSavedSchool(true);
        assertEquals(WifiNetworkInstaller.OWNED_ELSEWHERE,
                WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray(), 3).code());
    }

    @Test
    public void ownershipCodes() {
        assertTrue(WifiNetworkInstaller.ownershipUnproven(WifiNetworkInstaller.OWNED_ELSEWHERE));
        assertTrue(WifiNetworkInstaller.ownershipUnproven("wifi:not-owned"));
        assertTrue(WifiNetworkInstaller.ownershipUnproven("wifi:takeover-skipped"));
        assertFalse(WifiNetworkInstaller.ownershipUnproven("wifi:saved"));
        assertFalse(WifiNetworkInstaller.ownershipUnproven(null));
        assertTrue(WifiNetworkInstaller.provenOwn(State.CONFIGURED, "wifi:saved"));
        assertTrue(WifiNetworkInstaller.provenOwn(State.UNVERIFIED, "wifi:readback-unavailable"));
        assertFalse(WifiNetworkInstaller.provenOwn(State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE));
        assertFalse(WifiNetworkInstaller.provenOwn(State.FAILED, "wifi:add-failed"));
        assertFalse(WifiNetworkInstaller.provenOwn(State.MISSING, "wifi:readback-missing"));
    }

    // ---- The setup guard: never hide the creator of a network that may not be ours ----

    private static List<SetupNetworkGuard.Tracked> tracked(SetupNetworkGuard.Tracked... entries) {
        return List.of(entries);
    }

    private static SetupNetworkGuard.Tracked policy(State state, String code) {
        return new SetupNetworkGuard.Tracked(true, state, code);
    }

    /** Android 12+: a saved network another app owns keeps the setup wizard visible. */
    @Test
    public void theSetupWizardIsKeptWithAnUnownedNetworkPresent() {
        FakeWifi wifi = wizardSavedSchool(true);
        wifi.add(new WifiNetworkSpec("Staff", Security.WPA, false), "staff-pass-1".toCharArray());
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi,
                tracked(policy(State.CONFIGURED, "wifi:saved"))));
    }

    /** Android 12+: every saved network is this app's own, so the wizard is hidden as before. */
    @Test
    public void theSetupWizardIsHiddenWhenEveryNetworkIsOurs() {
        FakeWifi wifi = new FakeWifi();
        WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertFalse(SetupNetworkGuard.mayDeleteNetwork(wifi,
                tracked(policy(State.CONFIGURED, "wifi:saved"))));
    }

    /** Android 12+: a whole list that cannot be read (or reads empty) cannot rule another app's network out. */
    @Test
    public void anUnreadableWholeListKeepsTheSetupWizard() {
        FakeWifi wifi = new FakeWifi();
        WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        wifi.allReadable = false;
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, tracked(policy(State.CONFIGURED, "wifi:saved"))));
        FakeWifi failing = new FakeWifi();
        failing.ownReadFails = true;
        failing.put(3, "School", FakeWifi.US);
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(failing, tracked()));
    }

    /** Any release: a tracked network recorded as owned elsewhere keeps the wizard. */
    @Test
    public void aTrackedOwnedElsewhereNetworkKeepsTheSetupWizard() {
        FakeWifi wifi = new FakeWifi();
        WifiNetworkInstaller.install(wifi, SCHOOL, PASS.toCharArray());
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, tracked(
                policy(State.CONFIGURED, "wifi:saved"), policy(State.CONFIGURED, WifiNetworkInstaller.OWNED_ELSEWHERE))));
    }

    /**
     * Android 8 to 11: never hidden. Even a store where every tracked network is
     * provably ours cannot rule out an untracked network another app saved.
     */
    @Test
    public void beforeAndroid12TheSetupPackagesAreNeverHidden() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(3, "School", LockdownPackages.SETUP_WIZARD);
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, tracked()));
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi,
                tracked(new SetupNetworkGuard.Tracked(false, State.CONFIGURED, "wifi:saved"))));
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, tracked(policy(State.FAILED, "wifi:add-failed"))));
        // Every tracked network provably ours, one from the policy: still kept, the
        // wizard's untracked "School" network would otherwise be deleted with it.
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(wifi, tracked(policy(State.CONFIGURED, "wifi:saved"),
                new SetupNetworkGuard.Tracked(false, State.UNVERIFIED, "wifi:readback-unavailable"))));
        // And with no other network listed at all (the list may be filtered).
        FakeWifi empty = new FakeWifi();
        empty.creatorKnown = false;
        assertTrue(SetupNetworkGuard.mayDeleteNetwork(empty, tracked(policy(State.CONFIGURED, "wifi:saved"))));
    }

    @Test
    public void theSetupPackagesIncludeTheWizardAndManagedProvisioning() {
        assertTrue(LockdownPackages.SETUP_AND_PROVISIONING.contains(LockdownPackages.SETUP_WIZARD));
        assertTrue(LockdownPackages.SETUP_AND_PROVISIONING.contains("com.android.managedprovisioning"));
        for (String essential : LockdownPackages.ESSENTIAL_SYSTEM) {
            assertFalse(essential, LockdownPackages.SETUP_AND_PROVISIONING.contains(essential));
        }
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
        wifi.put(12, "Library", FakeWifi.US);
        // The complete list of this app's networks carries no "School": already gone.
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("Library", wifi.ssids.get(12));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** The stored id now names another network while this SSID lives under a new id: neither is removed. */
    @Test
    public void uninstallNeverGuessesWhenTheSsidMovedToAnotherId() {
        FakeWifi wifi = new FakeWifi();
        wifi.put(12, "Library", FakeWifi.US);
        wifi.put(13, "School", FakeWifi.US);
        assertEquals(WifiNetworkInstaller.Presence.UNKNOWN,
                WifiNetworkInstaller.presence(wifi, "School", 12, Security.WPA, true));
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("Library", wifi.ssids.get(12));
        assertEquals("School", wifi.ssids.get(13));
        assertFalse(wifi.calls.contains("remove"));
    }

    @Test
    public void uninstallRemovesTheNetworkWhileTheIdStillNamesIt() {
        FakeWifi wifi = new FakeWifi();
        wifi.put(12, "School", FakeWifi.US);
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertFalse(wifi.ssids.containsKey(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /** The stored id now lists the SSID under another security type: the target itself is gone. */
    @Test
    public void uninstallLeavesTheSsidUnderAnotherSecurityAtTheStoredId() {
        FakeWifi wifi = new FakeWifi();
        wifi.put(12, "School", FakeWifi.US);
        wifi.securities.put(12, Security.SAE);
        assertTrue("the WPA configuration is not this app's any more",
                WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("School", wifi.ssids.get(12));
        assertFalse(wifi.calls.contains("remove"));
    }

    /**
     * Before Android 12 the saved list is not known to be complete for this app:
     * a network missing from it is not proof that it is gone.
     */
    @Test
    public void uninstallNeverTakesAbsenceFromALegacyList() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(12, "Library", null);
        assertEquals(WifiNetworkInstaller.Presence.UNKNOWN,
                WifiNetworkInstaller.presence(wifi, "School", 12, Security.WPA, true));
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("Library", wifi.ssids.get(12));
        assertTrue(wifi.calls.isEmpty());
    }

    /** Before Android 12 a readable list still confirms the stored id within its boot. */
    @Test
    public void uninstallRemovesAnIdTheLegacyListConfirms() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(12, "School", null);
        wifi.put(13, "Library", null);
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertFalse(wifi.ssids.containsKey(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /**
     * Android 10 and 11: no list is readable. An id recorded in the current boot is
     * the key on its own (ids are not handed out again within a boot); one from
     * another or an unknown boot never is.
     */
    @Test
    public void whereNoListIsReadableOnlyAnIdFromThisBootRemoves() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        wifi.put(12, "School", null);
        assertFalse(WifiNetworkInstaller.uninstallReplacedAfterReboot(wifi, "School", 12, Security.WPA));
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA, false));
        assertTrue(wifi.calls.isEmpty());
        assertTrue(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA, true));
        assertFalse(wifi.ssids.containsKey(12));
        assertEquals(List.of("remove"), wifi.calls);

        FakeWifi replaced = new FakeWifi();
        replaced.creatorKnown = false;
        replaced.savedReadable = false;
        replaced.put(12, "School", null);
        assertTrue(WifiNetworkInstaller.uninstallReplaced(replaced, "School", 12, Security.WPA));
        assertFalse(replaced.ssids.containsKey(12));
    }

    /** The current-boot fallback counts a removal only when the platform confirms it. */
    @Test
    public void whereNoListIsReadableARefusedRemovalIsNotGone() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.savedReadable = false;
        wifi.refuseRemove = true;
        wifi.put(12, "School", null);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA, true));
        assertEquals(List.of("remove"), wifi.calls);
        assertEquals("School", wifi.ssids.get(12));

        FakeWifi throwing = new FakeWifi() {
            @Override
            public boolean remove(int networkId) {
                throw new IllegalStateException("refused");
            }
        };
        throwing.creatorKnown = false;
        throwing.savedReadable = false;
        throwing.put(12, "School", null);
        assertFalse(WifiNetworkInstaller.uninstall(throwing, "School", 12, Security.WPA, true));
    }

    /** Android 12 and later: an unreadable listing never removes by id, whatever the boot. */
    @Test
    public void theIdFallbackNeverAppliesWhereOwnershipIsKnowable() {
        FakeWifi plain = new FakeWifi() {
            @Override
            public Map<Integer, WifiNetworkInstaller.Listed> listing() {
                return null;
            }
        };
        plain.put(12, "School", FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(plain, "School", 12, Security.WPA, true));
        assertTrue(plain.calls.isEmpty());
    }

    /** A readable legacy listing with the SSID under conflicting types is never a reason to remove by id. */
    @Test
    public void aReadableAmbiguousLegacyListingNeverRemovesInThisBoot() {
        FakeWifi wifi = new FakeWifi() {
            @Override
            public Map<Integer, WifiNetworkInstaller.Listed> listing() {
                Map<Integer, WifiNetworkInstaller.Listed> out = new HashMap<>(super.listing());
                out.put(12, new WifiNetworkInstaller.Listed("School",
                        java.util.EnumSet.of(Security.WPA, Security.SAE), false));
                return out;
            }
        };
        wifi.creatorKnown = false;
        wifi.put(12, "School", null);
        assertEquals(WifiNetworkInstaller.Presence.UNKNOWN,
                WifiNetworkInstaller.presence(wifi, "School", 12, Security.WPA, true));
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA, true));
        assertTrue(wifi.calls.isEmpty());
        assertEquals("School", wifi.ssids.get(12));
    }

    /** Before Android 12 with a readable saved list, a mismatched id is still left alone. */
    @Test
    public void uninstallLeavesAMismatchedIdWhereOnlyTheSavedListIsReadable() {
        FakeWifi wifi = new FakeWifi();
        wifi.creatorKnown = false;
        wifi.put(12, "Library", null);
        wifi.put(13, "School", null);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("Library", wifi.ssids.get(12));
        assertEquals("School", wifi.ssids.get(13));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** Android 12 and later: the ownership read fails, so nothing is removed and the failure is reported. */
    @Test
    public void uninstallRemovesNothingWhenTheOwnershipReadFails() {
        FakeWifi wifi = new FakeWifi();
        wifi.ownReadFails = true;
        wifi.put(12, "School", FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("School", wifi.ssids.get(12));
        assertFalse(wifi.calls.contains("remove"));
    }

    /** A refused removal is confirmed only by a later listing without the target. */
    @Test
    public void aRefusedRemovalIsNotReportedGone() {
        FakeWifi wifi = new FakeWifi();
        wifi.refuseRemove = true;
        wifi.put(12, "School", FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(wifi, "School", 12, Security.WPA));
        assertEquals("School", wifi.ssids.get(12));
        assertEquals(List.of("remove"), wifi.calls);
    }

    /** A gateway that cannot list in one read never removes anything. */
    @Test
    public void aGatewayWithoutAListingNeverRemoves() {
        FakeWifi plain = new FakeWifi() {
            @Override
            public Map<Integer, WifiNetworkInstaller.Listed> listing() {
                return null;
            }
        };
        plain.put(12, "School", FakeWifi.US);
        assertFalse(WifiNetworkInstaller.uninstall(plain, "School", 12, Security.WPA));
        assertTrue(plain.calls.isEmpty());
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
