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
        /** False: the platform does not let this app read a configuration's settings. */
        boolean carriedReadable = true;
        /** Each configuration's proxy (absent: none). */
        final Map<Integer, String> proxies = new HashMap<>();
        /** Configurations with a static IP. */
        final java.util.Set<Integer> staticIps = new java.util.HashSet<>();
        /** The platform saves a re-save without the proxy it was given. */
        boolean dropsProxy;
        boolean refuseConnect;
        int nextId = 10;

        @Override
        public int add(WifiNetworkSpec spec, char[] secret, WifiNetworkInstaller.Carried carried) {
            if (carried == null || !carried.preservable()) {
                return -1;
            }
            int id = add(spec, secret);
            if (id >= 0 && carried.proxy() != null && !dropsProxy) {
                proxies.put(id, (String) carried.proxy());
            }
            return id;
        }

        @Override
        public WifiNetworkInstaller.Carried carried(int networkId) {
            if (!carriedReadable || !ssids.containsKey(networkId)) {
                return null;
            }
            return new WifiNetworkInstaller.Carried(!staticIps.contains(networkId), proxies.get(networkId));
        }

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
            proxies.remove(networkId);
            staticIps.remove(networkId);
            return ssids.remove(networkId) != null;
        }

        @Override
        public boolean enable(int networkId, boolean connect) {
            calls.add(connect ? "connect" : "enable");
            return !(connect && refuseConnect) && ssids.containsKey(networkId);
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

    /**
     * A {@link FakeWifi} whose adds after the first, and whose remove, misbehave as
     * scripted: "ok", "refuse" (-1) or "throw"; a remove can also throw after it
     * has, or has not, gone through.
     */
    static class ScriptedWifi extends FakeWifi {
        final java.util.ArrayDeque<String> laterAdds = new java.util.ArrayDeque<>();
        String removeOutcome = "ok";
        private boolean firstAddDone;

        @Override
        public int add(WifiNetworkSpec spec, char[] secret) {
            if (firstAddDone && !laterAdds.isEmpty()) {
                String next = laterAdds.poll();
                if ("refuse".equals(next)) {
                    calls.add("add");
                    return -1;
                }
                if ("throw".equals(next)) {
                    calls.add("add");
                    throw new IllegalStateException("wifi service died");
                }
            }
            firstAddDone = true;
            return super.add(spec, secret);
        }

        @Override
        public boolean remove(int networkId) {
            switch (removeOutcome) {
                case "throw-after-remove" -> {
                    super.remove(networkId);
                    throw new IllegalStateException("binder died after the remove");
                }
                case "throw-before-remove" -> {
                    calls.add("remove");
                    throw new IllegalStateException("binder died before the remove");
                }
                default -> {
                    return super.remove(networkId);
                }
            }
        }
    }

    private static ScriptedWifi wizardSavedSchool(boolean android12) {
        ScriptedWifi wifi = new ScriptedWifi();
        wifi.creatorKnown = android12;
        wifi.put(3, "School", LockdownPackages.SETUP_WIZARD);
        return wifi;
    }

    private static boolean schoolSaved(FakeWifi wifi) {
        return wifi.ssids.containsValue("School");
    }

    @Test
    public void aTakeoverWhoseReSaveIsRefusedRestoresTheNetwork() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.laterAdds.add("refuse");
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals(List.of("add", "remove", "add", "add", "connect"), wifi.calls);
            assertTrue(schoolSaved(wifi));
            assertEquals("wifi:takeover-restored", result.code());
            assertEquals(State.CONFIGURED, result.state());
            assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
        }
    }

    @Test
    public void aTakeoverWhoseReSaveThrowsRestoresTheNetwork() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.laterAdds.add("throw");
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertTrue(schoolSaved(wifi));
            assertEquals("wifi:takeover-restored", result.code());
            assertTrue(result.networkId() >= 0);
        }
    }

    /** Blocker: the remove went through and two re-saves failed; the third brings the network back. */
    @Test
    public void aTakeoverWhoseTwoReSavesFailIsStillRestored() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.proxies.put(3, "proxy.school:3128");
            wifi.laterAdds.add("refuse");
            wifi.laterAdds.add("throw");
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertTrue(schoolSaved(wifi));
            assertEquals("proxy.school:3128", wifi.proxies.get(result.networkId()));
            assertEquals("wifi:takeover-restored", result.code());
            assertEquals(State.CONFIGURED, result.state());
            assertTrue(WifiNetworkInstaller.isTakeoverWarning(result.code()));
        }
    }

    /** No re-save went through after a confirmed remove: reported as lost, never a silent success. */
    @Test
    public void aTakeoverThatCannotSaveAgainReportsTheNetworkLost() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            for (int attempt = 0; attempt < WifiNetworkInstaller.RESAVE_ATTEMPTS; attempt++) {
                wifi.laterAdds.add(attempt % 2 == 0 ? "refuse" : "throw");
            }
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertFalse(schoolSaved(wifi));
            assertEquals(State.FAILED, result.state());
            assertEquals(WifiNetworkInstaller.TAKEOVER_LOST, result.code());
            assertTrue(WifiNetworkInstaller.isTakeoverWarning(result.code()));
            assertFalse(result.toString().contains("correct horse"));
        }
    }

    @Test
    public void aRefusedRemoveKeepsTheOriginalNetwork() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.refuseRemove = true;
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals(List.of("add", "remove", "enable"), wifi.calls);
            assertEquals("School", wifi.ssids.get(3));
            assertEquals(State.UNVERIFIED, result.state());
            assertEquals(3, result.networkId());
            assertEquals("wifi:not-owned", result.code());
        }
    }

    /** A remove that throws before it acted: a fresh read proves the original is there; no takeover. */
    @Test
    public void aRemoveThatThrowsBeforeActingKeepsTheOriginalAndSkipsTheTakeover() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.proxies.put(3, "proxy.school:3128");
            wifi.removeOutcome = "throw-before-remove";
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals(List.of("add", "remove", "enable"), wifi.calls);
            assertEquals("School", wifi.ssids.get(3));
            assertEquals("proxy.school:3128", wifi.proxies.get(3));
            assertEquals(State.UNVERIFIED, result.state());
            assertEquals(3, result.networkId());
            assertEquals(WifiNetworkInstaller.TAKEOVER_SKIPPED, result.code());
        }
    }

    /** A remove that throws after it acted: the save brings the network back as this app's. */
    @Test
    public void aRemoveThatThrowsAfterActingIsRepairedByTheSave() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.removeOutcome = "throw-after-remove";
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertTrue(schoolSaved(wifi));
            assertFalse(wifi.ssids.containsKey(3));
            assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
            assertEquals(State.CONFIGURED, result.state());
            assertEquals("wifi:saved", result.code());
        }
    }

    /** Blocker: a remove that throws after acting, then one failed re-save: the next one restores it. */
    @Test
    public void aRemoveThatThrowsAfterActingAndAFailedReSaveIsRestored() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.proxies.put(3, "proxy.school:3128");
            wifi.removeOutcome = "throw-after-remove";
            wifi.laterAdds.add("refuse");
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertTrue(schoolSaved(wifi));
            assertEquals("proxy.school:3128", wifi.proxies.get(result.networkId()));
            assertEquals(WifiNetworkInstaller.TAKEOVER_RESTORED, result.code());
            assertEquals(State.CONFIGURED, result.state());
        }
    }

    /** A remove that throws after acting and no re-save at all: lost, reported as such. */
    @Test
    public void aRemoveThatThrowsAfterActingAndNoReSaveReportsTheNetworkLost() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.removeOutcome = "throw-after-remove";
            for (int attempt = 0; attempt < WifiNetworkInstaller.RESAVE_ATTEMPTS; attempt++) {
                wifi.laterAdds.add("refuse");
            }
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertFalse(schoolSaved(wifi));
            assertEquals(State.FAILED, result.state());
            assertEquals(WifiNetworkInstaller.TAKEOVER_LOST, result.code());
        }
    }

    /** Blocker: the proxy the original carried is saved with the new configuration and verified. */
    @Test
    public void aTakeoverKeepsTheOriginalsProxy() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.proxies.put(3, "proxy.school:3128");
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals("wifi:saved", result.code());
            assertEquals(State.CONFIGURED, result.state());
            assertFalse(wifi.ssids.containsKey(3));
            assertEquals("proxy.school:3128", wifi.proxies.get(result.networkId()));
            assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
        }
    }

    /** Blocker: a static IP cannot be carried by a re-save, so the original is never removed. */
    @Test
    public void aStaticIpNetworkIsNotTakenOver() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.staticIps.add(3);
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals(List.of("add", "enable"), wifi.calls);
            assertEquals("School", wifi.ssids.get(3));
            assertTrue(wifi.staticIps.contains(3));
            assertEquals(LockdownPackages.SETUP_WIZARD, wifi.creators.get(3));
            assertEquals(State.UNVERIFIED, result.state());
            assertEquals(3, result.networkId());
            assertEquals(WifiNetworkInstaller.TAKEOVER_SKIPPED, result.code());
        }
    }

    /** Blocker: settings this release cannot read (Android 10 and 11 without location): no takeover. */
    @Test
    public void unreadableSettingsSkipTheTakeover() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.carriedReadable = false;
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertFalse(wifi.calls.contains("remove"));
            assertEquals("School", wifi.ssids.get(3));
            assertEquals(WifiNetworkInstaller.TAKEOVER_SKIPPED, result.code());
            assertTrue(WifiNetworkInstaller.isTakeoverWarning(result.code()));
        }
    }

    /** A gateway that cannot carry settings at all (the interface default) never takes over. */
    @Test
    public void aGatewayWithoutSettingsSupportNeverRemoves() {
        WifiNetworkInstaller.Gateway plain = new WifiNetworkInstaller.Gateway() {
            final FakeWifi inner = wizardSavedSchool(true);
            @Override public int add(WifiNetworkSpec spec, char[] secret) { return inner.add(spec, secret); }
            @Override public boolean remove(int networkId) { return inner.remove(networkId); }
            @Override public boolean enable(int networkId, boolean connect) { return inner.enable(networkId, connect); }
            @Override public Map<Integer, String> ownNetworks() { return inner.ownNetworks(); }
            @Override public String toString() { return inner.calls.toString(); }
        };
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(plain, SCHOOL, "correct horse".toCharArray());
        assertEquals(WifiNetworkInstaller.TAKEOVER_SKIPPED, result.code());
        assertFalse(plain.toString().contains("remove"));
    }

    /** Blocker: the platform saved the re-save without the proxy: present, but reported. */
    @Test
    public void aReSaveThatLosesTheProxyIsReported() {
        ScriptedWifi wifi = wizardSavedSchool(false);
        wifi.proxies.put(3, "proxy.school:3128");
        wifi.dropsProxy = true;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertTrue(schoolSaved(wifi));
        assertEquals(WifiNetworkInstaller.TAKEOVER_SETTINGS_UNVERIFIED, result.code());
        assertTrue(WifiNetworkInstaller.isTakeoverWarning(result.code()));
    }

    /** Blocker: the recreated network could not be enabled: never CONFIGURED, always a warning. */
    @Test
    public void aReSaveThatCannotBeEnabledIsNeverConfigured() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            wifi.refuseConnect = true;
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertTrue(schoolSaved(wifi));
            assertEquals(State.UNVERIFIED, result.state());
            assertEquals(WifiNetworkInstaller.TAKEOVER_ENABLE_FAILED, result.code());
            assertTrue(WifiNetworkInstaller.isTakeoverWarning(result.code()));
        }
    }

    /** A restored network that then cannot be enabled reports the enable failure. */
    @Test
    public void aRestoredNetworkThatCannotBeEnabledReportsIt() {
        ScriptedWifi wifi = wizardSavedSchool(false);
        wifi.laterAdds.add("refuse");
        wifi.refuseConnect = true;
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertTrue(schoolSaved(wifi));
        assertEquals(State.UNVERIFIED, result.state());
        assertEquals(WifiNetworkInstaller.TAKEOVER_ENABLE_FAILED, result.code());
    }

    @Test
    public void onlyTakeoverCodesAreTakeoverWarnings() {
        assertFalse(WifiNetworkInstaller.isTakeoverWarning("wifi:saved"));
        assertFalse(WifiNetworkInstaller.isTakeoverWarning("wifi:enable-failed"));
        assertFalse(WifiNetworkInstaller.isTakeoverWarning(null));
        assertTrue(WifiNetworkInstaller.isTakeoverWarning("wifi:not-owned"));
        assertTrue(WifiNetworkInstaller.isTakeoverWarning("wifi:takeover-unconfirmed"));
    }

    @Test
    public void aSuccessfulTakeoverSavesOnceAfterTheRemove() {
        for (boolean android12 : new boolean[] {false, true}) {
            ScriptedWifi wifi = wizardSavedSchool(android12);
            WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
            assertEquals(List.of("add", "remove", "add", "connect"), wifi.calls);
            assertEquals(State.CONFIGURED, result.state());
            assertEquals("wifi:saved", result.code());
            assertEquals(FakeWifi.US, wifi.creators.get(result.networkId()));
        }
    }

    /** Android 8 to 11 re-create even this app's own network; a failed re-save is restored there too. */
    @Test
    public void beforeAndroid12AnOwnNetworkWhoseReSaveFailsIsRestored() {
        ScriptedWifi wifi = new ScriptedWifi();
        wifi.creatorKnown = false;
        wifi.put(3, "School", FakeWifi.US);
        wifi.laterAdds.add("refuse");
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertTrue(schoolSaved(wifi));
        assertEquals("wifi:takeover-restored", result.code());
    }

    /** Android 12+: this app's own network is never removed, so no takeover can lose it. */
    @Test
    public void onAndroid12AnOwnNetworkIsNeverRemoved() {
        ScriptedWifi wifi = new ScriptedWifi();
        wifi.put(3, "School", FakeWifi.US);
        wifi.laterAdds.add("refuse");
        WifiNetworkInstaller.Result result = WifiNetworkInstaller.install(wifi, SCHOOL, "correct horse".toCharArray());
        assertEquals(List.of("add", "enable"), wifi.calls);
        assertEquals("wifi:saved", result.code());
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
