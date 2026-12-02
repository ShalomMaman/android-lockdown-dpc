package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.policy.ManagementMode;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller;
import com.example.lockdowndpc.wifi.WifiNetworkSpec;
import com.example.lockdowndpc.wifi.WifiNetworkStore;

import org.junit.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The PIN-less "Connect to Wi-Fi" button: when it is offered, which saved
 * networks count as approved, and that its only platform call is enable.
 */
public final class OfflineWifiTest {

    private static final WifiNetworkSpec.Security WPA = WifiNetworkSpec.Security.WPA;
    private static final WifiNetworkSpec.Security SAE = WifiNetworkSpec.Security.SAE;

    @Test
    public void offerMatrix() {
        ManagementMode remote = ManagementMode.REMOTE;
        assertTrue(OfflineWifi.offered(true, remote, false, true, true, true, true));
        // An enrolling device that committed to remote management has no PIN either.
        assertTrue(OfflineWifi.offered(true, ManagementMode.ENROLLING, true, true, true, true, true));
        // The network works, or connectivity could not be read (fails closed).
        assertFalse(OfflineWifi.offered(true, remote, true, true, true, false, true));
        // The kiosk is not configured to hold the device.
        assertFalse(OfflineWifi.offered(true, remote, true, false, true, true, true));
        // Lock task is not active at the moment of use.
        assertFalse(OfflineWifi.offered(true, remote, true, true, false, true, true));
        // No approved profile is saved exactly as approved: there is nothing to reconnect to.
        assertFalse(OfflineWifi.offered(true, remote, true, true, true, true, false));
        // kiosk.adminControls: false turns it off with the icon.
        assertFalse(OfflineWifi.offered(false, remote, true, true, true, true, true));
        // Local-PIN and undecided devices keep their PIN gate.
        assertFalse(OfflineWifi.offered(true, ManagementMode.LOCAL_PIN, false, true, true, true, true));
        assertFalse(OfflineWifi.offered(true, ManagementMode.UNDECIDED, false, true, true, true, true));
        assertFalse(OfflineWifi.offered(true, ManagementMode.ENROLLING, false, true, true, true, true));
    }

    @Test
    public void unreadableConnectivityIsNeverOffline() {
        assertTrue(OfflineWifi.offline(true, false));
        assertFalse(OfflineWifi.offline(true, true));
        assertFalse(OfflineWifi.offline(false, false));
        assertFalse(OfflineWifi.offline(false, true));
    }

    @Test
    public void onlyPolicyAndProvisioningProfilesThatAreSavedAreApproved() {
        List<WifiNetworkStore.Entry> entries = List.of(
                entry("Policy", WifiNetworkStore.Source.POLICY, 3, WifiNetworkInstaller.State.CONFIGURED),
                entry("QR", WifiNetworkStore.Source.PROVISIONING, 4, WifiNetworkInstaller.State.UNVERIFIED),
                entry("Sheet", WifiNetworkStore.Source.DEVICE, 5, WifiNetworkInstaller.State.CONFIGURED),
                entry("Failed", WifiNetworkStore.Source.POLICY, -1, WifiNetworkInstaller.State.FAILED),
                entry("Gone", WifiNetworkStore.Source.POLICY, 7, WifiNetworkInstaller.State.MISSING),
                entry("NoId", WifiNetworkStore.Source.POLICY, -1, WifiNetworkInstaller.State.UNVERIFIED));
        assertEquals(List.of(new OfflineWifi.Approved("Policy", WPA, 3, true),
                        new OfflineWifi.Approved("QR", WPA, 4, false)),
                OfflineWifi.approved(entries, entry -> entry.networkId() == 3));
        // A boot check that throws counts as another boot.
        assertEquals(List.of(new OfflineWifi.Approved("Policy", WPA, 3, false),
                        new OfflineWifi.Approved("QR", WPA, 4, false)),
                OfflineWifi.approved(entries, entry -> {
                    throw new IllegalStateException();
                }));
        assertEquals(List.of(), OfflineWifi.approved(null, null));
    }

    @Test
    public void oneExactProfileIsJoinedNowWithOnlyAnEnableCall() {
        Gateway gateway = Gateway.android12();
        gateway.list(3, "Policy", WPA);
        AtomicInteger kicks = new AtomicInteger();
        assertEquals(OfflineWifi.RECONNECTING, OfflineWifi.reconnect(gateway,
                List.of(approved("Policy", WPA, 3, false)), kicks::incrementAndGet));
        assertEquals(List.of("connect:3"), gateway.calls);
        assertEquals(0, kicks.get());
    }

    @Test
    public void severalExactProfilesAreEnabledAndThePlatformAskedToReconnect() {
        Gateway gateway = Gateway.android12();
        gateway.list(3, "Policy", WPA);
        gateway.list(4, "QR", SAE);
        gateway.list(5, "Sheet", WPA);
        AtomicInteger kicks = new AtomicInteger();
        assertEquals(OfflineWifi.RECONNECTING, OfflineWifi.reconnect(gateway, List.of(
                approved("Policy", WPA, 3, false), approved("QR", SAE, 4, false)), kicks::incrementAndGet));
        assertEquals(List.of("enable:3", "enable:4"), gateway.calls);
        assertEquals(1, kicks.get());
    }

    @Test
    public void eligibilityIsRecheckedBeforeEachEnableAndNothingMoreHappensOnceItFails() {
        Gateway gateway = Gateway.android12();
        gateway.list(3, "Policy", WPA);
        gateway.list(4, "QR", SAE);
        gateway.list(5, "Sheet", WPA);
        List<OfflineWifi.Approved> three = List.of(approved("Policy", WPA, 3, false),
                approved("QR", SAE, 4, false), approved("Sheet", WPA, 5, false));
        // Eligible for the first enable only: the second is never made, nor the kick.
        AtomicInteger checks = new AtomicInteger();
        AtomicInteger kicks = new AtomicInteger();
        assertEquals(OfflineWifi.NOT_ELIGIBLE, OfflineWifi.reconnect(gateway, three, kicks::incrementAndGet,
                () -> checks.incrementAndGet() <= 2));
        assertEquals(List.of("enable:3"), gateway.calls);
        assertEquals(0, kicks.get());

        // Fails only before the reconnect request: all enables done, no kick.
        Gateway late = Gateway.android12();
        late.list(3, "Policy", WPA);
        late.list(4, "QR", SAE);
        AtomicInteger lateChecks = new AtomicInteger();
        assertEquals(OfflineWifi.NOT_ELIGIBLE, OfflineWifi.reconnect(late, List.of(
                approved("Policy", WPA, 3, false), approved("QR", SAE, 4, false)), kicks::incrementAndGet,
                () -> lateChecks.incrementAndGet() <= 3));
        assertEquals(List.of("enable:3", "enable:4"), late.calls);
        assertEquals(0, kicks.get());

        // Not eligible at all, or a check that throws: no platform call.
        Gateway none = Gateway.android12();
        none.list(3, "Policy", WPA);
        assertEquals(OfflineWifi.NOT_ELIGIBLE, OfflineWifi.reconnect(none,
                List.of(approved("Policy", WPA, 3, false)), null, () -> false));
        assertEquals(OfflineWifi.NOT_ELIGIBLE, OfflineWifi.reconnect(none,
                List.of(approved("Policy", WPA, 3, false)), null, () -> {
                    throw new IllegalStateException();
                }));
        assertEquals(List.of(), none.calls);
    }

    @Test
    public void eligibilityLostDuringExactTargetVerificationPreventsEnable() {
        Gateway gateway = Gateway.android12();
        gateway.list(3, "Policy", WPA);
        AtomicInteger listingReads = new AtomicInteger();
        gateway.beforeListing = listingReads::incrementAndGet;

        // The first read finds the candidate. Eligibility is lost during its final verification.
        assertEquals(OfflineWifi.NOT_ELIGIBLE, OfflineWifi.reconnect(gateway,
                List.of(approved("Policy", WPA, 3, false)), null, () -> listingReads.get() < 2));

        assertEquals(2, listingReads.get());
        assertEquals(List.of(), gateway.calls);
    }

    @Test
    public void aTargetThatChangesWhileAnotherProfileRemainsApprovedIsSkipped() {
        Gateway gateway = Gateway.android12();
        gateway.list(3, "Policy", WPA);
        gateway.list(4, "QR", SAE);
        gateway.list(5, "Backup", WPA);
        List<OfflineWifi.Approved> approved = List.of(approved("Policy", WPA, 3, false),
                approved("QR", SAE, 4, false), approved("Backup", WPA, 5, false));
        AtomicInteger kicks = new AtomicInteger();
        gateway.beforeListing = () -> {
            if (gateway.calls.contains("enable:3")) {
                gateway.list(4, "QR", WifiNetworkSpec.Security.NONE);
            }
        };

        assertEquals(OfflineWifi.RECONNECTING,
                OfflineWifi.reconnect(gateway, approved, kicks::incrementAndGet,
                        () -> !OfflineWifi.verified(gateway, approved).isEmpty()));

        assertEquals(List.of("enable:3", "enable:5"), gateway.calls);
        assertEquals(1, kicks.get());
    }

    @Test
    public void aProfileUnderAnotherIdOrSecurityTypeIsNeitherOfferedNorEnabled() {
        // The approved SSID is now listed under another id: never followed by name.
        Gateway moved = Gateway.android12();
        moved.list(9, "Policy", WPA);
        List<OfflineWifi.Approved> policy = List.of(approved("Policy", WPA, 3, true));
        assertEquals(List.of(), OfflineWifi.verified(moved, policy));
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(moved, policy, null));

        // Same SSID and id, another security type (for example an open twin).
        Gateway open = Gateway.android12();
        open.list(3, "Policy", WifiNetworkSpec.Security.NONE);
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(open, policy, null));

        // Same id, another SSID.
        Gateway renamed = Gateway.android12();
        renamed.list(3, "Other", WPA);
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(renamed, policy, null));

        // Listed twice: ambiguous, so nothing.
        Gateway twice = Gateway.android12();
        twice.list(3, "Policy", WPA);
        twice.list(8, "Policy", WPA);
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(twice, policy, null));

        assertEquals(List.of(), moved.calls);
        assertEquals(List.of(), open.calls);
        assertEquals(List.of(), renamed.calls);
        assertEquals(List.of(), twice.calls);
    }

    @Test
    public void onAndroid12AnUnreadableOwnershipListEnablesNothing() {
        Gateway gateway = Gateway.android12();
        gateway.listing = null;
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(gateway, List.of(approved("Policy", WPA, 3, true)), null));
        assertEquals(List.of(), gateway.calls);
        // A listing that throws is unreadable too.
        gateway.throwing = true;
        assertEquals(List.of(), OfflineWifi.verified(gateway, List.of(approved("Policy", WPA, 3, true))));
    }

    @Test
    public void beforeAndroid12OnlyAnIdRecordedInThisBootIsTrusted() {
        // Readable listing of every app's networks: exact match AND an id from this boot.
        Gateway legacy = Gateway.legacy();
        legacy.list(3, "Policy", WPA);
        assertEquals(OfflineWifi.RECONNECTING,
                OfflineWifi.reconnect(legacy, List.of(approved("Policy", WPA, 3, true)), null));
        assertEquals(List.of("connect:3"), legacy.calls);

        // The same listing with an id from another (or an unknown) boot: ids may have been reissued.
        Gateway otherBoot = Gateway.legacy();
        otherBoot.list(3, "Policy", WPA);
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(otherBoot, List.of(approved("Policy", WPA, 3, false)), null));
        assertEquals(List.of(), otherBoot.calls);

        // No readable listing (Android 10 and 11 without location access): the
        // current-boot id alone, the same rule removals use.
        Gateway unreadable = Gateway.legacy();
        unreadable.listing = null;
        assertEquals(OfflineWifi.RECONNECTING,
                OfflineWifi.reconnect(unreadable, List.of(approved("Policy", WPA, 3, true)), null));
        assertEquals(List.of("connect:3"), unreadable.calls);
        Gateway unreadableOtherBoot = Gateway.legacy();
        unreadableOtherBoot.listing = null;
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(unreadableOtherBoot, List.of(approved("Policy", WPA, 3, false)), null));
        assertEquals(List.of(), unreadableOtherBoot.calls);

        // A readable listing that disagrees decides, even with a current-boot id.
        Gateway listed = Gateway.legacy();
        listed.list(3, "Other", WPA);
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(listed, List.of(approved("Policy", WPA, 3, true)), null));
        assertEquals(List.of(), listed.calls);
    }

    @Test
    public void noApprovedProfileOrARefusedEnableIsReported() {
        Gateway gateway = Gateway.android12();
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(gateway, List.of(), null));
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(gateway, null, null));
        assertEquals(List.of(), gateway.calls);

        gateway.list(3, "Policy", WPA);
        gateway.refuse = true;
        assertEquals(OfflineWifi.REFUSED,
                OfflineWifi.reconnect(gateway, List.of(approved("Policy", WPA, 3, false)), null));
    }

    @Test
    public void nothingHereAcceptsANetworkNameOrAPassword() {
        for (Method method : OfflineWifi.class.getDeclaredMethods()) {
            if (!Modifier.isPublic(method.getModifiers())) {
                continue;
            }
            for (Class<?> parameter : method.getParameterTypes()) {
                assertFalse(method.toString(), parameter == String.class || parameter == char[].class
                        || parameter == WifiNetworkSpec.class);
            }
        }
    }

    private static OfflineWifi.Approved approved(String ssid, WifiNetworkSpec.Security security, int id,
                                                 boolean thisBoot) {
        return new OfflineWifi.Approved(ssid, security, id, thisBoot);
    }

    private static WifiNetworkStore.Entry entry(String ssid, WifiNetworkStore.Source source, int id,
                                                WifiNetworkInstaller.State state) {
        return new WifiNetworkStore.Entry(ssid, WPA, false, source, id, state, "");
    }

    /** A platform that fails the test on any call that could write a configuration. */
    private static final class Gateway implements WifiNetworkInstaller.Gateway {
        final List<String> calls = new ArrayList<>();
        Map<Integer, WifiNetworkInstaller.Listed> listing = new HashMap<>();
        boolean knowable;
        boolean refuse;
        boolean throwing;
        Runnable beforeListing = () -> {};

        static Gateway android12() {
            Gateway gateway = new Gateway();
            gateway.knowable = true;
            return gateway;
        }

        static Gateway legacy() {
            return new Gateway();
        }

        void list(int id, String ssid, WifiNetworkSpec.Security security) {
            listing.put(id, new WifiNetworkInstaller.Listed(ssid, Set.of(security), false));
        }

        @Override
        public int add(WifiNetworkSpec spec, char[] secret) {
            throw new AssertionError("the offline button never saves a network");
        }

        @Override
        public boolean remove(int networkId) {
            throw new AssertionError("the offline button never removes a network");
        }

        @Override
        public boolean enable(int networkId, boolean connect) {
            calls.add((connect ? "connect:" : "enable:") + networkId);
            return !refuse;
        }

        @Override
        public boolean ownershipKnowable() {
            return knowable;
        }

        @Override
        public Map<Integer, String> ownNetworks() {
            throw new AssertionError("the offline button reads only the single listing");
        }

        @Override
        public Map<Integer, WifiNetworkInstaller.Listed> listing() {
            beforeListing.run();
            if (throwing) {
                throw new SecurityException("refused");
            }
            return listing;
        }

        @Override
        public boolean listingComplete() {
            return knowable;
        }
    }
}
