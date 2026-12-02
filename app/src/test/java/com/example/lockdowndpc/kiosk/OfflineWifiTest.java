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
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The PIN-less "Connect to Wi-Fi" button: when it is offered, which saved
 * networks count as approved, and that its only platform call is enable.
 */
public final class OfflineWifiTest {

    @Test
    public void offerMatrix() {
        ManagementMode remote = ManagementMode.REMOTE;
        assertTrue(OfflineWifi.offered(true, remote, false, true, true, false, true));
        // An enrolling device that committed to remote management has no PIN either.
        assertTrue(OfflineWifi.offered(true, ManagementMode.ENROLLING, true, true, true, false, true));
        // The network works.
        assertFalse(OfflineWifi.offered(true, remote, true, true, true, true, true));
        // The kiosk is not configured to hold the device.
        assertFalse(OfflineWifi.offered(true, remote, true, false, true, false, true));
        // Lock task is not active at the moment of use.
        assertFalse(OfflineWifi.offered(true, remote, true, true, false, false, true));
        // No approved network is saved: there is nothing to reconnect to.
        assertFalse(OfflineWifi.offered(true, remote, true, true, true, false, false));
        // kiosk.adminControls: false turns it off with the icon.
        assertFalse(OfflineWifi.offered(false, remote, true, true, true, false, true));
        // Local-PIN and undecided devices keep their PIN gate.
        assertFalse(OfflineWifi.offered(true, ManagementMode.LOCAL_PIN, false, true, true, false, true));
        assertFalse(OfflineWifi.offered(true, ManagementMode.UNDECIDED, false, true, true, false, true));
        assertFalse(OfflineWifi.offered(true, ManagementMode.ENROLLING, false, true, true, false, true));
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
        assertEquals(List.of(new OfflineWifi.Approved("Policy", 3), new OfflineWifi.Approved("QR", 4)),
                OfflineWifi.approved(entries));
        assertEquals(List.of(), OfflineWifi.approved(null));
    }

    @Test
    public void oneApprovedProfileIsJoinedNowWithOnlyAnEnableCall() {
        Gateway gateway = new Gateway();
        gateway.own.put(3, "Policy");
        AtomicInteger kicks = new AtomicInteger();
        assertEquals(OfflineWifi.RECONNECTING, OfflineWifi.reconnect(gateway,
                List.of(new OfflineWifi.Approved("Policy", 3)), kicks::incrementAndGet));
        assertEquals(List.of("connect:3"), gateway.calls);
        assertEquals(0, kicks.get());
    }

    @Test
    public void severalApprovedProfilesAreEnabledAndThePlatformAskedToReconnect() {
        Gateway gateway = new Gateway();
        gateway.own.put(3, "Policy");
        // The QR network's id changed since it was stored: found again by name.
        gateway.own.put(9, "QR");
        // Another app's or the sheet's network is never touched.
        gateway.own.put(4, "Sheet");
        AtomicInteger kicks = new AtomicInteger();
        assertEquals(OfflineWifi.RECONNECTING, OfflineWifi.reconnect(gateway, List.of(
                new OfflineWifi.Approved("Policy", 3), new OfflineWifi.Approved("QR", 4)), kicks::incrementAndGet));
        assertEquals(List.of("enable:3", "enable:9"), gateway.calls);
        assertEquals(1, kicks.get());
    }

    @Test
    public void onAndroid12AnUnreadableOwnershipListEnablesNothing() {
        Gateway gateway = new Gateway();
        gateway.own = null;
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(gateway, List.of(new OfflineWifi.Approved("Policy", 3)), null));
        assertEquals(List.of(), gateway.calls);
    }

    @Test
    public void beforeAndroid12WithNoReadableListTheStoredIdIsUsed() {
        Gateway gateway = new Gateway();
        gateway.knowable = false;
        gateway.own = null;
        gateway.saved = null;
        assertEquals(OfflineWifi.RECONNECTING,
                OfflineWifi.reconnect(gateway, List.of(new OfflineWifi.Approved("Policy", 3)), null));
        assertEquals(List.of("connect:3"), gateway.calls);

        // Where the saved list is readable, it decides.
        Gateway listed = new Gateway();
        listed.knowable = false;
        listed.own = null;
        listed.saved = new HashMap<>(Map.of(8, "Other"));
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK,
                OfflineWifi.reconnect(listed, List.of(new OfflineWifi.Approved("Policy", 3)), null));
        assertEquals(List.of(), listed.calls);
    }

    @Test
    public void noApprovedProfileOrARefusedEnableIsReported() {
        Gateway gateway = new Gateway();
        assertEquals(OfflineWifi.NO_APPROVED_NETWORK, OfflineWifi.reconnect(gateway, List.of(), null));
        assertEquals(List.of(), gateway.calls);

        gateway.own.put(3, "Policy");
        gateway.refuse = true;
        assertEquals(OfflineWifi.REFUSED,
                OfflineWifi.reconnect(gateway, List.of(new OfflineWifi.Approved("Policy", 3)), null));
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

    private static WifiNetworkStore.Entry entry(String ssid, WifiNetworkStore.Source source, int id,
                                                WifiNetworkInstaller.State state) {
        return new WifiNetworkStore.Entry(ssid, WifiNetworkSpec.Security.WPA, false, source, id, state, "");
    }

    /** A platform that fails the test on any call that could write a configuration. */
    private static final class Gateway implements WifiNetworkInstaller.Gateway {
        final List<String> calls = new ArrayList<>();
        Map<Integer, String> own = new HashMap<>();
        Map<Integer, String> saved = new HashMap<>();
        boolean knowable = true;
        boolean refuse;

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
            return own;
        }

        @Override
        public Map<Integer, String> savedNetworks() {
            return saved;
        }
    }
}
