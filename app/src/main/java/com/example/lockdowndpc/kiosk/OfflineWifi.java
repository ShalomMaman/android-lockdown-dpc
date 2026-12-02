package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.policy.ManagementMode;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller;
import com.example.lockdowndpc.wifi.WifiNetworkStore;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The rules of the PIN-less "Connect to Wi-Fi" button on a remotely managed
 * kiosk with no network, free of Android types so they can be tested on their own.
 *
 * <p>Without a PIN the button may only bring back networks an administrator
 * already approved: profiles a policy document ({@code wifi.networks}) or the
 * provisioning QR code saved, owned by this Device Owner, with their stored
 * credentials. It takes no network name and no password, and the only platform
 * call it makes is {@link WifiNetworkInstaller.Gateway#enable}: it never adds,
 * updates or removes a configuration. Choosing a new network or a password stays
 * an administrator decision (the local PIN, or a network in signed policy).
 */
public final class OfflineWifi {

    /** A saved, approved profile and its last known platform id. */
    public record Approved(String ssid, int networkId) {}

    /** No approved profile is saved, or none is still listed under its name. */
    public static final String NO_APPROVED_NETWORK = "wifi-no-approved-network";
    /** The platform accepted the request to (re)join at least one approved profile. */
    public static final String RECONNECTING = "wifi-reconnecting";
    /** Every enable call was refused. */
    public static final String REFUSED = "wifi-reconnect-refused";

    private OfflineWifi() {}

    /**
     * Whether the button is offered: kiosk controls not turned off, the kiosk
     * configured to hold the device and lock task active now, no working network,
     * an approved profile saved, and a remotely managed device (or a committed
     * remote intent), which has no local PIN.
     */
    public static boolean offered(boolean controlsEnabled, ManagementMode mode, boolean remoteIntent,
                                  boolean contained, boolean lockTask, boolean online, boolean approvedSaved) {
        return controlsEnabled && contained && lockTask && !online && approvedSaved
                && (mode == ManagementMode.REMOTE || remoteIntent);
    }

    /**
     * The approved profiles among the stored entries, in store order: source
     * {@code POLICY} or {@code PROVISIONING}, a known platform id, and a save that
     * did not fail or go missing. A network added from the kiosk sheet
     * ({@code DEVICE}) is not approved here.
     */
    public static List<Approved> approved(List<WifiNetworkStore.Entry> entries) {
        List<Approved> approved = new ArrayList<>();
        for (WifiNetworkStore.Entry entry : entries == null ? List.<WifiNetworkStore.Entry>of() : entries) {
            boolean approvedSource = entry.source() == WifiNetworkStore.Source.POLICY
                    || entry.source() == WifiNetworkStore.Source.PROVISIONING;
            boolean saved = entry.state() == WifiNetworkInstaller.State.CONFIGURED
                    || entry.state() == WifiNetworkInstaller.State.UNVERIFIED;
            if (approvedSource && saved && entry.networkId() >= 0) {
                approved.add(new Approved(entry.ssid(), entry.networkId()));
            }
        }
        return List.copyOf(approved);
    }

    /**
     * Enables each approved profile that the platform still lists under its SSID
     * as this app's own (Android 12 and later), or as saved where the creator is
     * unknowable (before Android 12). Where that list cannot be read at all before
     * Android 12 (Android 10 and 11 without location access), the stored id is
     * used. On Android 12 and later an unreadable ownership list enables nothing.
     * One profile is joined now; several are enabled for auto-join and
     * {@code kick} asks the platform to reconnect. Returns a stable code.
     */
    public static String reconnect(WifiNetworkInstaller.Gateway gateway, List<Approved> approved, Runnable kick) {
        if (approved == null || approved.isEmpty()) {
            return NO_APPROVED_NETWORK;
        }
        Map<Integer, String> listed = WifiNetworkInstaller.visibleNetworks(gateway);
        boolean storedIds = listed == null && !ownershipKnowable(gateway);
        List<Integer> ids = new ArrayList<>();
        for (Approved network : approved) {
            int id = storedIds ? network.networkId()
                    : WifiNetworkInstaller.find(listed, network.ssid(), network.networkId());
            if (id >= 0 && !ids.contains(id)) {
                ids.add(id);
            }
        }
        if (ids.isEmpty()) {
            return NO_APPROVED_NETWORK;
        }
        boolean single = ids.size() == 1;
        int enabled = 0;
        for (int id : ids) {
            try {
                if (gateway.enable(id, single)) {
                    enabled++;
                }
            } catch (RuntimeException refused) {
                // The others may still come back.
            }
        }
        if (enabled == 0) {
            return REFUSED;
        }
        if (!single && kick != null) {
            try {
                kick.run();
            } catch (RuntimeException refused) {
                // Auto-join still picks an enabled profile by itself.
            }
        }
        return RECONNECTING;
    }

    private static boolean ownershipKnowable(WifiNetworkInstaller.Gateway gateway) {
        try {
            return gateway.ownershipKnowable();
        } catch (RuntimeException unknown) {
            // Fail closed: never fall back to a stored id that cannot be checked.
            return true;
        }
    }
}
