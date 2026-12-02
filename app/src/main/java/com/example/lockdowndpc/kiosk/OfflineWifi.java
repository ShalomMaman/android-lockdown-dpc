package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.policy.ManagementMode;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller;
import com.example.lockdowndpc.wifi.WifiNetworkSpec;
import com.example.lockdowndpc.wifi.WifiNetworkStore;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * The rules of the PIN-less "Connect to Wi-Fi" button on a remotely managed
 * kiosk with no network, free of Android types so they can be tested on their own.
 *
 * <p>Without a PIN the button may only bring back the exact profiles an
 * administrator already approved: profiles a policy document ({@code wifi.networks})
 * or the provisioning QR code saved, with their stored credentials, that the
 * platform still lists under the stored id with the same SSID and security type
 * ({@link WifiNetworkInstaller#savedExactly}). It takes no network name and no
 * password, and the only platform call it makes is
 * {@link WifiNetworkInstaller.Gateway#enable}: it never adds, updates or removes a
 * configuration. Choosing a new network or a password stays an administrator
 * decision (the local PIN, or a network in signed policy).
 */
public final class OfflineWifi {

    /**
     * A saved, approved profile: its SSID, security type, the platform id it was
     * saved under, and whether that id was recorded in the current boot.
     */
    public record Approved(String ssid, WifiNetworkSpec.Security security, int networkId,
                           boolean idFromThisBoot) {}

    /** No approved profile is saved, or none is still exactly the profile that was approved. */
    public static final String NO_APPROVED_NETWORK = "wifi-no-approved-network";
    /** The platform accepted the request to (re)join at least one approved profile. */
    public static final String RECONNECTING = "wifi-reconnecting";
    /** Eligibility no longer held when it was re-checked before a platform call; nothing further was done. */
    public static final String NOT_ELIGIBLE = "offline-wifi-not-offered";
    /** Every enable call was refused. */
    public static final String REFUSED = "wifi-reconnect-refused";

    private OfflineWifi() {}

    /**
     * Whether the button is offered: kiosk controls not turned off, the kiosk
     * configured to hold the device and lock task active now, the device known to be
     * offline ({@code offline} is false when connectivity could not be read), a
     * verified approved profile saved, and a remotely managed device (or a committed
     * remote intent), which has no local PIN.
     */
    public static boolean offered(boolean controlsEnabled, ManagementMode mode, boolean remoteIntent,
                                  boolean contained, boolean lockTask, boolean offline, boolean approvedSaved) {
        return controlsEnabled && contained && lockTask && offline && approvedSaved
                && (mode == ManagementMode.REMOTE || remoteIntent);
    }

    /**
     * Whether the active network's state counts as offline: only a readable state
     * without validated internet access does. Unreadable connectivity is never
     * offline, so the PIN-less button fails closed.
     */
    public static boolean offline(boolean readable, boolean validatedInternet) {
        return readable && !validatedInternet;
    }

    /**
     * The approved profiles among the stored entries, in store order: source
     * {@code POLICY} or {@code PROVISIONING}, a known SSID, security type and platform
     * id, and a save that did not fail or go missing. A network added from the kiosk
     * sheet ({@code DEVICE}) is not approved here. {@code idFromThisBoot} says whether
     * an entry's id was recorded in the current boot; a throw counts as not.
     */
    public static List<Approved> approved(List<WifiNetworkStore.Entry> entries,
                                          Predicate<WifiNetworkStore.Entry> idFromThisBoot) {
        List<Approved> approved = new ArrayList<>();
        for (WifiNetworkStore.Entry entry : entries == null ? List.<WifiNetworkStore.Entry>of() : entries) {
            if (entry == null) {
                continue;
            }
            boolean approvedSource = entry.source() == WifiNetworkStore.Source.POLICY
                    || entry.source() == WifiNetworkStore.Source.PROVISIONING;
            boolean saved = entry.state() == WifiNetworkInstaller.State.CONFIGURED
                    || entry.state() == WifiNetworkInstaller.State.UNVERIFIED;
            if (approvedSource && saved && entry.networkId() >= 0 && entry.ssid() != null
                    && entry.security() != null) {
                approved.add(new Approved(entry.ssid(), entry.security(), entry.networkId(),
                        thisBoot(idFromThisBoot, entry)));
            }
        }
        return List.copyOf(approved);
    }

    /**
     * The approved profiles the platform still holds exactly as approved
     * ({@link WifiNetworkInstaller#savedExactly}): the stored id, SSID and security
     * type, owned by this Device Owner (Android 12 and later) or with an id recorded
     * in the current boot (Android 8 to 11). One profile per id. Anything else is
     * never offered and never enabled.
     */
    public static List<Approved> verified(WifiNetworkInstaller.Gateway gateway, List<Approved> approved) {
        List<Approved> verified = new ArrayList<>();
        Set<Integer> ids = new HashSet<>();
        for (Approved network : approved == null ? List.<Approved>of() : approved) {
            if (network != null && !ids.contains(network.networkId())
                    && savedExactly(gateway, network)) {
                ids.add(network.networkId());
                verified.add(network);
            }
        }
        return List.copyOf(verified);
    }

    private static boolean savedExactly(WifiNetworkInstaller.Gateway gateway, Approved network) {
        return WifiNetworkInstaller.savedExactly(gateway, network.ssid(), network.networkId(),
                network.security(), network.idFromThisBoot());
    }

    /**
     * Enables exactly the approved profiles that {@link #verified} confirms now, by
     * their stored ids; never a profile found under another id or another security
     * type. One profile is joined now; several are enabled for auto-join and
     * {@code kick} asks the platform to reconnect. Returns a stable code.
     */
    public static String reconnect(WifiNetworkInstaller.Gateway gateway, List<Approved> approved, Runnable kick) {
        return reconnect(gateway, approved, kick, () -> true);
    }

    /**
     * As {@link #reconnect(WifiNetworkInstaller.Gateway, List, Runnable)}, but
     * {@code eligible} is asked immediately before each enable call and before the
     * reconnect request; once it says no (or throws) nothing further is done and
     * {@link #NOT_ELIGIBLE} is returned. Each exact target is verified before its
     * eligibility check so a change during the saved-profile read can stop the enable.
     */
    public static String reconnect(WifiNetworkInstaller.Gateway gateway, List<Approved> approved, Runnable kick,
                                   BooleanSupplier eligible) {
        if (!stillEligible(eligible)) {
            return NOT_ELIGIBLE;
        }
        List<Approved> verified = verified(gateway, approved);
        if (verified.isEmpty()) {
            return NO_APPROVED_NETWORK;
        }
        boolean single = verified.size() == 1;
        boolean attempted = false;
        int enabled = 0;
        for (Approved network : verified) {
            if (!savedExactly(gateway, network)) {
                continue;
            }
            if (!stillEligible(eligible)) {
                return NOT_ELIGIBLE;
            }
            attempted = true;
            try {
                if (gateway.enable(network.networkId(), single)) {
                    enabled++;
                }
            } catch (RuntimeException refused) {
                // The others may still come back.
            }
        }
        if (enabled == 0) {
            return attempted ? REFUSED : NO_APPROVED_NETWORK;
        }
        if (!single && kick != null) {
            if (!stillEligible(eligible)) {
                return NOT_ELIGIBLE;
            }
            try {
                kick.run();
            } catch (RuntimeException refused) {
                // Auto-join still picks an enabled profile by itself.
            }
        }
        return RECONNECTING;
    }

    /** Whether {@code eligible} holds now; a missing or throwing check counts as not eligible. */
    static boolean stillEligible(BooleanSupplier eligible) {
        try {
            return eligible != null && eligible.getAsBoolean();
        } catch (RuntimeException unknown) {
            return false;
        }
    }

    private static boolean thisBoot(Predicate<WifiNetworkStore.Entry> idFromThisBoot, WifiNetworkStore.Entry entry) {
        try {
            return idFromThisBoot != null && idFromThisBoot.test(entry);
        } catch (RuntimeException unknown) {
            return false;
        }
    }
}
