package com.example.lockdowndpc.wifi;

import java.util.Map;

/**
 * Saves a Wi-Fi network as this Device Owner's own, enables it for auto-join, and
 * reads it back by SSID.
 *
 * <h2>Why ownership matters</h2>
 *
 * <p>Android keeps one saved configuration per network (SSID and security), and
 * remembers which app created it. When that app is uninstalled, disabled or
 * hidden, the Wi-Fi service deletes every network it created
 * ({@code WifiServiceImpl}'s package receiver, then
 * {@code WifiConfigManager.removeNetworksForApp}). A network the setup wizard
 * saved therefore disappears as soon as the wizard is hidden. Updating that
 * configuration does not change its creator, so when this app's add lands on a
 * configuration some other app created, the installer removes it and adds it
 * again: the new configuration belongs to the Device Owner, which is never hidden.
 *
 * <h2>The restrictions</h2>
 *
 * <p>{@code DISALLOW_CONFIG_WIFI} (the kiosk's Wi-Fi lock) does not stop a Device
 * Owner: {@code WifiServiceImpl.addOrUpdateNetwork} refuses it only to camera apps
 * that are not an admin, and {@code WifiConfigManager.canModifyNetwork} lets an
 * organization-owned admin add, update and remove any network.
 *
 * <p>The passphrase is only passed through to the gateway; nothing here keeps,
 * logs or returns it.
 */
public final class WifiNetworkInstaller {

    /** What the platform offers; the Android implementation is {@link AndroidWifiGateway}. */
    public interface Gateway {
        /** Adds or updates the network; its id, or -1 when the platform refused. */
        int add(WifiNetworkSpec spec, char[] secret);

        boolean remove(int networkId);

        /**
         * Enables the network for auto-join. With {@code connect} it also asks Android
         * to join it now, which a takeover needs: it deleted the configuration the
         * device may have been connected through.
         */
        boolean enable(int networkId, boolean connect);

        /**
         * The networks this app created, id to unquoted SSID; null when this
         * platform release cannot tell which app created a network (before Android 12).
         */
        Map<Integer, String> ownNetworks();

        /**
         * Whether this platform release can say which app created a network (Android 12,
         * API 31, and later). Where it can, a failed {@link #ownNetworks} read is a
         * failure, never a reason to fall back to the full saved list or the stored id.
         */
        default boolean ownershipKnowable() {
            return true;
        }

        /**
         * Every saved network this app may see, id to unquoted SSID; null when the
         * list is unreadable (Android 10 and 11 return nothing without location access).
         * Used for read-back only where {@link #ownNetworks} is null.
         */
        default Map<Integer, String> savedNetworks() {
            return ownNetworks();
        }

        /**
         * The security type of each network in the list {@link #visibleNetworks}
         * reads, id to type; a network whose type cannot be told apart is left out.
         * Null when the list is unreadable or this gateway cannot tell.
         */
        default Map<Integer, WifiNetworkSpec.Security> securities() {
            return null;
        }

        /**
         * Every security type listed for each id, for confirming a warning only: with
         * WPA3 auto-upgrade the platform can list a WPA2 and a WPA3 entry under one
         * id. By default the single type of {@link #securities}.
         */
        default Map<Integer, java.util.Set<WifiNetworkSpec.Security>> securitySets() {
            Map<Integer, WifiNetworkSpec.Security> single = securities();
            if (single == null) {
                return null;
            }
            Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets = new java.util.HashMap<>();
            for (Map.Entry<Integer, WifiNetworkSpec.Security> entry : single.entrySet()) {
                sets.put(entry.getKey(), java.util.Collections.singleton(entry.getValue()));
            }
            return sets;
        }

        /** Whether {@link #securitySets} is meaningful for this gateway. */
        default boolean listsSecurity() {
            return false;
        }

        /**
         * The name and all security types of each visible network, id to entry, taken
         * from ONE listing so they cannot disagree; null when the list is unreadable.
         * This default combines two reads and fails closed: a second read that throws,
         * is null or empty, or lacks the id leaves that entry unconfirmed.
         * The Android gateway overrides it with a single read.
         */
        default Map<Integer, Listed> listing() {
            Map<Integer, String> names = WifiNetworkInstaller.visibleNetworks(this);
            if (names == null) {
                return null;
            }
            Map<Integer, Listed> out = new java.util.HashMap<>();
            if (!listsSecurity()) {
                for (Map.Entry<Integer, String> entry : names.entrySet()) {
                    out.put(entry.getKey(), new Listed(entry.getValue(), null, false));
                }
                return out;
            }
            Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets;
            Map<Integer, WifiNetworkSpec.Security> single;
            try {
                sets = securitySets();
                single = securities();
            } catch (RuntimeException unreadable) {
                sets = null;
                single = null;
            }
            for (Map.Entry<Integer, String> entry : names.entrySet()) {
                java.util.Set<WifiNetworkSpec.Security> listed =
                        sets == null ? null : sets.get(entry.getKey());
                if (listed == null || single == null) {
                    listed = java.util.Collections.emptySet();
                }
                boolean unclassified = listed.size() == 1 && !single.containsKey(entry.getKey());
                out.put(entry.getKey(), new Listed(entry.getValue(), listed, unclassified));
            }
            return out;
        }
    }

    /**
     * One entry of a single platform listing: the unquoted SSID and every security
     * type listed for the id. {@code securities} is null only for a gateway that
     * cannot classify security at all; an empty set means the types were not
     * confirmed. {@code unclassified} is set when the id also carries a type this
     * app cannot classify.
     */
    public record Listed(String ssid, java.util.Set<WifiNetworkSpec.Security> securities,
                         boolean unclassified) {
        /** Whether this entry names exactly one known security type. */
        boolean confirmed() {
            return securities == null || (!unclassified && securities.size() == 1);
        }
    }

    /** A gateway that can also say whether this device saves a security type at all. */
    public interface Saving extends Gateway {
        boolean supports(WifiNetworkSpec.Security security);
    }

    /** How a saved network reads back. */
    public enum State {
        /** Saved by this app, enabled, and read back by SSID. */
        CONFIGURED,
        /** Saved, but this Android release cannot read it back. */
        UNVERIFIED,
        /** Was saved, and is no longer there. */
        MISSING,
        /** Could not be saved. */
        FAILED
    }

    /** The outcome: a state, the network id (or -1) and a code that never holds the passphrase. */
    public record Result(State state, int networkId, String code) {
        public static Result failed(String code) {
            return new Result(State.FAILED, -1, code);
        }
    }

    private WifiNetworkInstaller() {}

    public static Result install(Gateway gateway, WifiNetworkSpec spec, char[] secret) {
        String problem = WifiNetworkSpec.passphraseProblem(spec.security(), secret);
        if (problem != null) {
            return Result.failed("wifi:" + problem);
        }
        int id;
        try {
            id = gateway.add(spec, secret);
        } catch (RuntimeException refused) {
            return Result.failed("wifi:add-failed:" + refused.getClass().getSimpleName());
        }
        if (id < 0) {
            return Result.failed("wifi:add-failed");
        }
        Map<Integer, String> own = ownNetworks(gateway);
        boolean takenOver = false;
        if (own == null || !own.containsKey(id)) {
            // Another app created this configuration, or this release cannot say who
            // did: take it over, so hiding that app can never delete it.
            boolean removed;
            try {
                removed = gateway.remove(id);
            } catch (RuntimeException refused) {
                removed = false;
            }
            if (removed) {
                try {
                    id = gateway.add(spec, secret);
                } catch (RuntimeException refused) {
                    return Result.failed("wifi:add-failed:" + refused.getClass().getSimpleName());
                }
                if (id < 0) {
                    return Result.failed("wifi:add-failed");
                }
                takenOver = true;
            } else {
                // Saved with our values, but still (or possibly) owned by another app.
                enable(gateway, id, false);
                return new Result(State.UNVERIFIED, id, "wifi:not-owned");
            }
        }
        String code = enable(gateway, id, takenOver) ? "wifi:saved" : "wifi:enable-failed";
        return new Result(readBack(gateway, spec.ssid(), id), id, code);
    }

    /**
     * Removes the network {@code ssid} this app saved as {@code networkId}; true when
     * it is gone.
     *
     * <p>Where the list is readable (this app's networks on Android 12 and later,
     * or every saved network where the platform shows them), the id is removed only
     * while it still maps to {@code ssid}: the platform may have reused the id for
     * another network since it was stored.
     *
     * <p>On Android 12 and later, if this app's networks cannot be read, nothing is
     * removed and false is returned: the platform can tell which app created a
     * network, so an unchecked id is never removed there.
     *
     * <p>Only on Android 8 to 11 (API 26 to 30), where no ownership API exists and
     * the saved list is unreadable (Android 10 and 11 without location access), the
     * stored id is removed unchecked and the result read back as far as the platform
     * allows. Removing nothing there would leave a network the documents dropped
     * saved for good. The trade-off: on those releases a reused id is not caught
     * before removal.
     *
     * <p>An empty list is never proof: Android returns one when the read times out.
     * While a stored id is held, an empty list leaves everything untouched and
     * returns false, so the caller keeps its record and a later pass retries.
     */
    public static boolean uninstall(Gateway gateway, String ssid, int networkId) {
        if (networkId < 0) {
            return true;
        }
        Map<Integer, Listed> listed = listing(gateway);
        Map<Integer, String> visible = names(listed);
        if (visible == null) {
            if (ownershipKnowable(gateway)) {
                // This app's networks could not be read: leave everything untouched.
                return false;
            }
            return removeById(gateway, networkId);
        }
        if (visible.isEmpty()) {
            // Possibly a timed-out read: not evidence that the network is gone.
            return false;
        }
        int found = find(visible, ssid, networkId);
        if (found < 0) {
            // None of this app's networks carries the SSID: already gone.
            return true;
        }
        if (found != networkId) {
            // The id names another network now, and this SSID lives under another id:
            // never guess which configuration to delete.
            return false;
        }
        if (!confirmedIn(listed, networkId)) {
            // The same listing does not confirm one security type for this id (several
            // types, or none confirmed): nothing is removed and the record stays pending.
            return false;
        }
        try {
            if (gateway.remove(networkId)) {
                return true;
            }
        } catch (RuntimeException refused) {
            // Reported below from the read-back.
        }
        return goneAfterRemove(gateway, ssid, networkId);
    }

    /**
     * Removes the configuration this app saved as {@code networkId} for {@code ssid}
     * under a security type it no longer uses; true once it is gone. Unlike
     * {@link #uninstall}, the same SSID under another id (its replacement) is not
     * a reason to refuse: only the stored id is checked, and removed while it still
     * names {@code ssid}. A list that is unreadable or empty is ambiguous and
     * returns false, except on Android 8 to 11 with no readable list, where the
     * stored id is removed as {@link #uninstall} does. Ids are only stable within a
     * boot, so call this for the save that replaced the configuration and for
     * retries in the same boot; after a reboot use {@link #uninstallReplacedAfterReboot}.
     */
    public static boolean uninstallReplaced(Gateway gateway, String ssid, int networkId) {
        if (networkId < 0) {
            return true;
        }
        Map<Integer, Listed> listed = listing(gateway);
        Map<Integer, String> visible = names(listed);
        if (visible == null) {
            return !ownershipKnowable(gateway) && removeById(gateway, networkId);
        }
        if (visible.isEmpty()) {
            return false;
        }
        if (!ssid.equals(visible.get(networkId))) {
            // The stored id no longer names this SSID: that configuration is gone.
            return true;
        }
        if (!confirmedIn(listed, networkId)) {
            // Types not confirmed by the same listing: never removed, stays pending.
            return false;
        }
        try {
            if (gateway.remove(networkId)) {
                return true;
            }
        } catch (RuntimeException refused) {
            // Reported below from the read-back.
        }
        return goneAfterRemove(gateway, ssid, networkId);
    }

    /**
     * {@link #uninstallReplaced} for a configuration recorded pending removal in an
     * earlier (or unknown) boot. Android may hand out ids again when it reloads its
     * saved configurations, so nothing is matched by SSID or security alone: only
     * on Android 12 and later, where the ownership read lists this app's networks,
     * and only while that read lists {@code networkId} as this app's {@code ssid}
     * with {@code security}, is that network removed. True only once the platform
     * confirms that removal; anything else (an unreadable, empty or legacy list, an
     * id that names something else now, or no listing at all) returns false and the
     * record stays pending. A network that is not listed is never proof it is gone.
     */
    public static boolean uninstallReplacedAfterReboot(Gateway gateway, String ssid, int networkId,
                                                       WifiNetworkSpec.Security security) {
        if (!ownedAs(gateway, ssid, networkId, security)) {
            return false;
        }
        try {
            // Only a removal the platform confirms clears the record; a refused one
            // is not followed by a read-back, since a missing listing proves nothing.
            return gateway.remove(networkId);
        } catch (RuntimeException refused) {
            return false;
        }
    }

    /**
     * Whether the Android 12+ ownership read lists exactly {@code networkId} as this
     * app's network {@code ssid} with {@code security}. False for anything less: an
     * unreadable, empty or legacy list, or an id that names something else now.
     */
    public static boolean ownedAs(Gateway gateway, String ssid, int networkId, WifiNetworkSpec.Security security) {
        if (networkId < 0 || security == null || !ownershipKnowable(gateway)) {
            return false;
        }
        Map<Integer, String> own = ownNetworks(gateway);
        if (own == null || own.isEmpty() || !ssid.equals(own.get(networkId))) {
            return false;
        }
        Map<Integer, WifiNetworkSpec.Security> securities = securities(gateway);
        return securities != null && securities.get(networkId) == security
                && !ambiguousSecurity(gateway, networkId);
    }

    /** One listing, or null when unreadable (a throwing read counts as unreadable). */
    private static Map<Integer, Listed> listing(Gateway gateway) {
        try {
            return gateway.listing();
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static Map<Integer, String> names(Map<Integer, Listed> listed) {
        if (listed == null) {
            return null;
        }
        Map<Integer, String> names = new java.util.HashMap<>();
        for (Map.Entry<Integer, Listed> entry : listed.entrySet()) {
            names.put(entry.getKey(), entry.getValue().ssid());
        }
        return names;
    }

    /** Whether this very listing carries {@code networkId} with exactly one known security type. */
    private static boolean confirmedIn(Map<Integer, Listed> listed, int networkId) {
        Listed entry = listed == null ? null : listed.get(networkId);
        return entry != null && entry.confirmed();
    }

    /**
     * Whether the listing shows {@code networkId} under more than one security type,
     * or under a known type next to one that cannot be classified, in whatever order
     * the entries come. Every removal path refuses such an id. A gateway that cannot
     * list security types says nothing here.
     */
    static boolean ambiguousSecurity(Gateway gateway, int networkId) {
        try {
            Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets = gateway.securitySets();
            if (sets == null) {
                return false;
            }
            java.util.Set<WifiNetworkSpec.Security> listed = sets.get(networkId);
            if (listed == null) {
                return false;
            }
            if (listed.size() > 1) {
                return true;
            }
            Map<Integer, WifiNetworkSpec.Security> single = gateway.securities();
            return single != null && !single.containsKey(networkId);
        } catch (RuntimeException unreadable) {
            // Fail closed: a listing that cannot be read twice is not proof of anything.
            return true;
        }
    }

    /**
     * Like {@link #ownedAs}, but true when the id is listed with {@code security}
     * among possibly several types. Used only to confirm a still-tracked network
     * (a warning), never to delete one.
     */
    public static boolean ownedAsAmong(Gateway gateway, String ssid, int networkId,
                                       WifiNetworkSpec.Security security) {
        if (networkId < 0 || security == null || !ownershipKnowable(gateway)) {
            return false;
        }
        Map<Integer, String> own = ownNetworks(gateway);
        if (own == null || own.isEmpty() || !ssid.equals(own.get(networkId))) {
            return false;
        }
        try {
            Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets = gateway.securitySets();
            return sets != null && sets.get(networkId) != null && sets.get(networkId).contains(security);
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    private static Map<Integer, WifiNetworkSpec.Security> securities(Gateway gateway) {
        try {
            return gateway.securities();
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /** After a refused remove: gone only when a non-empty list no longer maps the id to the SSID. */
    private static boolean goneAfterRemove(Gateway gateway, String ssid, int networkId) {
        Map<Integer, String> after = visibleNetworks(gateway);
        return after != null && !after.isEmpty() && !ssid.equals(after.get(networkId));
    }

    /** The unreadable-list path: remove by the stored id, then read back what is possible. */
    private static boolean removeById(Gateway gateway, int networkId) {
        try {
            if (gateway.remove(networkId)) {
                return true;
            }
        } catch (RuntimeException refused) {
            // Reported below from the read-back.
        }
        Map<Integer, String> after = visibleNetworks(gateway);
        return after != null && !after.isEmpty() && !after.containsKey(networkId);
    }

    /** Where the network with {@code ssid} stands now; {@code networkId} is the last known id. */
    public static State readBack(Gateway gateway, String ssid, int networkId) {
        Map<Integer, String> visible = visibleNetworks(gateway);
        if (visible == null) {
            return State.UNVERIFIED;
        }
        return find(visible, ssid, networkId) >= 0 ? State.CONFIGURED : State.MISSING;
    }

    /**
     * This app's networks, or every readable saved network where the creator is
     * unknowable (before Android 12). Null when the list that applies is unreadable.
     */
    public static Map<Integer, String> visibleNetworks(Gateway gateway) {
        Map<Integer, String> own = ownNetworks(gateway);
        if (own != null || ownershipKnowable(gateway)) {
            return own;
        }
        try {
            return gateway.savedNetworks();
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /** The id of this app's network {@code ssid}, preferring {@code networkId}; -1 when absent. */
    public static int find(Map<Integer, String> own, String ssid, int networkId) {
        if (own == null) {
            return -1;
        }
        if (ssid.equals(own.get(networkId))) {
            return networkId;
        }
        for (Map.Entry<Integer, String> entry : own.entrySet()) {
            if (ssid.equals(entry.getValue())) {
                return entry.getKey();
            }
        }
        return -1;
    }

    private static Map<Integer, String> ownNetworks(Gateway gateway) {
        try {
            return gateway.ownNetworks();
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static boolean ownershipKnowable(Gateway gateway) {
        try {
            return gateway.ownershipKnowable();
        } catch (RuntimeException unknown) {
            // Fail closed: treat it as a release that can tell, so nothing unchecked is removed.
            return true;
        }
    }

    private static boolean enable(Gateway gateway, int id, boolean connect) {
        try {
            return gateway.enable(id, connect);
        } catch (RuntimeException refused) {
            return false;
        }
    }
}
