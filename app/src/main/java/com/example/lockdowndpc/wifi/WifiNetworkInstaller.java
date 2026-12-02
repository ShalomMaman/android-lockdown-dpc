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

        /**
         * The name and every security type of each network this app may see, id to
         * entry, from ONE read of the platform's list, so they cannot disagree. Null
         * when the list is unreadable. The only input to {@link #presence}, and so
         * to every removal; a gateway that cannot list in one read keeps the default
         * and never removes anything, except where it declares no ownership API
         * ({@link #ownershipKnowable} false) and the caller has an id recorded in the
         * current boot ({@link #uninstall(Gateway, String, int, WifiNetworkSpec.Security, boolean)}).
         */
        default Map<Integer, Listed> listing() {
            return null;
        }

        /**
         * Whether a non-empty {@link #listing} is every network this app created, so
         * that a network missing from it is gone (see {@link #presence}).
         */
        default boolean listingComplete() {
            return false;
        }
    }

    /**
     * One entry of a single platform listing: the unquoted SSID and every security
     * type listed for the id. {@code ssid} is null when the id is listed under
     * different names. {@code securities} null or empty means the types were not
     * confirmed. {@code unclassified} is set when the id also carries a type this
     * app cannot classify.
     */
    public record Listed(String ssid, java.util.Set<WifiNetworkSpec.Security> securities,
                         boolean unclassified) {
        /** Whether this entry names exactly one known security type. */
        boolean confirmed() {
            return securities != null && !unclassified && securities.size() == 1;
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
        if (own != null && own.containsKey(id)) {
            String code = enable(gateway, id, false) ? "wifi:saved" : "wifi:enable-failed";
            return new Result(readBack(gateway, spec.ssid(), id), id, code);
        }
        return takeOver(gateway, spec, secret, id);
    }

    /**
     * Makes the configuration {@code foreignId} (another app's, or one whose creator
     * this release cannot read) the Device Owner's own, restoring the network when
     * the save after the remove fails, and reporting a takeover that could not be
     * repaired instead of failing silently.
     *
     * <p>Why the old configuration is removed first: saving the new configuration before removing the old one is not possible on
     * any supported release (Android 8 to 16): the platform keeps ONE configuration
     * per SSID and security type, so a second save with the same values only updates
     * {@code foreignId} in place and keeps its creator. The order is therefore
     * remove, then save, and every failure after the remove is repaired here:
     *
     * <ul>
     *   <li>The remove returns false: nothing changed; the network stays saved under
     *       {@code foreignId}, reported {@code wifi:not-owned}.</li>
     *   <li>The remove throws: whether it went through is unknown, so the network is
     *       saved again. An update of a configuration still there keeps its id
     *       ({@code wifi:not-owned}); a new id means the remove did go through and the
     *       network is now this app's (a completed takeover).</li>
     *   <li>The re-save after a confirmed remove returns -1 or throws: the removed
     *       configuration carried exactly the values the first add of
     *       {@link #install} had just written, so it is restored by saving the same
     *       values once more. A restored network is reported with the warning code
     *       {@code wifi:takeover-restored}.</li>
     *   <li>Nothing could be saved again: {@link State#FAILED} with
     *       {@code wifi:takeover-failed}, never a silent loss. The provisioning seed
     *       then retries on its fallback, and a policy apply removes nothing.</li>
     * </ul>
     *
     * <p>This is the one removal not gated by {@link #presence}: the id is the one the
     * platform returned for this very spec in the add just before (not a stored id),
     * and it is saved again at once. Android 10 and 11 cannot list networks at all,
     * so a listing gate here would end every takeover on those releases.
     */
    private static Result takeOver(Gateway gateway, WifiNetworkSpec spec, char[] secret, int foreignId) {
        Boolean removed;
        try {
            removed = gateway.remove(foreignId);
        } catch (RuntimeException uncertain) {
            removed = null;
        }
        if (Boolean.FALSE.equals(removed)) {
            // Saved with our values, but still (or possibly) owned by another app.
            enable(gateway, foreignId, false);
            return new Result(State.UNVERIFIED, foreignId, "wifi:not-owned");
        }
        int id = save(gateway, spec, secret);
        String code = "wifi:saved";
        if (removed == null) {
            if (id < 0) {
                // Possibly removed, and nothing could be saved in its place.
                return Result.failed("wifi:takeover-failed");
            }
            if (id == foreignId) {
                // The remove did not go through: the save updated the same configuration.
                enable(gateway, id, false);
                return new Result(State.UNVERIFIED, id, "wifi:not-owned");
            }
        } else if (id < 0) {
            // Removed, and the re-save failed: restore the configuration once.
            id = save(gateway, spec, secret);
            if (id < 0) {
                return Result.failed("wifi:takeover-failed");
            }
            code = "wifi:takeover-restored";
        }
        // The device may have been connected through the removed configuration: rejoin.
        if (!enable(gateway, id, true) && code.equals("wifi:saved")) {
            code = "wifi:enable-failed";
        }
        return new Result(readBack(gateway, spec.ssid(), id), id, code);
    }

    /** The platform's add; -1 when it refused or threw. */
    private static int save(Gateway gateway, WifiNetworkSpec spec, char[] secret) {
        try {
            return gateway.add(spec, secret);
        } catch (RuntimeException refused) {
            return -1;
        }
    }

    /**
     * What one platform listing says about a configuration this app saved. Every
     * removal path asks {@link #presence} and removes only on {@link #PRESENT}, apart
     * from the Android 8 to 11 current-boot id fallback for an unreadable listing
     * ({@link #uninstall(Gateway, String, int, WifiNetworkSpec.Security, boolean)}).
     */
    public enum Presence {
        /** Listed exactly once, under the stored id, with that SSID and one security type that matches. */
        PRESENT,
        /** A complete, non-empty listing of this app's networks carries that SSID and security nowhere. */
        ABSENT,
        /**
         * Anything less: no listing (null, a refusal, a timeout, Android 10 and 11
         * turning an empty read into null), an empty listing, a listing that is not
         * known to be complete, an id or SSID listed with several or unclassifiable
         * security types, or the target found under another id or more than once.
         */
        UNKNOWN
    }

    /**
     * The one gateway query behind every removal path: where the configuration
     * {@code ssid} with {@code security}, saved as {@code networkId}, stands in ONE
     * {@link Gateway#listing}. Never throws.
     *
     * <p>{@code idsFromThisBoot} says whether {@code networkId} was recorded in the
     * current boot. Android may hand ids out again when it reloads its saved
     * configurations, so an id from an earlier (or unknown) boot is matched only
     * against a complete listing of this app's own networks, where no other app's
     * configuration can carry it.
     *
     * <p>Absence counts only where {@link Gateway#listingComplete} holds:
     * <ul>
     *   <li>Android 12 and later (API 31+): {@code getCallerConfiguredNetworks}
     *       returns every network this app created and nothing else. A non-empty
     *       answer is that whole set, so a configuration missing from it is not this
     *       app's any more. An empty answer can still be a timed-out read and is
     *       never taken as absence.</li>
     *   <li>Android 8 to 11 (API 26 to 30): only {@code getConfiguredNetworks}
     *       exists. It lists every app's networks, is filtered by the caller's
     *       permissions (Android 10 and 11 return nothing without location access,
     *       which this app does not hold), and no platform contract says a readable
     *       answer is complete for this app. A network missing from it is therefore
     *       not proof that it is gone: such a listing can confirm PRESENT within the
     *       boot that recorded the id, but never ABSENT.</li>
     * </ul>
     */
    public static Presence presence(Gateway gateway, String ssid, int networkId,
                                    WifiNetworkSpec.Security security, boolean idsFromThisBoot) {
        return assess(gateway, ssid, networkId, security, idsFromThisBoot).presence();
    }

    /**
     * {@link #presence}, and whether an {@link Presence#UNKNOWN} answer came only from
     * a listing that could not be read at all (null, a throw, or empty). An ambiguous
     * or conflicting readable listing is never {@code unreadable}.
     */
    private record Assessment(Presence presence, boolean unreadable) {
        static final Assessment UNDECIDED = new Assessment(Presence.UNKNOWN, false);
    }

    private static Assessment assess(Gateway gateway, String ssid, int networkId,
                                     WifiNetworkSpec.Security security, boolean idsFromThisBoot) {
        if (networkId < 0 || ssid == null || security == null) {
            return Assessment.UNDECIDED;
        }
        Map<Integer, Listed> listed;
        try {
            listed = gateway.listing();
        } catch (RuntimeException unreadable) {
            return new Assessment(Presence.UNKNOWN, true);
        }
        if (listed == null || listed.isEmpty()) {
            // Unreadable, or possibly a timed-out read: not evidence of anything.
            return new Assessment(Presence.UNKNOWN, true);
        }
        boolean complete;
        try {
            complete = gateway.listingComplete();
        } catch (RuntimeException unknown) {
            return Assessment.UNDECIDED;
        }
        int matches = 0;
        boolean atId = false;
        for (Map.Entry<Integer, Listed> entry : listed.entrySet()) {
            Integer id = entry.getKey();
            Listed network = entry.getValue();
            if (id == null || network == null || network.ssid() == null) {
                if (id == null || id == networkId) {
                    // The stored id (or an unnamed entry) cannot be read cleanly.
                    return Assessment.UNDECIDED;
                }
                continue;
            }
            if (!ssid.equals(network.ssid())) {
                continue;
            }
            if (!network.confirmed()) {
                // This SSID is listed with several, unclassifiable or unread security
                // types: it may be the target, so nothing is decided.
                return Assessment.UNDECIDED;
            }
            if (network.securities().contains(security)) {
                matches++;
                atId |= id == networkId;
            }
        }
        if (matches == 0) {
            return complete ? new Assessment(Presence.ABSENT, false) : Assessment.UNDECIDED;
        }
        if (matches == 1 && atId && (idsFromThisBoot || complete)) {
            return new Assessment(Presence.PRESENT, false);
        }
        // Under another id (never guess which configuration to delete), more than
        // once, or an id from another boot against a listing of every app's networks.
        return Assessment.UNDECIDED;
    }

    /**
     * Removes the network {@code ssid} with {@code security} this app saved as
     * {@code networkId} in the current boot; true when it is gone. An id below zero
     * was never saved and counts as gone. Same as {@link #uninstall(Gateway, String,
     * int, WifiNetworkSpec.Security, boolean)} with {@code idFromThisBoot} true.
     */
    public static boolean uninstall(Gateway gateway, String ssid, int networkId, WifiNetworkSpec.Security security) {
        return uninstall(gateway, ssid, networkId, security, true);
    }

    /**
     * Removes the network {@code ssid} with {@code security} this app saved as
     * {@code networkId}; true when it is gone. An id below zero was never saved and
     * counts as gone. {@code idFromThisBoot} says whether the id was recorded in the
     * current boot (a record without a boot never is).
     *
     * <p>Removes on {@link Presence#PRESENT}; {@link Presence#ABSENT} is already
     * gone. On {@link Presence#UNKNOWN} it removes nothing and returns false, so the
     * caller keeps its tracked entry or pending record and a later pass retries,
     * with one exception: on Android 8 to 11 (no ownership API), when the listing
     * itself is unreadable or empty (Android 10 and 11 list nothing without location
     * access) and the id was recorded in the current boot, it removes by that id.
     * Android does not hand a network id out again within a boot, so that id still
     * names the configuration this app saved. True only when the platform's remove
     * returns true. A readable listing that is ambiguous or conflicting never takes
     * this path, and neither does an id from another or an unknown boot.
     */
    public static boolean uninstall(Gateway gateway, String ssid, int networkId,
                                    WifiNetworkSpec.Security security, boolean idFromThisBoot) {
        return networkId < 0 || removeIfPresent(gateway, ssid, networkId, security, idFromThisBoot);
    }

    /**
     * {@link #uninstall} for the configuration a save under another security type
     * replaced, within the boot that recorded its id. The replacement carries the
     * same SSID under another security type, so it never matches.
     */
    public static boolean uninstallReplaced(Gateway gateway, String ssid, int networkId,
                                            WifiNetworkSpec.Security security) {
        return uninstall(gateway, ssid, networkId, security, true);
    }

    /**
     * {@link #uninstallReplaced} for a configuration recorded pending removal in an
     * earlier (or unknown) boot: the stored id is trusted only against a complete
     * listing of this app's networks ({@link #presence}), never alone.
     */
    public static boolean uninstallReplacedAfterReboot(Gateway gateway, String ssid, int networkId,
                                                       WifiNetworkSpec.Security security) {
        return removeIfPresent(gateway, ssid, networkId, security, false);
    }

    /** The single removal step: remove on PRESENT, confirm a refused removal by the same query. */
    private static boolean removeIfPresent(Gateway gateway, String ssid, int networkId,
                                           WifiNetworkSpec.Security security, boolean idsFromThisBoot) {
        Assessment before = assess(gateway, ssid, networkId, security, idsFromThisBoot);
        if (before.presence() == Presence.ABSENT) {
            return true;
        }
        if (before.presence() != Presence.PRESENT) {
            if (before.unreadable() && idsFromThisBoot && networkId >= 0 && !ownershipKnowable(gateway)) {
                // Android 8 to 11 with no readable listing: the id recorded in this
                // boot is the key on its own. Gone only when the platform says so.
                try {
                    return gateway.remove(networkId);
                } catch (RuntimeException refused) {
                    return false;
                }
            }
            return false;
        }
        try {
            if (gateway.remove(networkId)) {
                return true;
            }
        } catch (RuntimeException refused) {
            // Confirmed below from a fresh listing.
        }
        return presence(gateway, ssid, networkId, security, idsFromThisBoot) == Presence.ABSENT;
    }

    /**
     * Whether the Android 12+ ownership read lists {@code networkId} as this app's
     * {@code ssid} with {@code security} among possibly several types. Used only to confirm a still-tracked network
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
