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
 * configuration does not change its creator.
 *
 * <p>The installer never removes a configuration it did not create. Removing it
 * and saving it again (a "takeover") cannot be made safe: the platform keeps one
 * configuration per SSID and security, so the old one has to go first, and every
 * way the re-save can fail, or differ (IP and proxy settings this app cannot
 * always read), leaves the tablet with less connectivity than it had. When the
 * add lands on a configuration another app created, or one whose creator cannot
 * be proven, the configuration is kept as it is, enabled, and reported
 * {@link #OWNED_ELSEWHERE}. What keeps such a network alive is the other half of
 * the design: the policy never hides, disables or suspends a setup or
 * provisioning package while a network it may own is saved
 * ({@link SetupNetworkGuard}).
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
         * to join it now (the kiosk sheet, where an administrator chose the network).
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
         * Every saved network on the device, whichever app created it, id to unquoted
         * SSID; null when this app cannot read the whole list (or it reads empty,
         * which may be a permission filter rather than a device with no networks).
         * Used only to decide whether a saved network another app owns may exist
         * ({@link SetupNetworkGuard}); never for a removal.
         */
        default Map<Integer, String> allNetworks() {
            return null;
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

    /** {@link #install(Gateway, WifiNetworkSpec, char[], int)} with no earlier proof of ownership. */
    public static Result install(Gateway gateway, WifiNetworkSpec spec, char[] secret) {
        return install(gateway, spec, secret, -1);
    }

    /**
     * Saves {@code spec} and enables it. Never removes anything: when the platform's
     * add updated a configuration this app cannot prove it created, that
     * configuration stays as it is (its creator, IP and proxy settings untouched,
     * the document's passphrase saved into it), is enabled, and the result carries
     * {@link #OWNED_ELSEWHERE}, a warning, never {@link State#FAILED}.
     *
     * <p>Proof of creation:
     * <ul>
     *   <li>Android 12 and later (API 31+): the returned id is in this app's own list
     *       ({@code getCallerConfiguredNetworks}).</li>
     *   <li>Android 8 to 11 (API 26 to 30), where no API names the creator: a
     *       readable listing taken just before the add did not carry the returned id
     *       and one taken just after does. Android issues a new id only for a new
     *       configuration and returns the existing id for an update. Or
     *       {@code provenOwnId}: the store recorded this SSID and security as this
     *       app's own creation under that id, and the add returned that same id (an
     *       update in place keeps the creator). A record for the same SSID and
     *       security is never proof for any other id. Android 10 and
     *       11 list nothing without location access, so there a first save of a
     *       network some other app already saved is always reported
     *       {@link #OWNED_ELSEWHERE}.</li>
     * </ul>
     */
    public static Result install(Gateway gateway, WifiNetworkSpec spec, char[] secret, int provenOwnId) {
        String problem = WifiNetworkSpec.passphraseProblem(spec.security(), secret);
        if (problem != null) {
            return Result.failed("wifi:" + problem);
        }
        boolean knowable = ownershipKnowable(gateway);
        Map<Integer, String> before = knowable ? null : savedNetworks(gateway);
        int id;
        try {
            id = gateway.add(spec, secret);
        } catch (RuntimeException refused) {
            return Result.failed("wifi:add-failed:" + refused.getClass().getSimpleName());
        }
        if (id < 0) {
            return Result.failed("wifi:add-failed");
        }
        if (createdHere(gateway, knowable, before, id, provenOwnId)) {
            String code = enable(gateway, id, false) ? "wifi:saved" : "wifi:enable-failed";
            return new Result(readBack(gateway, spec.ssid(), id), id, code);
        }
        // Another app's configuration, or one whose creator cannot be proven: kept
        // exactly as it is. An enable the platform refuses leaves it UNVERIFIED.
        boolean enabled = enable(gateway, id, false);
        return new Result(enabled ? State.CONFIGURED : State.UNVERIFIED, id, OWNED_ELSEWHERE);
    }

    /**
     * The add's configuration is saved and enabled, but this app cannot prove it
     * created it (another app did, or Android 8 to 11 cannot say): it was kept as
     * it is and never removed. It is deleted with its creator if that app is ever
     * hidden or disabled, which the policy therefore never does to a setup or
     * provisioning package ({@link SetupNetworkGuard}). A warning, not a failure.
     */
    public static final String OWNED_ELSEWHERE = "wifi:owned-elsewhere";

    /**
     * Whether a recorded state and code show this app created the configuration:
     * saved (not {@link State#FAILED} or {@link State#MISSING}) and not reported
     * {@link #OWNED_ELSEWHERE} (or, from an earlier build, {@code wifi:not-owned}
     * or a {@code wifi:takeover-*} code) or {@link #READBACK_UNPROVEN}.
     */
    public static boolean provenOwn(State state, String code) {
        return state != null && state != State.FAILED && state != State.MISSING && !ownershipUnproven(code)
                && !READBACK_UNPROVEN.equals(code);
    }

    /**
     * A tracked network that went missing and is listed again on Android 8 to 11
     * where nothing proves the listed configuration is this app's
     * ({@code WifiNetworks#readBack}), or one whose ownership was unproven when the
     * list was unreadable. Uncertain, not final: a later conclusive read (the id
     * recorded in the current boot, or this app's own list on Android 12+) resolves
     * it, unlike {@link #OWNED_ELSEWHERE}, which only the Android 12+ own list
     * resolves. Never proven this app's ({@link #provenOwn} is false), so it is never
     * removed on that basis.
     */
    public static final String READBACK_UNPROVEN = "wifi:readback-unproven";

    /** Whether {@code code} says the configuration may belong to another app. */
    public static boolean ownershipUnproven(String code) {
        return code != null && (code.equals(OWNED_ELSEWHERE) || code.equals("wifi:not-owned")
                || code.startsWith("wifi:takeover-"));
    }

    private static boolean createdHere(Gateway gateway, boolean knowable, Map<Integer, String> before,
                                       int id, int provenOwnId) {
        if (knowable) {
            Map<Integer, String> own = ownNetworks(gateway);
            return own != null && own.containsKey(id);
        }
        if (provenOwnId >= 0 && id == provenOwnId) {
            return true;
        }
        if (before == null || before.containsKey(id)) {
            return false;
        }
        Map<Integer, String> after = savedNetworks(gateway);
        return after != null && after.containsKey(id);
    }

    private static Map<Integer, String> savedNetworks(Gateway gateway) {
        try {
            return gateway.savedNetworks();
        } catch (RuntimeException unreadable) {
            return null;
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
        return networkId < 0 || removeIfPresent(gateway, ssid, networkId, security, idFromThisBoot, true);
    }

    /**
     * {@link #uninstallReplaced} for a pending record with no ownership provenance
     * ({@code WifiNetworkStore.Pending#ownProven} false): removed only on a listing
     * that confirms it ({@link #presence}), never by the stored id alone, even
     * within the boot that recorded it.
     */
    public static boolean uninstallListedOnly(Gateway gateway, String ssid, int networkId,
                                              WifiNetworkSpec.Security security, boolean idsFromThisBoot) {
        return removeIfPresent(gateway, ssid, networkId, security, idsFromThisBoot, false);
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
        return removeIfPresent(gateway, ssid, networkId, security, false, false);
    }

    /** The single removal step: remove on PRESENT, confirm a refused removal by the same query. */
    private static boolean removeIfPresent(Gateway gateway, String ssid, int networkId,
                                           WifiNetworkSpec.Security security, boolean idsFromThisBoot,
                                           boolean idOnlyFallback) {
        Assessment before = assess(gateway, ssid, networkId, security, idsFromThisBoot);
        if (before.presence() == Presence.ABSENT) {
            return true;
        }
        if (before.presence() != Presence.PRESENT) {
            if (idOnlyFallback && before.unreadable() && idsFromThisBoot && networkId >= 0
                    && !ownershipKnowable(gateway)) {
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
     * Whether the configuration this app saved as {@code networkId}, for {@code ssid}
     * with {@code security}, is still exactly that profile, so it may be enabled
     * without an administrator. Read-only; never throws.
     *
     * <p>True on {@link Presence#PRESENT}: listed once, under that id, with that SSID
     * and one matching security type. On Android 12 and later the listing is this
     * app's own networks and complete, so the id is owned by this Device Owner. On
     * Android 8 to 11 PRESENT needs an id recorded in the current boot. The same
     * current-boot rule as {@link #uninstall(Gateway, String, int, WifiNetworkSpec.Security,
     * boolean)} covers an unreadable listing there (Android 10 and 11 without
     * location access): that id alone still names this app's configuration. Anything
     * else (another id, another security type, an id from another or an unknown
     * boot, or an unreadable listing on Android 12 and later) is false.
     */
    public static boolean savedExactly(Gateway gateway, String ssid, int networkId,
                                       WifiNetworkSpec.Security security, boolean idFromThisBoot) {
        if (gateway == null || networkId < 0 || ssid == null || security == null) {
            return false;
        }
        Assessment assessment = assess(gateway, ssid, networkId, security, idFromThisBoot);
        if (assessment.presence() == Presence.PRESENT) {
            return true;
        }
        return assessment.presence() == Presence.UNKNOWN && assessment.unreadable()
                && idFromThisBoot && !ownershipKnowable(gateway);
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
