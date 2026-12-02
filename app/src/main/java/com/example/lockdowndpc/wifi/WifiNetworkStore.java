package com.example.lockdowndpc.wifi;

import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The Wi-Fi networks this Device Owner saved: name, security, hidden flag, where
 * the network came from, the platform's network id and how it last read back.
 *
 * <p><b>Never a passphrase.</b> A passphrase lives only in the {@code char[]} of
 * the call that saves the network and is wiped there; Android keeps the one copy
 * that has to exist, in its own Wi-Fi store. So a network that disappears cannot
 * be re-added from here: it is reported {@link State#MISSING} until the owner sends
 * the passphrase again (a new policy document, or a maintenance Wi-Fi window).
 */
public final class WifiNetworkStore {
    private static final String PREFS = "wifi_networks";
    private static final String KEY_NETWORKS = "networks";
    private static final String KEY_PENDING_REMOVALS = "pending_removals";
    /** SSID and id of a tracked entry to the boot its id came from the platform in. */
    private static final String KEY_ID_BOOTS = "id_boots";

    /** Where a saved network came from. */
    public enum Source {
        /** The network in the provisioning QR code ({@code dg.wifi.*}). */
        PROVISIONING,
        /** {@code wifi.networks} of a local policy document. */
        POLICY,
        /**
         * Added by an administrator on the device, from the kiosk settings sheet.
         * Like the QR network it stays outside the document's managed set: re-applying
         * a document never removes it, and {@code get-policy} does not export it.
         */
        DEVICE
    }

    /** One saved network. {@code code} is a machine code such as {@code wifi:saved}, never a value. */
    public record Entry(String ssid, WifiNetworkSpec.Security security, boolean hidden, Source source,
                        int networkId, State state, String code) {
        public Entry {
            code = code == null ? "" : code;
        }

        public Entry withState(State newState, int newId, String newCode) {
            return new Entry(ssid, security, hidden, source, newId, newState, newCode);
        }

        public WifiNetworkSpec spec() {
            return new WifiNetworkSpec(ssid, security, hidden);
        }
    }

    private WifiNetworkStore() {}

    public static synchronized List<Entry> read(Context context) {
        return decode(prefs(context).getString(KEY_NETWORKS, ""));
    }

    /**
     * Writes the tracked entries. The boot recorded for each entry's id is kept only
     * while an entry still carries that SSID and id: an id a read-back changed has
     * no recorded boot.
     */
    static synchronized boolean write(Context context, List<Entry> entries) {
        Map<String, Integer> boots = readIdBoots(context);
        Map<String, Integer> kept = new HashMap<>();
        for (Entry entry : entries) {
            Integer boot = boots.get(pendingKey(entry));
            if (boot != null && entry.networkId() >= 0) {
                kept.put(pendingKey(entry), boot);
            }
        }
        return prefs(context).edit().putString(KEY_NETWORKS, encode(entries))
                .putString(KEY_ID_BOOTS, encodeBoots(kept)).commit();
    }

    /**
     * Replaces the entry with the same SSID, or appends it. Called with the id the
     * platform's add just returned, so that id is recorded as from this boot.
     */
    static synchronized boolean put(Context context, Entry entry) {
        List<Entry> entries = new ArrayList<>(read(context));
        entries.removeIf(existing -> existing.ssid().equals(entry.ssid()));
        entries.add(entry);
        Map<String, Integer> boots = readIdBoots(context);
        int boot = currentBoot(context);
        if (entry.networkId() >= 0 && boot >= 0) {
            boots.put(pendingKey(entry), boot);
        }
        Map<String, Integer> kept = new HashMap<>();
        for (Entry each : entries) {
            Integer recorded = boots.get(pendingKey(each));
            if (recorded != null && each.networkId() >= 0) {
                kept.put(pendingKey(each), recorded);
            }
        }
        return prefs(context).edit().putString(KEY_NETWORKS, encode(entries))
                .putString(KEY_ID_BOOTS, encodeBoots(kept)).commit();
    }

    /**
     * The boot the tracked {@code entry}'s id was recorded in (when the platform's add
     * returned it), or -1 when unknown: an entry from an older build, an id a
     * read-back changed, or an unreadable boot count.
     */
    static synchronized int idBoot(Context context, Entry entry) {
        Integer boot = readIdBoots(context).get(pendingKey(entry));
        return boot == null ? -1 : boot;
    }

    private static Map<String, Integer> readIdBoots(Context context) {
        Map<String, Integer> boots = new HashMap<>();
        String stored = prefs(context).getString(KEY_ID_BOOTS, "");
        if (stored == null || stored.isEmpty()) {
            return boots;
        }
        try {
            JSONObject object = new JSONObject(stored);
            java.util.Iterator<String> keys = object.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                int boot = object.optInt(key, -1);
                if (boot >= 0) {
                    boots.put(key, boot);
                }
            }
        } catch (JSONException unreadable) {
            // No boots: every id counts as from an unknown boot.
        }
        return boots;
    }

    private static String encodeBoots(Map<String, Integer> boots) {
        JSONObject object = new JSONObject();
        try {
            for (Map.Entry<String, Integer> entry : boots.entrySet()) {
                object.put(entry.getKey(), (int) entry.getValue());
            }
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
        return object.toString();
    }

    /**
     * A configuration pending removal, with the boot Android issued its id in
     * ({@link Settings.Global#BOOT_COUNT}; -1 when unknown). Android may hand out
     * network ids again when it reloads its saved configurations at boot, so the
     * stored id alone identifies the old configuration only within that boot.
     *
     * <p>Stored as {@value #ID_BOOT_FIELD}. Older builds wrote a {@code boot} field
     * meaning the boot the removal was queued in, which says nothing about the id;
     * it is never read, so such a record has an unknown id boot.
     *
     * <p>{@code ownProven}: the record was written by a build that recorded only
     * configurations this app proved it created ({@value #OWN_PROVEN_FIELD}). A record
     * without it (an older build, or a hand-written one) has no ownership
     * provenance: it is removed only on a listing that confirms it
     * ({@link WifiNetworkInstaller#presence}), never by its id alone, and otherwise
     * stays pending and reported.
     */
    public record Pending(Entry entry, int idBoot, boolean ownProven) {
        /** A record without ownership provenance. */
        public Pending(Entry entry, int idBoot) {
            this(entry, idBoot, false);
        }
    }

    /** The pending record's field for the boot its id was issued in. */
    static final String ID_BOOT_FIELD = "idBoot";

    /** The pending record's field saying this app proved it created the configuration. */
    static final String OWN_PROVEN_FIELD = "ownProven";

    /**
     * Configurations this app saved for an SSID under a security type it has since
     * replaced. Each keeps its old id until its removal is confirmed, so a removal
     * that fails is retried on a later pass rather than leaving the old
     * configuration saved and forgotten.
     */
    public static synchronized List<Entry> readPendingRemovals(Context context) {
        List<Entry> entries = new ArrayList<>();
        for (Pending pending : readPending(context)) {
            entries.add(pending.entry());
        }
        return entries;
    }

    /** The pending removals with the boot each id was issued in. */
    public static synchronized List<Pending> readPending(Context context) {
        String stored = prefs(context).getString(KEY_PENDING_REMOVALS, "");
        List<Entry> entries = decode(stored);
        List<Pending> pending = new ArrayList<>();
        Map<String, Integer> boots = decodeBoots(stored);
        java.util.Set<String> proven = decodeOwnProven(stored);
        for (Entry entry : entries) {
            Integer boot = boots.get(pendingKey(entry));
            pending.add(new Pending(entry, boot == null ? -1 : boot, proven.contains(pendingKey(entry))));
        }
        return pending;
    }

    static synchronized boolean writePendingRemovals(Context context, List<Pending> pending) {
        return prefs(context).edit().putString(KEY_PENDING_REMOVALS, encodePending(pending)).commit();
    }

    /**
     * Records the tracked {@code entry} (by SSID and id) as pending removal, with the
     * boot its id was recorded in ({@link #idBoot}; -1 when unknown). That is the
     * boot the id names this configuration in, not the boot of the removal request.
     *
     * <p>Only a configuration this app proved it created is ever recorded: one whose
     * code says another app may own it ({@link WifiNetworkInstaller#ownershipUnproven}),
     * or that was never saved, is refused (false) and never becomes a removal.
     */
    static synchronized boolean addPendingRemoval(Context context, Entry entry) {
        if (!mayRecordRemoval(entry)) {
            return false;
        }
        List<Pending> pending = new ArrayList<>(readPending(context));
        pending.removeIf(existing -> samePending(existing.entry(), entry));
        pending.add(new Pending(entry.withState(entry.state(), entry.networkId(), "wifi:pending-removal"),
                idBoot(context, entry), true));
        return writePendingRemovals(context, pending);
    }

    /** Whether {@code entry} may enter a removal record: saved, and proven this app's creation. */
    static boolean mayRecordRemoval(Entry entry) {
        return entry != null && entry.networkId() >= 0 && entry.state() != State.FAILED
                && !WifiNetworkInstaller.ownershipUnproven(entry.code());
    }

    /** Whether the tracked {@code entry}'s id was recorded in this boot; an unknown boot on either side is not. */
    public static boolean wasIdRecordedThisBoot(Context context, Entry entry) {
        int now = currentBoot(context);
        return now >= 0 && idBoot(context, entry) == now;
    }

    /** Forgets {@code entry} (by SSID and id) once its configuration is gone. */
    static synchronized boolean dropPendingRemoval(Context context, Entry entry) {
        List<Pending> pending = new ArrayList<>(readPending(context));
        return !pending.removeIf(existing -> samePending(existing.entry(), entry))
                || writePendingRemovals(context, pending);
    }

    /** This boot's {@link Settings.Global#BOOT_COUNT}, or -1 when it cannot be read. */
    static int currentBoot(Context context) {
        try {
            int boot = Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
            return boot < 0 ? -1 : boot;
        } catch (RuntimeException unreadable) {
            return -1;
        }
    }

    /** Whether {@code pending}'s id was issued in this boot; an unknown boot on either side is not. */
    static boolean sameBoot(Context context, Pending pending) {
        int now = currentBoot(context);
        return now >= 0 && pending.idBoot() == now;
    }

    private static boolean samePending(Entry a, Entry b) {
        return a.ssid().equals(b.ssid()) && a.networkId() == b.networkId();
    }

    private static String pendingKey(Entry entry) {
        return entry.networkId() + ":" + entry.ssid();
    }

    static String encodePending(List<Pending> pending) {
        List<Entry> entries = new ArrayList<>();
        for (Pending item : pending) {
            entries.add(item.entry());
        }
        JSONArray array;
        try {
            array = new JSONArray(encode(entries));
            for (int index = 0; index < pending.size(); index++) {
                array.getJSONObject(index).put(ID_BOOT_FIELD, pending.get(index).idBoot());
                if (pending.get(index).ownProven()) {
                    array.getJSONObject(index).put(OWN_PROVEN_FIELD, true);
                }
            }
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
        return array.toString();
    }

    /**
     * SSID and id to the boot the id was issued in. Only {@value #ID_BOOT_FIELD}
     * counts: the {@code boot} field of older builds is the queueing boot, not the
     * id's, so a record carrying only that has none.
     */
    private static Map<String, Integer> decodeBoots(String stored) {
        Map<String, Integer> boots = new HashMap<>();
        if (stored == null || stored.isEmpty()) {
            return boots;
        }
        try {
            JSONArray array = new JSONArray(stored);
            for (int index = 0; index < array.length(); index++) {
                JSONObject item = array.optJSONObject(index);
                if (item != null && item.has(ID_BOOT_FIELD) && item.has("ssid")) {
                    boots.put(item.optInt("id", -1) + ":" + item.optString("ssid"), item.optInt(ID_BOOT_FIELD, -1));
                }
            }
        } catch (JSONException unreadable) {
            // No boots: every record is treated as from another boot.
        }
        return boots;
    }

    /** SSID and id of each pending record that carries ownership provenance. */
    private static java.util.Set<String> decodeOwnProven(String stored) {
        java.util.Set<String> proven = new java.util.HashSet<>();
        if (stored == null || stored.isEmpty()) {
            return proven;
        }
        try {
            JSONArray array = new JSONArray(stored);
            for (int index = 0; index < array.length(); index++) {
                JSONObject item = array.optJSONObject(index);
                if (item != null && item.optBoolean(OWN_PROVEN_FIELD, false) && item.has("ssid")) {
                    proven.add(item.optInt("id", -1) + ":" + item.optString("ssid"));
                }
            }
        } catch (JSONException unreadable) {
            // No provenance: every record is removed only on a confirming listing.
        }
        return proven;
    }

    static String encode(List<Entry> entries) {
        JSONArray array = new JSONArray();
        try {
            for (Entry entry : entries) {
                array.put(new JSONObject()
                        .put("ssid", entry.ssid())
                        .put("security", entry.security().name())
                        .put("hidden", entry.hidden())
                        .put("source", entry.source().name())
                        .put("id", entry.networkId())
                        .put("state", entry.state().name())
                        .put("code", entry.code()));
            }
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
        return array.toString();
    }

    /** The stored entries; an unreadable or partly unreadable record keeps what it can. */
    static List<Entry> decode(String stored) {
        List<Entry> entries = new ArrayList<>();
        if (stored == null || stored.isEmpty()) {
            return entries;
        }
        JSONArray array;
        try {
            array = new JSONArray(stored);
        } catch (JSONException unreadable) {
            return entries;
        }
        for (int index = 0; index < array.length(); index++) {
            try {
                JSONObject item = array.getJSONObject(index);
                WifiNetworkSpec.Security security = WifiNetworkSpec.Security.fromWire(item.getString("security"));
                String ssid = item.getString("ssid");
                if (security == null || WifiNetworkSpec.ssidProblem(ssid) != null) {
                    continue;
                }
                entries.add(new Entry(ssid, security, item.optBoolean("hidden", false),
                        Source.valueOf(item.getString("source")), item.optInt("id", -1),
                        State.valueOf(item.getString("state")), item.optString("code", "")));
            } catch (JSONException | IllegalArgumentException unreadable) {
                // Skip the one record; the others still report.
            }
        }
        return entries;
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
