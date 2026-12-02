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
    /** The next {@link Pending#seq} to hand out; never reused. */
    private static final String KEY_PENDING_NEXT_SEQ = "pending_next_seq";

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
     *
     * <p>{@code seq}: the record's own identity ({@value #SEQ_FIELD}), handed out once
     * from a counter that only grows. Two records with the same SSID, id, security,
     * id boot and provenance are still two records: each is dropped by its own
     * {@code seq} ({@link #dropPending}), never by matching its fields. -1: not yet
     * stored; {@link #writePendingRemovals} assigns one.
     */
    public record Pending(Entry entry, int idBoot, boolean ownProven, long seq) {
        /** A record without ownership provenance, not yet stored. */
        public Pending(Entry entry, int idBoot) {
            this(entry, idBoot, false, -1);
        }

        /** A record not yet stored. */
        public Pending(Entry entry, int idBoot, boolean ownProven) {
            this(entry, idBoot, ownProven, -1);
        }

        Pending withSeq(long newSeq) {
            return new Pending(entry, idBoot, ownProven, newSeq);
        }
    }

    /** The pending record's field for its own identity. */
    static final String SEQ_FIELD = "seq";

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

    /**
     * The pending removals with the boot each id was issued in. Each record is read
     * on its own, so two records for the same SSID and id keep their own id boot,
     * provenance and identity. A record stored without an identity (an earlier
     * build), or with one another record already holds, is given a new one here and
     * the store rewritten. The assignment is deterministic, so a rewrite that fails
     * hands out the same identities on the next read.
     */
    public static synchronized List<Pending> readPending(Context context) {
        SharedPreferences prefs = prefs(context);
        List<Pending> stored = decodePending(prefs.getString(KEY_PENDING_REMOVALS, ""));
        long next = nextSeq(prefs, stored);
        List<Pending> read = new ArrayList<>();
        java.util.Set<Long> seen = new java.util.HashSet<>();
        boolean migrated = false;
        for (Pending record : stored) {
            if (record.seq() < 0 || !seen.add(record.seq())) {
                record = record.withSeq(next++);
                seen.add(record.seq());
                migrated = true;
            }
            read.add(record);
        }
        if (migrated) {
            prefs.edit().putString(KEY_PENDING_REMOVALS, encodePending(read))
                    .putLong(KEY_PENDING_NEXT_SEQ, next).commit();
        }
        return read;
    }

    /**
     * Stores exactly {@code pending}. A record without an identity yet is given a new
     * one; a record that has one keeps it.
     */
    static synchronized boolean writePendingRemovals(Context context, List<Pending> pending) {
        SharedPreferences prefs = prefs(context);
        long next = nextSeq(prefs, pending);
        List<Pending> written = new ArrayList<>();
        for (Pending record : pending) {
            written.add(record.seq() < 0 ? record.withSeq(next++) : record);
        }
        return prefs.edit().putString(KEY_PENDING_REMOVALS, encodePending(written))
                .putLong(KEY_PENDING_NEXT_SEQ, next).commit();
    }

    /** The next identity: past the stored counter and every identity in {@code records}. */
    private static long nextSeq(SharedPreferences prefs, List<Pending> records) {
        long next;
        try {
            next = Math.max(0, prefs.getLong(KEY_PENDING_NEXT_SEQ, 0));
        } catch (ClassCastException unreadable) {
            next = 0;
        }
        for (Pending record : records) {
            next = Math.max(next, record.seq() + 1);
        }
        return next;
    }

    /**
     * Records the tracked {@code entry} (by SSID and id) as pending removal, with the
     * boot its id was recorded in ({@link #idBoot}; -1 when unknown). That is the
     * boot the id names this configuration in, not the boot of the removal request.
     *
     * <p>Only a configuration this app proved it created is ever recorded with
     * ownership provenance: one whose code says another app may own it
     * ({@link WifiNetworkInstaller#ownershipUnproven}), or that was never saved, is
     * refused (false) and never becomes a removal. An entry whose read-back could not
     * prove it this app's ({@link WifiNetworkInstaller#READBACK_UNPROVEN}) is recorded without
     * provenance and without an id boot, so only a listing that confirms it (the
     * Android 12+ ownership read) ever removes it.
     *
     * <p>Only ever appends: an existing record is never replaced or merged. The one
     * exception is an exact copy (same SSID, id, security, provenance and the same
     * <em>known</em> id boot) of a record already stored, which is that record and is
     * returned as it is. Every other record, an unknown id boot included, is a record
     * of its own with its own identity ({@link Pending#seq}), removed only by its own
     * evidence.
     */
    static synchronized boolean addPendingRemoval(Context context, Entry entry) {
        return recordPendingRemoval(context, entry) != null;
    }

    /** {@link #addPendingRemoval}, returning the record written, or null when refused or not written. */
    static synchronized Pending recordPendingRemoval(Context context, Entry entry) {
        boolean unproven = entry != null && entry.networkId() >= 0 && entry.state() != State.FAILED
                && WifiNetworkInstaller.READBACK_UNPROVEN.equals(entry.code());
        if (!mayRecordRemoval(entry) && !unproven) {
            return null;
        }
        Pending added = new Pending(entry.withState(entry.state(), entry.networkId(), "wifi:pending-removal"),
                unproven ? -1 : idBoot(context, entry), !unproven);
        List<Pending> pending = new ArrayList<>(readPending(context));
        for (Pending existing : pending) {
            if (added.idBoot() >= 0 && existing.idBoot() == added.idBoot()
                    && existing.ownProven() == added.ownProven()
                    && existing.entry().equals(added.entry())) {
                return existing;
            }
        }
        long next = nextSeq(prefs(context), pending);
        Pending stored = added.withSeq(next);
        pending.add(stored);
        return prefs(context).edit().putString(KEY_PENDING_REMOVALS, encodePending(pending))
                .putLong(KEY_PENDING_NEXT_SEQ, next + 1).commit() ? stored : null;
    }

    /** Whether {@code entry} may enter a removal record: saved, and proven this app's creation. */
    static boolean mayRecordRemoval(Entry entry) {
        return entry != null && entry.networkId() >= 0 && entry.state() != State.FAILED
                && !WifiNetworkInstaller.ownershipUnproven(entry.code())
                && !WifiNetworkInstaller.READBACK_UNPROVEN.equals(entry.code());
    }

    /** Whether the tracked {@code entry}'s id was recorded in this boot; an unknown boot on either side is not. */
    public static boolean wasIdRecordedThisBoot(Context context, Entry entry) {
        int now = currentBoot(context);
        return now >= 0 && idBoot(context, entry) == now;
    }

    /**
     * Forgets the one pending {@code record}, by its identity ({@link Pending#seq})
     * alone, once its configuration is gone. Every other record stays, including one
     * with exactly the same fields. Null, never stored or absent: nothing to forget.
     */
    static synchronized boolean dropPending(Context context, Pending record) {
        if (record == null || record.seq() < 0) {
            return true;
        }
        List<Pending> pending = new ArrayList<>(readPending(context));
        return !pending.removeIf(existing -> existing.seq() == record.seq())
                || writePendingRemovals(context, pending);
    }

    /** The stored record with {@code seq}, or null when there is none (or {@code seq} is unassigned). */
    static synchronized Pending pendingBySeq(Context context, long seq) {
        if (seq < 0) {
            return null;
        }
        for (Pending pending : readPending(context)) {
            if (pending.seq() == seq) {
                return pending;
            }
        }
        return null;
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
                if (pending.get(index).seq() >= 0) {
                    array.getJSONObject(index).put(SEQ_FIELD, pending.get(index).seq());
                }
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
     * The pending records, each with its own id boot and provenance. Only
     * {@value #ID_BOOT_FIELD} counts as the id boot: the {@code boot} field of older
     * builds is the queueing boot, not the id's, so a record carrying only that has
     * none. A record without {@value #SEQ_FIELD} (an earlier build) has none yet
     * (-1); {@link #readPending} assigns it one. An unreadable record is skipped; the
     * others are kept.
     */
    static List<Pending> decodePending(String stored) {
        List<Pending> pending = new ArrayList<>();
        if (stored == null || stored.isEmpty()) {
            return pending;
        }
        JSONArray array;
        try {
            array = new JSONArray(stored);
        } catch (JSONException unreadable) {
            return pending;
        }
        for (int index = 0; index < array.length(); index++) {
            JSONObject item = array.optJSONObject(index);
            Entry entry = item == null ? null : decodeEntry(item);
            if (entry == null) {
                continue;
            }
            int boot = item.has(ID_BOOT_FIELD) ? item.optInt(ID_BOOT_FIELD, -1) : -1;
            long seq = item.has(SEQ_FIELD) ? item.optLong(SEQ_FIELD, -1) : -1;
            pending.add(new Pending(entry, boot < 0 ? -1 : boot, item.optBoolean(OWN_PROVEN_FIELD, false),
                    seq < 0 ? -1 : seq));
        }
        return pending;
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
            JSONObject item = array.optJSONObject(index);
            Entry entry = item == null ? null : decodeEntry(item);
            if (entry != null) {
                entries.add(entry);
            }
        }
        return entries;
    }

    /** One stored record, or null when it is unreadable. */
    private static Entry decodeEntry(JSONObject item) {
        try {
            WifiNetworkSpec.Security security = WifiNetworkSpec.Security.fromWire(item.getString("security"));
            String ssid = item.getString("ssid");
            if (security == null || WifiNetworkSpec.ssidProblem(ssid) != null) {
                return null;
            }
            return new Entry(ssid, security, item.optBoolean("hidden", false),
                    Source.valueOf(item.getString("source")), item.optInt("id", -1),
                    State.valueOf(item.getString("state")), item.optString("code", ""));
        } catch (JSONException | IllegalArgumentException unreadable) {
            // Skip the one record; the others still report.
            return null;
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
