package com.example.lockdowndpc.wifi;

import android.content.Context;
import android.content.SharedPreferences;

import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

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

    static synchronized boolean write(Context context, List<Entry> entries) {
        return prefs(context).edit().putString(KEY_NETWORKS, encode(entries)).commit();
    }

    /** Replaces the entry with the same SSID, or appends it. */
    static synchronized boolean put(Context context, Entry entry) {
        List<Entry> entries = new ArrayList<>(read(context));
        entries.removeIf(existing -> existing.ssid().equals(entry.ssid()));
        entries.add(entry);
        return write(context, entries);
    }

    /**
     * Configurations this app saved for an SSID under a security type it has since
     * replaced. Each keeps its old id until its removal is confirmed, so a removal
     * that fails is retried on a later pass rather than leaving the old
     * configuration saved and forgotten.
     */
    public static synchronized List<Entry> readPendingRemovals(Context context) {
        return decode(prefs(context).getString(KEY_PENDING_REMOVALS, ""));
    }

    static synchronized boolean writePendingRemovals(Context context, List<Entry> entries) {
        return prefs(context).edit().putString(KEY_PENDING_REMOVALS, encode(entries)).commit();
    }

    /** Records {@code entry} (by SSID and id) as pending removal. */
    static synchronized boolean addPendingRemoval(Context context, Entry entry) {
        List<Entry> entries = new ArrayList<>(readPendingRemovals(context));
        entries.removeIf(existing -> samePending(existing, entry));
        entries.add(entry.withState(entry.state(), entry.networkId(), "wifi:pending-removal"));
        return writePendingRemovals(context, entries);
    }

    /** Forgets {@code entry} (by SSID and id) once its configuration is gone. */
    static synchronized boolean dropPendingRemoval(Context context, Entry entry) {
        List<Entry> entries = new ArrayList<>(readPendingRemovals(context));
        return !entries.removeIf(existing -> samePending(existing, entry)) || writePendingRemovals(context, entries);
    }

    private static boolean samePending(Entry a, Entry b) {
        return a.ssid().equals(b.ssid()) && a.networkId() == b.networkId();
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
