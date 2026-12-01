package com.example.lockdowndpc.policy;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

import com.example.lockdowndpc.security.DurablePreferences;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * The watchdog for the Mac's DNS filter (ai-filter), reached over Tailscale.
 *
 * <p>Every run asks the Mac's resolver ({@code <macDns>:53}, its Tailscale address)
 * for {@value #CANARY}. ai-filter answers that name with NXDOMAIN on purpose: it is
 * Firefox's DNS-over-HTTPS canary. So the run tells apart three things:
 * <ul>
 *   <li>{@link State#UP}: the Mac answered NXDOMAIN, so it is filtering;</li>
 *   <li>{@link State#UNFILTERED}: something answered, but not as the filter would;</li>
 *   <li>{@link State#DOWN}: no answer after two tries.</li>
 * </ul>
 * With {@link FamilyFilter.OnMacDown#FALLBACK}, DOWN makes the home filter point
 * Private DNS at the public family filter until the Mac answers again
 * ({@link #fallbackHost}). With {@link FamilyFilter.OnMacDown#CLOSED} nothing
 * switches. A state change queues a policy pass.
 *
 * <p>The job runs every 15 minutes, the JobScheduler minimum, while a light filter
 * names a Mac. Switching therefore takes up to one period plus a pass.
 */
public final class MacDnsWatch {
    public static final String CANARY = "use-application-dns.net";
    static final int JOB_ID = 0x4D414344;
    static final long PERIOD_MS = 15L * 60L * 1000L;
    private static final int TIMEOUT_MS = 2000;
    private static final int TRIES = 2;
    private static final int RCODE_NXDOMAIN = 3;

    private static final String PREFS = "mac_dns_watch";
    private static final String KEY_STATE = "state";
    private static final String KEY_CHECKED_AT = "checked_at";
    private static final String KEY_CANDIDATE = "candidate";
    private static final String KEY_VPN = "vpn_connected";
    private static final String KEY_SYSTEM_FILTERED = "system_filtered";

    private MacDnsWatch() {}

    public enum State { UNKNOWN, UP, UNFILTERED, DOWN }

    /** The resolver seam, replaced in tests. Returns the response RCODE, or -1 on no answer. */
    public interface Resolver {
        int query(String server, String name);
    }

    /** One check: two tries against the Mac's resolver. */
    public static State check(String macDns, Resolver resolver) {
        if (macDns == null || macDns.isEmpty()) {
            return State.UNKNOWN;
        }
        for (int attempt = 0; attempt < TRIES; attempt++) {
            int rcode = resolver.query(macDns, CANARY);
            if (rcode == RCODE_NXDOMAIN) return State.UP;
            if (rcode >= 0) return State.UNFILTERED;
        }
        return State.DOWN;
    }

    /**
     * The public host Private DNS should use right now, or null for the tailnet's
     * resolver (the Mac). Under fallback the public host holds until the Mac is
     * confirmed filtering ({@link State#UP}): not yet checked, down, or answering
     * without filtering all fall back.
     */
    public static String fallbackHost(FamilyFilter.Settings settings, State state) {
        return settings != null && settings.enabled() && settings.throughMac()
                && settings.onMacDown() == FamilyFilter.OnMacDown.FALLBACK
                && state != State.UP ? settings.host() : null;
    }

    public static String fallbackHost(Context context) {
        return fallbackHost(FamilyFilterStore.read(context), readState(context));
    }

    public static synchronized State readState(Context context) {
        try {
            return State.valueOf(prefs(context).getString(KEY_STATE, State.UNKNOWN.name()));
        } catch (IllegalArgumentException unknown) {
            return State.UNKNOWN;
        }
    }

    public static synchronized long readCheckedAt(Context context) {
        return prefs(context).getLong(KEY_CHECKED_AT, 0L);
    }

    /**
     * Records a check with hysteresis: the effective state changes only when two
     * consecutive checks agree, so one lost packet never flips the phone's DNS.
     * Returns whether the effective state changed (so a pass is due).
     */
    static synchronized boolean record(Context context, State observed, long now) {
        State previous = readState(context);
        SharedPreferences preferences = prefs(context);
        String candidate = preferences.getString(KEY_CANDIDATE, null);
        boolean confirmed = observed.name().equals(candidate);
        State effective = confirmed ? observed : previous;
        DurablePreferences.commit(preferences, preferences.edit()
                        .putString(KEY_STATE, effective.name())
                        .putString(KEY_CANDIDATE, observed.name())
                        .putLong(KEY_CHECKED_AT, now),
                KEY_STATE, KEY_CANDIDATE, KEY_CHECKED_AT);
        return previous != effective;
    }

    /** Records the tunnel and the system-resolver check; returns whether the tunnel changed. */
    static synchronized boolean recordPath(Context context, boolean vpnConnected, Boolean systemFiltered) {
        SharedPreferences preferences = prefs(context);
        boolean previous = preferences.getBoolean(KEY_VPN, false);
        SharedPreferences.Editor editor = preferences.edit().putBoolean(KEY_VPN, vpnConnected);
        if (systemFiltered == null) {
            editor.remove(KEY_SYSTEM_FILTERED);
        } else {
            editor.putBoolean(KEY_SYSTEM_FILTERED, systemFiltered);
        }
        DurablePreferences.commit(preferences, editor, KEY_VPN, KEY_SYSTEM_FILTERED);
        return previous != vpnConnected;
    }

    /**
     * Whether a lookup of the canary through the phone's own resolver path came back
     * NXDOMAIN, which is what the Mac (or another canary-aware filter) answers. Null
     * when not checked yet.
     */
    public static synchronized Boolean readSystemFiltered(Context context) {
        SharedPreferences preferences = prefs(context);
        return preferences.contains(KEY_SYSTEM_FILTERED) ? preferences.getBoolean(KEY_SYSTEM_FILTERED, false) : null;
    }

    /** Whether a VPN tunnel is up right now (the filter's Tailscale, as the pinned always-on VPN). */
    public static boolean vpnConnected(Context context) {
        android.net.ConnectivityManager connectivity = context.getSystemService(android.net.ConnectivityManager.class);
        if (connectivity == null) return false;
        @SuppressWarnings("deprecation")
        android.net.Network[] networks = connectivity.getAllNetworks();
        for (android.net.Network network : networks) {
            android.net.NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities != null && capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                return true;
            }
        }
        return false;
    }

    /** One canary lookup through the system resolver (whatever path the phone's apps use). */
    static Boolean systemPathFiltered() {
        try {
            InetAddress.getAllByName(CANARY);
            return false;
        } catch (java.net.UnknownHostException nxdomain) {
            return true;
        } catch (RuntimeException failure) {
            return null;
        }
    }

    /** Arms the periodic job while a light filter names a Mac; cancels it otherwise. */
    public static void schedule(Context context) {
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        if (scheduler == null) return;
        FamilyFilter.Settings settings = FamilyFilterStore.read(context);
        if (!settings.enabled() || !settings.throughMac()) {
            scheduler.cancel(JOB_ID);
            return;
        }
        if (scheduler.getPendingJob(JOB_ID) == null) {
            scheduler.schedule(new JobInfo.Builder(JOB_ID, new ComponentName(context, MacDnsWatchJobService.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .setPeriodic(PERIOD_MS)
                    .build());
        }
    }

    /** The real resolver: one plain UDP DNS query, over whatever route reaches the address (Tailscale). */
    public static final Resolver UDP = (server, name) -> {
        byte[] query = buildQuery(name, new SecureRandom().nextInt(0x10000));
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(TIMEOUT_MS);
            socket.send(new DatagramPacket(query, query.length, InetAddress.getByName(server), 53));
            byte[] buffer = new byte[512];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            return parseRcode(query, buffer, response.getLength());
        } catch (SocketTimeoutException timeout) {
            return -1;
        } catch (IOException | RuntimeException unreachable) {
            return -1;
        }
    };

    /** A standard query for an A record with recursion desired. */
    static byte[] buildQuery(String name, int id) {
        byte[] labels = encodeName(name);
        byte[] packet = new byte[12 + labels.length + 4];
        packet[0] = (byte) (id >> 8);
        packet[1] = (byte) id;
        packet[2] = 0x01; // RD
        packet[5] = 0x01; // QDCOUNT = 1
        System.arraycopy(labels, 0, packet, 12, labels.length);
        int end = 12 + labels.length;
        packet[end + 1] = 0x01; // QTYPE A
        packet[end + 3] = 0x01; // QCLASS IN
        return packet;
    }

    /** The RCODE of a response to {@code query}, or -1 when it is not a response to it. */
    static int parseRcode(byte[] query, byte[] response, int length) {
        if (length < 12 || response[0] != query[0] || response[1] != query[1]
                || (response[2] & 0x80) == 0) {
            return -1;
        }
        return response[3] & 0x0F;
    }

    private static byte[] encodeName(String name) {
        byte[] out = new byte[name.length() + 2];
        int position = 0;
        for (String label : name.split("[.]")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out[position++] = (byte) bytes.length;
            System.arraycopy(bytes, 0, out, position, bytes.length);
            position += bytes.length;
        }
        out[position] = 0;
        return out;
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
