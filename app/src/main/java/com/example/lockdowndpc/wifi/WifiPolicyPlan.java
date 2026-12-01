package com.example.lockdowndpc.wifi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The {@code wifi} section of a local policy document, checked against the networks
 * this Device Owner already saved, as a list of changes.
 *
 * <h2>The list is the whole set</h2>
 *
 * <p>{@code wifi.networks} names every network the documents keep: a network an
 * earlier document saved and this list leaves out is removed, and
 * {@code "networks": []} removes them all. The QR code's own provisioning network
 * ({@code dg.wifi.*}) stays outside the set, so a document never removes the network
 * the tablet enrolled on; listing its SSID with a password replaces it and moves it
 * into the set. A document without {@code wifi} changes nothing.
 *
 * <h2>The password is write-only</h2>
 *
 * <ul>
 *   <li><b>Replace.</b> A network with a {@code password} is saved with it, every
 *   time, even when the SSID is already saved: the device keeps no password, so it
 *   cannot tell an equal one from a new one. This is how a password is changed.</li>
 *   <li><b>Unchanged.</b> A network without a {@code password} must already be saved
 *   with the same SSID, security and hidden flag; it is then left exactly as it is
 *   and not written. This is what {@code get-policy} exports, so re-applying an
 *   export changes nothing.</li>
 *   <li>A network without a {@code password} that is new, or whose security or hidden
 *   flag differs from the saved one, is refused ({@code wifi:networks:password-required})
 *   rather than saved without one. An open network ({@code NONE}) never takes one.</li>
 * </ul>
 *
 * <p>Platform-free. Error codes name the list position, never a value. The plan
 * holds each passphrase as a {@code char[]}; {@link #wipe()} overwrites them.
 */
public final class WifiPolicyPlan {
    /** Networks one document may list; the QR code's provisioning network is on top. */
    public static final int MAX_NETWORKS = 3;

    /** A network to save, with its passphrase (null for an open network). */
    public record Save(WifiNetworkSpec spec, char[] secret) {}

    public final List<Save> save;
    public final List<WifiNetworkStore.Entry> remove;
    public final List<WifiNetworkSpec> unchanged;

    WifiPolicyPlan(List<Save> save, List<WifiNetworkStore.Entry> remove, List<WifiNetworkSpec> unchanged) {
        this.save = Collections.unmodifiableList(save);
        this.remove = Collections.unmodifiableList(remove);
        this.unchanged = Collections.unmodifiableList(unchanged);
    }

    /** Whether applying this plan writes anything. */
    public boolean changes() {
        return !save.isEmpty() || !remove.isEmpty();
    }

    /** Overwrites every passphrase this plan holds. */
    public void wipe() {
        for (Save network : save) {
            WifiNetworkSpec.wipe(network.secret());
        }
    }

    /**
     * The schema-valid {@code networks} array against {@code stored}; null with
     * {@code errors} filled when any entry is unusable. Nothing is written.
     */
    public static WifiPolicyPlan plan(List<Map<String, Object>> networks, List<WifiNetworkStore.Entry> stored,
                                      List<String> errors) {
        int before = errors.size();
        List<Save> save = new ArrayList<>();
        List<WifiNetworkSpec> unchanged = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        if (networks.size() > MAX_NETWORKS) {
            errors.add("wifi:networks:too-many");
        }
        for (int index = 0; index < networks.size(); index++) {
            Map<String, Object> network = networks.get(index);
            String ssid = (String) network.get("ssid");
            String ssidProblem = WifiNetworkSpec.ssidProblem(ssid);
            if (ssidProblem != null) {
                errors.add("wifi:networks:" + ssidProblem + ":" + index);
                continue;
            }
            if (!listed.add(ssid)) {
                errors.add("wifi:networks:duplicate-ssid:" + index);
                continue;
            }
            WifiNetworkSpec.Security security = WifiNetworkSpec.Security.fromWire((String) network.get("security"));
            if (security == null) {
                errors.add("wifi:networks:security-unsupported:" + index);
                continue;
            }
            WifiNetworkSpec spec = new WifiNetworkSpec(ssid, security, Boolean.TRUE.equals(network.get("hidden")));
            Object password = network.get("password");
            if (password != null) {
                char[] secret = ((String) password).toCharArray();
                String problem = WifiNetworkSpec.passphraseProblem(security, secret);
                if (problem != null) {
                    WifiNetworkSpec.wipe(secret);
                    errors.add("wifi:networks:" + problem + ":" + index);
                    continue;
                }
                save.add(new Save(spec, secret));
                continue;
            }
            WifiNetworkStore.Entry current = find(stored, ssid);
            // A saved network that failed or disappeared is not "unchanged": it is not
            // there, and only its password can bring it back.
            boolean present = current != null && current.state() != WifiNetworkInstaller.State.FAILED
                    && current.state() != WifiNetworkInstaller.State.MISSING;
            if (present && current.spec().equals(spec)) {
                unchanged.add(spec);
            } else if (security == WifiNetworkSpec.Security.NONE) {
                save.add(new Save(spec, null));
            } else {
                errors.add("wifi:networks:password-required:" + index);
            }
        }
        if (errors.size() > before) {
            for (Save network : save) {
                WifiNetworkSpec.wipe(network.secret());
            }
            return null;
        }
        List<WifiNetworkStore.Entry> remove = new ArrayList<>();
        for (WifiNetworkStore.Entry entry : stored) {
            if (entry.source() == WifiNetworkStore.Source.POLICY && !listed.contains(entry.ssid())) {
                remove.add(entry);
            }
        }
        return new WifiPolicyPlan(save, remove, unchanged);
    }

    private static WifiNetworkStore.Entry find(List<WifiNetworkStore.Entry> stored, String ssid) {
        for (WifiNetworkStore.Entry entry : stored) {
            if (entry.ssid().equals(ssid)) {
                return entry;
            }
        }
        return null;
    }
}
