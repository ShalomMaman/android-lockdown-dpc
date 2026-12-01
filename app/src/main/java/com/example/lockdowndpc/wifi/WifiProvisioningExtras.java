package com.example.lockdowndpc.wifi;

import java.util.Map;
import java.util.Set;

/**
 * The provisioning network as the QR code hands it to the DPC: the {@code dg.wifi.*}
 * admin extras {@code tools/provisioning_payload.py} writes next to Android's own
 * {@code PROVISIONING_WIFI_*} extras. Android consumes those to join the network
 * during setup and does not pass them on; only the admin-extras bundle reaches the
 * Device Owner, so the tool repeats the network there.
 *
 * <ul>
 *   <li>{@code dg.wifi.ssid}: the network name;</li>
 *   <li>{@code dg.wifi.type}: {@code NONE}, {@code WPA} or {@code SAE};</li>
 *   <li>{@code dg.wifi.hidden}: {@code "true"} for a hidden network (optional);</li>
 *   <li>{@code dg.wifi.key}: the passphrase, absent for {@code NONE}.</li>
 * </ul>
 *
 * <p>Platform-free. Codes never contain a value from the bundle.
 */
public final class WifiProvisioningExtras {
    public static final String PREFIX = "dg.wifi.";
    public static final String SSID = PREFIX + "ssid";
    public static final String TYPE = PREFIX + "type";
    public static final String HIDDEN = PREFIX + "hidden";
    public static final String KEY = PREFIX + "key";
    private static final Set<String> KNOWN = Set.of(SSID, TYPE, HIDDEN, KEY);

    public static final String INVALID = "wifi-provisioning-extras-invalid";

    /**
     * A parse: a network with its passphrase (the caller wipes {@code secret}), no
     * network at all, or a refusal code.
     */
    public record Parsed(WifiNetworkSpec spec, char[] secret, String refusal) {
        static Parsed none() {
            return new Parsed(null, null, null);
        }

        static Parsed refused(String reason) {
            return new Parsed(null, null, INVALID + ":" + reason);
        }

        public boolean present() {
            return spec != null;
        }
    }

    private WifiProvisioningExtras() {}

    /** Whether any {@code dg.wifi.*} key is present. */
    public static boolean present(Set<String> keys) {
        for (String key : keys) {
            if (key.startsWith(PREFIX)) {
                return true;
            }
        }
        return false;
    }

    public static Parsed parse(Map<String, ?> extras) {
        if (extras == null || !present(extras.keySet())) {
            return Parsed.none();
        }
        for (String key : extras.keySet()) {
            if (key.startsWith(PREFIX) && !KNOWN.contains(key)) {
                return Parsed.refused("unexpected-key");
            }
        }
        Object ssid = extras.get(SSID);
        Object type = extras.get(TYPE);
        Object hidden = extras.get(HIDDEN);
        Object key = extras.get(KEY);
        if (!(ssid instanceof String name) || WifiNetworkSpec.ssidProblem(name) != null) {
            return Parsed.refused("ssid");
        }
        if (!(type instanceof String wire)) {
            return Parsed.refused("type");
        }
        WifiNetworkSpec.Security security = WifiNetworkSpec.Security.fromWire(wire);
        if (security == null) {
            return Parsed.refused("security-unsupported");
        }
        if (hidden != null && !"true".equals(hidden) && !"false".equals(hidden)) {
            return Parsed.refused("hidden");
        }
        if (key != null && !(key instanceof String)) {
            return Parsed.refused("password-type");
        }
        char[] secret = key == null ? null : ((String) key).toCharArray();
        String problem = WifiNetworkSpec.passphraseProblem(security, secret);
        if (problem != null) {
            WifiNetworkSpec.wipe(secret);
            return Parsed.refused(problem);
        }
        return new Parsed(new WifiNetworkSpec(name, security, "true".equals(hidden)), secret, null);
    }
}
