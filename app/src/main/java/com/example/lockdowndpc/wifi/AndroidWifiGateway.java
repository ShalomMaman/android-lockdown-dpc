package com.example.lockdowndpc.wifi;

import android.content.Context;
import android.net.ProxyInfo;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.Build;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link WifiNetworkInstaller.Gateway} over {@link WifiManager}, for the Device Owner.
 *
 * <p>{@code addNetwork}, {@code enableNetwork} and {@code removeNetwork} are
 * deprecated for ordinary apps since Android 10 but remain the Device Owner's API:
 * {@code WifiServiceImpl.isTargetSdkLessThanQOrPrivileged} admits an admin on every
 * release up to 16. A {@code WifiNetworkSuggestion} would not do: suggestions are
 * removed with the app's suggestions, are not shown as saved networks, and are not
 * used by the setup wizard or after the suggesting app is stopped. A saved
 * configuration persists across reboots and auto-joins.
 *
 * <p>The passphrase reaches {@link WifiConfiguration#preSharedKey}, a {@code String}
 * the platform requires; that copy cannot be overwritten and is left to the garbage
 * collector as soon as the call returns. Nothing here logs it.
 */
@SuppressWarnings("deprecation")
public final class AndroidWifiGateway implements WifiNetworkInstaller.Saving {
    private final WifiManager wifi;

    public AndroidWifiGateway(Context context) {
        this.wifi = context.getApplicationContext().getSystemService(WifiManager.class);
    }

    /** Whether this device can save a network of {@code security} at all. */
    @Override
    public boolean supports(WifiNetworkSpec.Security security) {
        if (wifi == null) {
            return false;
        }
        if (security == WifiNetworkSpec.Security.SAE) {
            // Android 11 and later: setSecurityParams(SAE) also sets the protected
            // management frames WPA3 requires, which Android 10 offers no public API for.
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wifi.isWpa3SaeSupported();
        }
        return true;
    }

    @Override
    public int add(WifiNetworkSpec spec, char[] secret) {
        return save(spec, secret, null);
    }

    /**
     * A takeover's re-save: the same configuration, with the proxy of the one it
     * replaces ({@link WifiConfiguration#setHttpProxy}, public since API 26). A new
     * configuration's IP assignment is DHCP, the only one {@link WifiNetworkInstaller.Carried#preservable}
     * admits; the installer reads both back afterwards ({@link #carried}).
     */
    @Override
    public int add(WifiNetworkSpec spec, char[] secret, WifiNetworkInstaller.Carried carried) {
        if (carried == null || !carried.preservable()
                || (carried.proxy() != null && !(carried.proxy() instanceof ProxyInfo))) {
            return -1;
        }
        return save(spec, secret, (ProxyInfo) carried.proxy());
    }

    /**
     * The IP assignment and proxy of the saved configuration {@code networkId}, from
     * {@code getConfiguredNetworks} (every app's networks, as far as this app may read
     * them: Android 8 and 9, and 10 and 11 only with location access) or, on Android
     * 12 and later, this app's own list. Null when it is not listed.
     *
     * <p>No public API reads a configuration's IP assignment, so it is taken from the
     * platform's description of the configuration ({@code IpConfiguration}'s
     * "IP assignment:" line). Only an explicit DHCP (or UNASSIGNED) line counts as
     * DHCP; a static IP, or a description without that line, never does, and so is
     * never re-created. Nothing here logs the description.
     */
    @Override
    public WifiNetworkInstaller.Carried carried(int networkId) {
        if (wifi == null || networkId < 0) {
            return null;
        }
        WifiConfiguration found = null;
        try {
            found = byNetworkId(configuredNetworks(), networkId);
        } catch (SecurityException refused) {
            // Below: this app's own list, where there is one.
        }
        if (found == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                found = byNetworkId(wifi.getCallerConfiguredNetworks(), networkId);
            } catch (SecurityException refused) {
                return null;
            }
        }
        return found == null ? null : carriedOf(found);
    }

    static WifiNetworkInstaller.Carried carriedOf(WifiConfiguration config) {
        return new WifiNetworkInstaller.Carried(dhcpDescribed(String.valueOf(config)), config.getHttpProxy());
    }

    /** Whether a configuration's description names its IP assignment DHCP (or UNASSIGNED) and nothing else. */
    static boolean dhcpDescribed(String description) {
        boolean dhcp = false;
        for (String line : description.split("\n")) {
            String trimmed = line.trim();
            if (!trimmed.startsWith("IP assignment:")) {
                continue;
            }
            String value = trimmed.substring("IP assignment:".length()).trim();
            if (!value.equals("DHCP") && !value.equals("UNASSIGNED")) {
                return false;
            }
            dhcp = true;
        }
        return dhcp;
    }

    private static WifiConfiguration byNetworkId(List<WifiConfiguration> configs, int networkId) {
        if (configs == null) {
            return null;
        }
        for (WifiConfiguration config : configs) {
            if (config != null && config.networkId == networkId) {
                return config;
            }
        }
        return null;
    }

    private int save(WifiNetworkSpec spec, char[] secret, ProxyInfo proxy) {
        if (wifi == null || !supports(spec.security())) {
            return -1;
        }
        WifiConfiguration config = new WifiConfiguration();
        if (proxy != null) {
            config.setHttpProxy(proxy);
        }
        config.SSID = quote(spec.ssid());
        config.hiddenSSID = spec.hidden();
        switch (spec.security()) {
            case NONE -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_OPEN);
                } else {
                    config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
                }
            }
            case WPA -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_PSK);
                } else {
                    config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
                }
                config.preSharedKey = WifiNetworkSpec.isRawPsk(spec.security(), secret)
                        ? new String(secret) : quote(new String(secret));
            }
            case SAE -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_SAE);
                } else {
                    return -1;
                }
                config.preSharedKey = quote(new String(secret));
            }
        }
        try {
            return wifi.addNetwork(config);
        } finally {
            config.preSharedKey = null;
        }
    }

    @Override
    public boolean remove(int networkId) {
        return wifi != null && wifi.removeNetwork(networkId);
    }

    @Override
    public boolean enable(int networkId, boolean connect) {
        // disableOthers=true is the platform's "connect to this network now"; on
        // Android 8 and later it does not keep the other networks disabled.
        return wifi != null && wifi.enableNetwork(networkId, connect);
    }

    @Override
    public boolean ownershipKnowable() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.S;
    }

    @Override
    public Map<Integer, String> ownNetworks() {
        if (wifi == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            // Before Android 12 no public API says which app created a network.
            return null;
        }
        // Only the networks this app created; a Device Owner needs no location access.
        return byId(wifi.getCallerConfiguredNetworks());
    }

    @Override
    public Map<Integer, String> savedNetworks() {
        if (wifi == null) {
            return null;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return ownNetworks();
        }
        // Android 10 and 11 return an empty list without location access (this app
        // does not ask for it), so an empty list or a refusal is not evidence that a
        // network is gone: both read as unreadable.
        List<WifiConfiguration> configs;
        try {
            configs = configuredNetworks();
        } catch (SecurityException refused) {
            return null;
        }
        return configs == null || configs.isEmpty() ? null : byId(configs);
    }

    @Override
    public Map<Integer, java.util.Set<WifiNetworkSpec.Security>> securitySets() {
        List<WifiConfiguration> configs = configsForSecurities();
        if (configs == null) {
            return null;
        }
        Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets = new HashMap<>();
        for (WifiConfiguration config : configs) {
            WifiNetworkSpec.Security security = securityOf(config);
            if (security != null) {
                sets.computeIfAbsent(config.networkId, id -> java.util.EnumSet.noneOf(WifiNetworkSpec.Security.class))
                        .add(security);
            }
        }
        return sets;
    }

    /** Names and security types from ONE read of the platform's list. */
    @Override
    public Map<Integer, WifiNetworkInstaller.Listed> listing() {
        if (wifi == null) {
            return null;
        }
        boolean legacy = Build.VERSION.SDK_INT < Build.VERSION_CODES.S;
        List<WifiConfiguration> configs;
        try {
            configs = legacy ? configuredNetworks() : wifi.getCallerConfiguredNetworks();
        } catch (SecurityException refused) {
            return null;
        }
        return listingOf(configs, legacy);
    }

    /**
     * Android 12 and later list exactly the networks this app created
     * ({@code getCallerConfiguredNetworks}); before that, {@code getConfiguredNetworks}
     * lists every app's networks as far as the caller's permissions allow, with no
     * guarantee that a readable answer is complete. See {@link WifiNetworkInstaller#presence}.
     */
    @Override
    public boolean listingComplete() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.S;
    }

    /**
     * One platform read as a listing. Null when the read is null, and on Android 8
     * to 11 ({@code legacy}) also when it is empty: Android 10 and 11 return an empty
     * list without location access, so there empty means unreadable. An id listed
     * under different names gets a null name; every security type listed for an id
     * is kept, and one this app cannot classify marks the entry unclassified.
     */
    static Map<Integer, WifiNetworkInstaller.Listed> listingOf(List<WifiConfiguration> configs, boolean legacy) {
        if (configs == null || (legacy && configs.isEmpty())) {
            return null;
        }
        Map<Integer, String> names = new HashMap<>();
        java.util.Set<Integer> conflicting = new java.util.HashSet<>();
        Map<Integer, java.util.Set<WifiNetworkSpec.Security>> sets = new HashMap<>();
        java.util.Set<Integer> unclassified = new java.util.HashSet<>();
        for (WifiConfiguration config : configs) {
            if (config == null) {
                return null;
            }
            int id = config.networkId;
            String name = unquote(config.SSID);
            String previous = names.putIfAbsent(id, name);
            if (previous != null && !previous.equals(name)) {
                conflicting.add(id);
            }
            WifiNetworkSpec.Security security = securityOf(config);
            java.util.Set<WifiNetworkSpec.Security> set = sets.computeIfAbsent(id,
                    key -> java.util.EnumSet.noneOf(WifiNetworkSpec.Security.class));
            if (security == null) {
                unclassified.add(id);
            } else {
                set.add(security);
            }
        }
        Map<Integer, WifiNetworkInstaller.Listed> out = new HashMap<>();
        for (Map.Entry<Integer, String> entry : names.entrySet()) {
            int id = entry.getKey();
            out.put(id, new WifiNetworkInstaller.Listed(conflicting.contains(id) ? null : entry.getValue(),
                    sets.get(id), unclassified.contains(id)));
        }
        return out;
    }

    private List<WifiConfiguration> configsForSecurities() {
        if (wifi == null) {
            return null;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return wifi.getCallerConfiguredNetworks();
        }
        try {
            List<WifiConfiguration> configs = configuredNetworks();
            return configs == null || configs.isEmpty() ? null : configs;
        } catch (SecurityException refused) {
            return null;
        }
    }

    @Override
    public Map<Integer, WifiNetworkSpec.Security> securities() {
        if (wifi == null) {
            return null;
        }
        List<WifiConfiguration> configs;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            configs = wifi.getCallerConfiguredNetworks();
        } else {
            try {
                configs = configuredNetworks();
            } catch (SecurityException refused) {
                return null;
            }
            if (configs == null || configs.isEmpty()) {
                return null;
            }
        }
        if (configs == null) {
            return null;
        }
        return uniqueSecurities(configs);
    }

    /**
     * One security type per network id, for the deletion path. An id the platform
     * lists with more than one type (or with a type this app cannot classify next to
     * a known one) is ambiguous and left out, whatever the order of the entries.
     */
    static Map<Integer, WifiNetworkSpec.Security> uniqueSecurities(List<WifiConfiguration> configs) {
        Map<Integer, WifiNetworkSpec.Security> securities = new HashMap<>();
        java.util.Set<Integer> unclassified = new java.util.HashSet<>();
        java.util.Set<Integer> ambiguous = new java.util.HashSet<>();
        for (WifiConfiguration config : configs) {
            WifiNetworkSpec.Security security = securityOf(config);
            int id = config.networkId;
            if (security == null) {
                unclassified.add(id);
                continue;
            }
            WifiNetworkSpec.Security previous = securities.put(id, security);
            if (previous != null && previous != security) {
                ambiguous.add(id);
            }
        }
        for (Integer id : unclassified) {
            if (securities.containsKey(id)) {
                ambiguous.add(id);
            }
        }
        securities.keySet().removeAll(ambiguous);
        return securities;
    }

    /** The one security type a configuration carries, or null when it carries none or several. */
    static WifiNetworkSpec.Security securityOf(WifiConfiguration config) {
        java.util.BitSet keys = config.allowedKeyManagement;
        if (keys == null) {
            return null;
        }
        // Android also uses KeyMgmt.NONE for WEP: a WEP configuration is not open.
        boolean none = keys.get(WifiConfiguration.KeyMgmt.NONE) && !looksLikeWep(config);
        boolean psk = keys.get(WifiConfiguration.KeyMgmt.WPA_PSK);
        boolean sae = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && keys.get(WifiConfiguration.KeyMgmt.SAE);
        int kinds = (none ? 1 : 0) + (psk ? 1 : 0) + (sae ? 1 : 0);
        if (kinds != 1) {
            return null;
        }
        return none ? WifiNetworkSpec.Security.NONE : psk ? WifiNetworkSpec.Security.WPA : WifiNetworkSpec.Security.SAE;
    }

    /** WEP: key management NONE together with WEP keys or the shared-key authentication algorithm. */
    private static boolean looksLikeWep(WifiConfiguration config) {
        if (config.wepKeys != null) {
            for (String key : config.wepKeys) {
                if (key != null && !key.isEmpty()) {
                    return true;
                }
            }
        }
        return config.allowedAuthAlgorithms != null
                && config.allowedAuthAlgorithms.get(WifiConfiguration.AuthAlgorithm.SHARED);
    }

    @android.annotation.SuppressLint("MissingPermission")
    private List<WifiConfiguration> configuredNetworks() {
        return wifi.getConfiguredNetworks();
    }

    private static Map<Integer, String> byId(List<WifiConfiguration> configs) {
        Map<Integer, String> networks = new HashMap<>();
        if (configs != null) {
            for (WifiConfiguration config : configs) {
                networks.put(config.networkId, unquote(config.SSID));
            }
        }
        return networks;
    }

    static String quote(String value) {
        return "\"" + value + "\"";
    }

    static String unquote(String ssid) {
        if (ssid != null && ssid.length() >= 2 && ssid.startsWith("\"") && ssid.endsWith("\"")) {
            return ssid.substring(1, ssid.length() - 1);
        }
        return ssid == null ? "" : ssid;
    }
}
