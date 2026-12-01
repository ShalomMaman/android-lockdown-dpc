package com.example.lockdowndpc.kiosk;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The one seam through which the kiosk administrator sheet joins or adds a
 * Wi-Fi network.
 *
 * <p>The sheet never talks to {@link WifiManager} itself: it validates a
 * {@link Network} here and hands it to the installed {@link Adder}. Today that
 * is {@link PlatformAdder}, which adds the network as the Device Owner. A
 * managed network store ({@code localPolicy.wifi.networks}) can replace it with
 * {@link #install} and record the network as policy instead; the sheet does not
 * change.
 *
 * <p>Why this works while {@code DISALLOW_CONFIG_WIFI} is held: the restriction
 * limits the user and ordinary apps. {@code WifiManager.addNetwork},
 * {@code enableNetwork} and {@code setWifiEnabled} are deprecated from API 29
 * for apps targeting Q and above, except for the Device Owner, the profile
 * owner and system apps, and the platform lets the Device Owner modify any
 * network configuration (API 26-36). No restriction is lifted and no
 * maintenance window is opened.
 *
 * <p>The passphrase lives only in the {@link WifiConfiguration} handed to the
 * platform. It is never stored, logged or audited here.
 */
public final class KioskWifi {

    /** The security types the sheet offers. Enterprise (EAP) and WEP are not offered. */
    public enum Security { OPEN, WPA2, WPA3 }

    /** A network to join: an SSID of 1-32 UTF-8 bytes and its security type. */
    public record Network(String ssid, Security security, boolean hidden) {}

    /** A network the device can see now, strongest signal first. */
    public record Visible(String ssid, Security security, int level, boolean supported) {}

    /** What an add attempt did. {@code code} is a stable, value-free reason. */
    public record Outcome(boolean added, String code) {
        static Outcome ok() {
            return new Outcome(true, "added");
        }

        static Outcome failed(String code) {
            return new Outcome(false, code);
        }
    }

    /** Adds a validated network. Replaced by a managed network store with {@link #install}. */
    public interface Adder {
        Outcome add(Context context, Network network, String passphrase);
    }

    /** The problem code for an empty or over-long SSID. */
    public static final String SSID_INVALID = "wifi-ssid-invalid";
    private static final int MAX_SSID_BYTES = 32;
    private static final Pattern HEX_PSK = Pattern.compile("^[0-9A-Fa-f]{64}$");

    private static volatile Adder adder = new PlatformAdder();

    private KioskWifi() {}

    /** Installs the adder the sheet uses; {@code null} restores the platform one. */
    public static void install(Adder replacement) {
        adder = replacement == null ? new PlatformAdder() : replacement;
    }

    /**
     * Why {@code network} and {@code passphrase} cannot be added, as a stable
     * code, or {@code null} when they can. Never echoes either value.
     */
    public static String problem(Network network, String passphrase) {
        if (network == null || network.ssid() == null || network.security() == null) {
            return "wifi-network-missing";
        }
        int bytes = network.ssid().getBytes(StandardCharsets.UTF_8).length;
        if (network.ssid().isEmpty() || bytes > MAX_SSID_BYTES) {
            return SSID_INVALID;
        }
        String key = passphrase == null ? "" : passphrase;
        if (network.security() == Security.OPEN) {
            return key.isEmpty() ? null : "wifi-passphrase-unexpected";
        }
        boolean ascii = key.chars().allMatch(c -> c >= 0x20 && c <= 0x7E);
        if (network.security() == Security.WPA2 && HEX_PSK.matcher(key).matches()) {
            return null;
        }
        return ascii && key.length() >= 8 && key.length() <= 63 ? null : "wifi-passphrase-invalid";
    }

    /** Validates, then hands the network to the installed {@link Adder}. */
    public static Outcome add(Context context, Network network, String passphrase) {
        String problem = problem(network, passphrase);
        if (problem != null) {
            return Outcome.failed(problem);
        }
        try {
            return adder.add(context, network, network.security() == Security.OPEN ? "" : passphrase);
        } catch (RuntimeException exception) {
            return Outcome.failed("wifi-add:" + exception.getClass().getSimpleName());
        }
    }

    /** The security type a scan result advertises; null for what the sheet cannot add. */
    static Security securityOf(String capabilities) {
        String caps = capabilities == null ? "" : capabilities.toUpperCase(Locale.ROOT);
        if (caps.contains("EAP") || caps.contains("WEP") || caps.contains("OWE")) {
            return null;
        }
        if (caps.contains("SAE") && !caps.contains("PSK")) {
            return Security.WPA3;
        }
        if (caps.contains("PSK") || caps.contains("SAE")) {
            return Security.WPA2;
        }
        return Security.OPEN;
    }

    /**
     * The networks the device sees now, one entry per SSID, strongest first.
     * Empty when the platform withholds scan results (no permission, or location
     * off on API 28-32); the sheet then still offers "add a network".
     */
    public static List<Visible> visible(Context context) {
        WifiManager wifi = wifi(context);
        if (wifi == null || !ensureScanPermission(context)) {
            return List.of();
        }
        List<ScanResult> results;
        try {
            @SuppressWarnings("deprecation")
            boolean ignored = wifi.startScan();
            results = wifi.getScanResults();
        } catch (SecurityException withheld) {
            // The grant above was refused or revoked: no list, "add a network" still works.
            return List.of();
        } catch (RuntimeException unavailable) {
            return List.of();
        }
        Map<String, Visible> bySsid = new LinkedHashMap<>();
        for (ScanResult result : results == null ? List.<ScanResult>of() : results) {
            String ssid = ssidOf(result);
            if (ssid.isEmpty()) {
                continue;
            }
            Security security = securityOf(result.capabilities);
            Visible entry = new Visible(ssid, security == null ? Security.OPEN : security,
                    WifiManager.calculateSignalLevel(result.level, 5), security != null);
            Visible known = bySsid.get(ssid);
            if (known == null || known.level() < entry.level()) {
                bySsid.put(ssid, entry);
            }
        }
        List<Visible> sorted = new ArrayList<>(bySsid.values());
        sorted.sort(Comparator.comparingInt(Visible::level).reversed().thenComparing(Visible::ssid));
        return sorted.size() > 12 ? sorted.subList(0, 12) : sorted;
    }

    @SuppressWarnings("deprecation")
    private static String ssidOf(ScanResult result) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && result.getWifiSsid() != null) {
            String ssid = result.getWifiSsid().toString();
            return unquote(ssid);
        }
        return result.SSID == null ? "" : result.SSID;
    }

    private static String unquote(String ssid) {
        if (ssid == null || "<unknown ssid>".equals(ssid)) {
            return "";
        }
        return ssid.length() >= 2 && ssid.startsWith("\"") && ssid.endsWith("\"")
                ? ssid.substring(1, ssid.length() - 1) : ssid;
    }

    /** Whether the device is on Wi-Fi now, for the read-only status the student sees. */
    public static boolean onWifi(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            return false;
        }
        try {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
            return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    /** The SSID of the current Wi-Fi network for the administrator sheet, or "". */
    @SuppressWarnings("deprecation")
    public static String currentSsid(Context context) {
        WifiManager wifi = wifi(context);
        if (wifi == null || !onWifi(context) || !ensureScanPermission(context)) {
            return "";
        }
        try {
            WifiInfo info = wifi.getConnectionInfo();
            return info == null ? "" : unquote(info.getSSID());
        } catch (RuntimeException withheld) {
            return "";
        }
    }

    public static boolean wifiEnabled(Context context) {
        WifiManager wifi = wifi(context);
        try {
            return wifi != null && wifi.isWifiEnabled();
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    private static WifiManager wifi(Context context) {
        return context.getApplicationContext().getSystemService(WifiManager.class);
    }

    /** The runtime permission scan results need on this release. */
    static String scanPermission() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                ? Manifest.permission.NEARBY_WIFI_DEVICES
                : Manifest.permission.ACCESS_FINE_LOCATION;
    }

    /**
     * Grants this DPC the scan permission as the Device Owner when it is missing.
     * API 33+ uses {@code NEARBY_WIFI_DEVICES} declared {@code neverForLocation};
     * API 26-32 needs fine location, which Android 12 and later may refuse to a
     * Device Owner that was provisioned with the sensor opt-out.
     */
    static boolean ensureScanPermission(Context context) {
        String permission = scanPermission();
        if (context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) {
            return true;
        }
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            return false;
        }
        try {
            ComponentName admin = LockdownAdminReceiver.componentName(context);
            return dpm.setPermissionGrantState(admin, context.getPackageName(), permission,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
                    && context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
        } catch (RuntimeException refused) {
            return false;
        }
    }

    /** Adds and joins the network as the Device Owner through {@link WifiManager}. */
    static final class PlatformAdder implements Adder {
        @Override
        @SuppressWarnings("deprecation")
        public Outcome add(Context context, Network network, String passphrase) {
            WifiManager wifi = wifi(context);
            if (wifi == null) {
                return Outcome.failed("wifi-unavailable");
            }
            DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
                return Outcome.failed("not-device-owner");
            }
            if (!wifi.isWifiEnabled() && !wifi.setWifiEnabled(true)) {
                return Outcome.failed("wifi-off");
            }
            int id = wifi.addNetwork(configuration(network, passphrase));
            if (id < 0) {
                return Outcome.failed("wifi-add-refused");
            }
            if (!wifi.enableNetwork(id, true)) {
                return Outcome.failed("wifi-enable-refused");
            }
            wifi.reconnect();
            return Outcome.ok();
        }

        @SuppressWarnings("deprecation")
        static WifiConfiguration configuration(Network network, String passphrase) {
            WifiConfiguration config = new WifiConfiguration();
            config.SSID = "\"" + network.ssid() + "\"";
            config.hiddenSSID = network.hidden();
            boolean hex = HEX_PSK.matcher(passphrase).matches();
            switch (network.security()) {
                case OPEN -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_OPEN);
                    } else {
                        config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
                    }
                }
                case WPA3 -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_SAE);
                    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.SAE);
                    } else {
                        // WPA3 needs API 29; an older device joins a transition network over WPA2.
                        config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
                    }
                    config.preSharedKey = "\"" + passphrase + "\"";
                }
                default -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        config.setSecurityParams(WifiConfiguration.SECURITY_TYPE_PSK);
                    } else {
                        config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
                    }
                    config.preSharedKey = hex ? passphrase : "\"" + passphrase + "\"";
                }
            }
            return config;
        }
    }
}
