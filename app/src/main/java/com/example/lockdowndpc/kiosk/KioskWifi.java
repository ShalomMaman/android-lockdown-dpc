package com.example.lockdowndpc.kiosk;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.wifi.AndroidWifiGateway;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller;
import com.example.lockdowndpc.wifi.WifiNetworkSpec;
import com.example.lockdowndpc.wifi.WifiNetworkStore;
import com.example.lockdowndpc.wifi.WifiNetworks;
import com.example.lockdowndpc.wifi.WifiNetworks.Saved;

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
 * is {@link StoreAdder}, which saves it through the Wi-Fi store's Device Owner
 * gateway, the same path as {@code localPolicy.wifi.networks}. Tests replace
 * it with {@link #install}; the sheet does not change.
 *
 * <p>Why this works while {@code DISALLOW_CONFIG_WIFI} is held: the restriction
 * limits the user and ordinary apps. {@code WifiManager.addNetwork},
 * {@code enableNetwork} and {@code setWifiEnabled} are deprecated from API 29
 * for apps targeting Q and above, except for the Device Owner, the profile
 * owner and system apps, and the platform lets the Device Owner modify any
 * network configuration (API 26-36). No restriction is lifted and no
 * maintenance window is opened.
 *
 * <p>The passphrase lives only in the {@code char[]} handed to the Wi-Fi store's
 * platform. It is never stored, logged or audited here.
 */
public final class KioskWifi {

    /**
     * Whether a policy document or the QR code manages {@code network}'s SSID
     * (a tracked entry whose source is not {@link WifiNetworkStore.Source#DEVICE}).
     * The PIN-less open picker never saves over such a network: it is already
     * saved and joins on its own, and only an administrator may change its password.
     * Read under the caller's Wi-Fi store lock.
     */
    public static boolean managedByAdministrator(Context context, Network network) {
        if (network == null || network.ssid() == null) {
            return false;
        }
        WifiNetworkStore.Entry entry = WifiNetworks.tracked(WifiNetworkStore.read(context), network.ssid());
        return entry != null && entry.source() != WifiNetworkStore.Source.DEVICE;
    }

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
    /** The SSID is managed by the policy document or the QR code with another security type. */
    public static final String MANAGED_NETWORK = "wifi-managed-network";
    /** Saved, but the configuration it replaced (another security type) is still pending removal. */
    public static final String REPLACED_PENDING = "wifi-replaced-removal-pending";
    private static final int MAX_SSID_BYTES = 32;
    private static final Pattern HEX_PSK = Pattern.compile("^[0-9A-Fa-f]{64}$");

    private static volatile Adder adder = new StoreAdder();

    private KioskWifi() {}

    /** Installs the adder the sheet uses; {@code null} restores the platform one. */
    public static void install(Adder replacement) {
        adder = replacement == null ? new StoreAdder() : replacement;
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
     * What a scan read returned: the networks, and whether the platform let
     * this DPC read scan results at all. {@code permitted == false} means the
     * list is empty because results are withheld, not because nothing is near.
     */
    public record Scan(List<Visible> networks, boolean permitted) {
        static Scan withheld() {
            return new Scan(List.of(), false);
        }
    }

    /**
     * The networks the device sees now, one entry per SSID, strongest first.
     * Empty when the platform withholds scan results (no permission, or location
     * off on API 28-32); the sheet then still offers "add a network".
     */
    public static List<Visible> visible(Context context) {
        return scan(context, true).networks();
    }

    /**
     * Reads the platform's latest scan results, first asking for a new scan when
     * {@code startScan} is set. A new scan completes seconds later and announces
     * itself with {@link WifiManager#SCAN_RESULTS_AVAILABLE_ACTION}; the caller
     * reads again then with {@code startScan == false}, so a fresh device whose
     * cache is still empty does not show an empty list for good.
     */
    // getScanResults is annotated with fine location, which this DPC never declares.
    // From API 33 an app targeting 33+ that holds NEARBY_WIFI_DEVICES declared
    // neverForLocation may read scan results; ensureScanPermission returns false
    // before API 33 and unless that permission is granted.
    @android.annotation.SuppressLint("MissingPermission")
    public static Scan scan(Context context, boolean startScan) {
        WifiManager wifi = wifi(context);
        if (wifi == null || !ensureScanPermission(context)) {
            return Scan.withheld();
        }
        List<ScanResult> results;
        try {
            if (startScan) {
                @SuppressWarnings("deprecation")
                boolean ignored = wifi.startScan();
            }
            results = wifi.getScanResults();
        } catch (SecurityException withheld) {
            // The grant above was refused or revoked: no list, "add a network" still works.
            return Scan.withheld();
        } catch (RuntimeException unavailable) {
            return Scan.withheld();
        }
        return new Scan(rank(results), true);
    }

    private static List<Visible> rank(List<ScanResult> results) {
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

    /**
     * Whether the default network has working internet access now: internet
     * capability that the platform has validated. A Wi-Fi network that is joined
     * but leads nowhere counts as offline, so the offline button stays offered.
     */
    public static boolean online(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            return false;
        }
        try {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
            return capabilities != null
                    && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    /**
     * Whether the device is known to be offline now: connectivity was read and there
     * is no default network, or one without validated internet access. Fails closed
     * for the PIN-less offline button: when connectivity cannot be read (no service,
     * a refusal, or capabilities withheld for the active network) this is false, so
     * the button is not offered and does nothing.
     */
    public static boolean offline(Context context) {
        try {
            ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
            if (connectivity == null) {
                return false;
            }
            android.net.Network active = connectivity.getActiveNetwork();
            if (active == null) {
                return true;
            }
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(active);
            return OfflineWifi.offline(capabilities != null,
                    capabilities != null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    // ------------------------------------------------------------ reconnect

    /** Brings back the approved saved profiles. Replaced in tests with {@link #installReconnector}. */
    public interface Reconnector {
        /** {@code eligible} is asked immediately before each Wi-Fi action; once false, stop. */
        Outcome reconnect(Context context, java.util.function.BooleanSupplier eligible);
    }

    private static volatile Reconnector reconnector = new StoreReconnector();

    /** Installs the reconnector the offline sheet uses; {@code null} restores the platform one. */
    public static void installReconnector(Reconnector replacement) {
        reconnector = replacement == null ? new StoreReconnector() : replacement;
    }

    /**
     * The approved profiles stored on this device that the platform still holds
     * exactly as approved now ({@link OfflineWifi#verified}): same SSID, security
     * type and id, owned by this Device Owner (Android 12 and later) or with an id
     * recorded in the current boot (Android 8 to 11). Empty when anything is unreadable.
     */
    public static List<OfflineWifi.Approved> approved(Context context) {
        try {
            return OfflineWifi.verified(new AndroidWifiGateway(context), stored(context));
        } catch (RuntimeException unreadable) {
            return List.of();
        }
    }

    /** The approved profiles in the Wi-Fi store, not yet checked against the platform. */
    private static List<OfflineWifi.Approved> stored(Context context) {
        return OfflineWifi.approved(WifiNetworkStore.read(context),
                entry -> WifiNetworkStore.wasIdRecordedThisBoot(context, entry));
    }

    /**
     * Asks the platform to reconnect to the approved profiles, through the
     * installed {@link Reconnector}. Takes no network and no passphrase: it can
     * only enable configurations that are already saved, with their stored
     * credentials. Never adds, updates or removes a configuration.
     */
    public static Outcome reconnect(Context context, java.util.function.BooleanSupplier eligible) {
        try {
            return reconnector.reconnect(context, eligible);
        } catch (RuntimeException exception) {
            return Outcome.failed("wifi-reconnect:" + exception.getClass().getSimpleName());
        }
    }

    /**
     * The platform reconnector: as the Device Owner, turns the radio on and
     * enables the approved profiles through the Wi-Fi store's gateway
     * ({@link OfflineWifi#reconnect}). Everything happens under the Wi-Fi store's
     * lock, so the store cannot change between reading the approved profiles,
     * verifying them against the platform and enabling them; the caller
     * ({@link KioskAdminControls#reconnectOffline}) re-checks eligibility under the
     * same lock before calling.
     */
    static final class StoreReconnector implements Reconnector {
        @Override
        @SuppressWarnings("deprecation")
        public Outcome reconnect(Context context, java.util.function.BooleanSupplier eligible) {
            DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
                return Outcome.failed("not-device-owner");
            }
            synchronized (WifiNetworkStore.class) {
                AndroidWifiGateway gateway = new AndroidWifiGateway(context);
                List<OfflineWifi.Approved> approved = OfflineWifi.verified(gateway, stored(context));
                if (approved.isEmpty()) {
                    return Outcome.failed(OfflineWifi.NO_APPROVED_NETWORK);
                }
                WifiManager wifi = wifi(context);
                boolean enableRadio = wifi != null && !wifi.isWifiEnabled();
                if (!OfflineWifi.stillEligible(eligible)) {
                    return Outcome.failed(OfflineWifi.NOT_ELIGIBLE);
                }
                if (enableRadio && !wifi.setWifiEnabled(true)) {
                    return Outcome.failed("wifi-off");
                }
                // Eligibility and the profile are verified again by reconnect itself,
                // after the radio call and immediately before each enable.
                String code = OfflineWifi.reconnect(gateway, approved, wifi == null ? null : wifi::reconnect,
                        eligible);
                return new Outcome(OfflineWifi.RECONNECTING.equals(code), code);
            }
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

    /**
     * Turns the Wi-Fi radio on as the Device Owner, for the administrator sheet:
     * with the radio off there is nothing to scan and no network to join. True
     * when it is on afterwards (or was already).
     */
    @SuppressWarnings("deprecation")
    public static boolean enableWifi(Context context) {
        WifiManager wifi = wifi(context);
        if (wifi == null) {
            return false;
        }
        try {
            return wifi.isWifiEnabled() || wifi.setWifiEnabled(true);
        } catch (RuntimeException refused) {
            return false;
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

    /**
     * The runtime permission scan results need, or null before API 33: this DPC
     * declares no location permission, so the picker lists visible networks only
     * on Android 13 and later and offers "add a network" by name everywhere.
     */
    static String scanPermission() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                ? Manifest.permission.NEARBY_WIFI_DEVICES
                : null;
    }

    /**
     * Grants this DPC the scan permission ({@code NEARBY_WIFI_DEVICES}, declared
     * {@code neverForLocation}) as the Device Owner when it is missing; false
     * before API 33, where listing networks would need location access.
     */
    static boolean ensureScanPermission(Context context) {
        String permission = scanPermission();
        if (permission == null) {
            return false;
        }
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

    /** The Wi-Fi store's security type for the sheet's. */
    static WifiNetworkSpec.Security specSecurity(Security security) {
        return switch (security) {
            case OPEN -> WifiNetworkSpec.Security.NONE;
            case WPA3 -> WifiNetworkSpec.Security.SAE;
            default -> WifiNetworkSpec.Security.WPA;
        };
    }

    /**
     * Saves the network through the Wi-Fi store's Device Owner gateway
     * ({@link WifiNetworks#save}), exactly as a policy document's network is
     * saved: owned by this DPC (so hiding the setup wizard never deletes it),
     * enabled for auto-join, read back by SSID and recorded without its
     * passphrase. A network the sheet adds is recorded as
     * {@link WifiNetworkStore.Source#DEVICE}: outside the document's managed
     * {@code wifi.networks} set, so re-applying a document never removes it. A
     * network the document or the QR code already manages keeps that source.
     */
    static final class StoreAdder implements Adder {
        @Override
        @SuppressWarnings("deprecation")
        public Outcome add(Context context, Network network, String passphrase) {
            DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
                return Outcome.failed("not-device-owner");
            }
            WifiManager wifi = wifi(context);
            if (wifi != null && !wifi.isWifiEnabled() && !wifi.setWifiEnabled(true)) {
                return Outcome.failed("wifi-off");
            }
            WifiNetworkSpec spec;
            try {
                spec = new WifiNetworkSpec(network.ssid(), specSecurity(network.security()), network.hidden());
            } catch (IllegalArgumentException invalid) {
                return Outcome.failed(SSID_INVALID);
            }
            char[] secret = spec.security().needsPassphrase() ? passphrase.toCharArray() : null;
            AndroidWifiGateway gateway = new AndroidWifiGateway(context);
            try {
                Saved saved = saveFromSheet(context, gateway, spec, secret);
                if (saved == null) {
                    return Outcome.failed(MANAGED_NETWORK);
                }
                WifiNetworkInstaller.Result result = saved.result();
                if (result.state() == WifiNetworkInstaller.State.FAILED
                        || result.state() == WifiNetworkInstaller.State.MISSING) {
                    return Outcome.failed(result.code());
                }
                // Chosen by an administrator standing at the tablet: join it now, not
                // only when auto-join next decides to.
                if (result.networkId() >= 0) {
                    gateway.enable(result.networkId(), true);
                }
                // A replaced configuration that could not be removed yet stays recorded
                // and is retried on later passes; the code says so.
                return new Outcome(true, saved.replacedRemoved() ? result.code() : REPLACED_PENDING);
            } finally {
                WifiNetworkSpec.wipe(secret);
            }
        }
    }

    /**
     * The sheet's save under the store lock: a network the document or the QR code
     * manages keeps its source and security (null when the sheet asks for another
     * security), and one the sheet added before is replaced through
     * {@link WifiNetworks#saveReplacing}, which keeps the old configuration's id
     * pending removal until it is gone.
     */
    static Saved saveFromSheet(Context context, WifiNetworkInstaller.Saving gateway,
                               WifiNetworkSpec spec, char[] secret) {
        synchronized (WifiNetworkStore.class) {
            WifiNetworkStore.Entry existing = WifiNetworks.tracked(WifiNetworkStore.read(context), spec.ssid());
            WifiNetworkStore.Source source = WifiNetworkStore.Source.DEVICE;
            if (existing != null && existing.source() != WifiNetworkStore.Source.DEVICE) {
                // The document or the QR code manages this SSID: the sheet may
                // re-enter its password, never change what the document set.
                if (existing.security() != spec.security()) {
                    return null;
                }
                source = existing.source();
                spec = existing.spec();
            }
            return WifiNetworks.saveReplacing(context, gateway, existing, spec, secret, source);
        }
    }
}
