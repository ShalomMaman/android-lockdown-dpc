package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.pm.PackageManager;
import android.os.Build;

import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The light family filter: a profile for a personal phone, where every app keeps
 * working and adult content is filtered by DNS.
 *
 * <ul>
 *   <li><b>DNS.</b> Android's Private DNS (DNS over TLS) is pinned to a filtering
 *   resolver with {@link DevicePolicyManager#setGlobalPrivateDnsModeSpecifiedHost}
 *   (Android 10 and later). The default, CleanBrowsing's adult filter, blocks adult
 *   content and enforces SafeSearch, and leaves mixed sites open. CleanBrowsing's
 *   stricter family filter, or any DoT host, can be chosen instead.</li>
 *   <li><b>Chrome.</b> Chrome's own DNS-over-HTTPS would resolve around the system
 *   resolver, so its managed configuration gets {@code DnsOverHttpsMode=off}. Other
 *   keys an administrator set are kept.</li>
 *   <li><b>Anti-bypass floor.</b> While the filter is on, {@link #FLOOR} holds the
 *   controls that would let someone undo it: VPN and Private DNS settings, factory
 *   reset, Safe Boot, unknown sources, extra users and profiles, and date and time.
 *   The Play Store stays open, and browsers and social apps stay visible.</li>
 * </ul>
 *
 * <p>It does not depend on the home filter (Tailscale, PAC, the Mac). The two are
 * exclusive: while the home filter is on, it owns DNS and Chrome, and this profile
 * reports {@link Outcome#SUPERSEDED_BY_HOME_FILTER} and touches neither.
 *
 * <p>Known bypass: a browser with its own built-in DoH (Firefox and others) can
 * resolve around the system resolver. Hide those apps with the app selection.
 */
public final class FamilyFilter {
    /** CleanBrowsing adult filter: adult content and SafeSearch; mixed sites stay open. */
    public static final String ADULT_FILTER_HOST = "adult-filter-dns.cleanbrowsing.org";
    /** CleanBrowsing family filter: also blocks proxies, VPN sites and mixed content. */
    public static final String FAMILY_FILTER_HOST = "family-filter-dns.cleanbrowsing.org";
    public static final String DEFAULT_HOST = ADULT_FILTER_HOST;
    /** Android 10, where the device owner Private DNS API starts. */
    public static final int MIN_SDK = Build.VERSION_CODES.Q;
    public static final String CHROME = "com.android.chrome";
    public static final String CHROME_DOH_KEY = "DnsOverHttpsMode";
    public static final String CHROME_DOH_OFF = "off";

    /** Held on while the filter is on, whatever the stored choice. */
    public static final Set<SystemPolicyControl> FLOOR = Collections.unmodifiableSet(EnumSet.of(
            SystemPolicyControl.VPN_CONFIGURATION,
            SystemPolicyControl.PRIVATE_DNS,
            SystemPolicyControl.FACTORY_RESET,
            SystemPolicyControl.SAFE_BOOT,
            SystemPolicyControl.UNKNOWN_SOURCE_INSTALLS,
            SystemPolicyControl.USER_AND_PROFILE_CREATION,
            SystemPolicyControl.DATE_AND_TIME));

    private static final Pattern HOST = Pattern.compile(
            "([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}");

    private FamilyFilter() {}

    /** What the phone does when the Mac's resolver does not answer. */
    public enum OnMacDown {
        /** Private DNS switches to {@link Settings#host()} (CleanBrowsing by default) until the Mac answers. */
        FALLBACK,
        /** Nothing switches: without the Mac there is no DNS, so no internet. */
        CLOSED;

        public static OnMacDown parse(String raw) {
            if (raw == null || raw.isBlank()) return FALLBACK;
            return valueOf(raw.trim().toUpperCase(Locale.ROOT));
        }
    }

    /**
     * What the owner asked for. A disabled filter keeps its values so turning it back on is one switch.
     *
     * @param host      the public DNS-over-TLS filter: the whole filter when there is no Mac, the
     *                  fallback when there is one
     * @param macDns    the Mac's Tailscale IPv4 address (100.64.0.0/10), whose resolver the watchdog
     *                  checks; empty when the phone uses the public filter only
     * @param onMacDown what happens while the Mac's resolver does not answer
     */
    public record Settings(boolean enabled, String host, String macDns, OnMacDown onMacDown) {
        public static final Settings OFF = new Settings(false, DEFAULT_HOST);

        public Settings(boolean enabled, String host) {
            this(enabled, host, "", OnMacDown.FALLBACK);
        }

        public Settings {
            host = resolveHost(host == null || host.isBlank() ? DEFAULT_HOST : host);
            macDns = macDns == null ? "" : macDns.trim();
            if (!macDns.isEmpty() && !isTailnetAddress(macDns)) {
                throw new IllegalArgumentException("The Mac's DNS must be its Tailscale IPv4 address");
            }
            onMacDown = onMacDown == null ? OnMacDown.FALLBACK : onMacDown;
        }

        /** Whether the phone resolves through the Mac (and the public host is only the fallback). */
        public boolean throughMac() {
            return !macDns.isEmpty();
        }
    }

    /**
     * The home filter configuration that routes the phone's DNS to the Mac: Tailscale
     * as the always-on lockdown VPN, the tailnet's DNS settings forced on, no exit
     * node, no PAC proxy and no CA (the home filter's DNS-only mode).
     */
    public static HomeFilterPolicy.Config tailscaleRoute(String tailnet, String loginUrl, String organization,
                                                         String vpnSignerSha256) {
        return new HomeFilterPolicy.Config(HomeFilterPolicy.DEFAULT_VPN_PACKAGE, "",
                vpnSignerSha256 == null ? "" : vpnSignerSha256,
                new HomeFilterPolicy.Routing(tailnet, loginUrl, "", organization), null);
    }

    /** An IPv4 address in Tailscale's CGNAT range, 100.64.0.0/10. */
    public static boolean isTailnetAddress(String address) {
        String[] parts = address.split("[.]", -1);
        if (parts.length != 4) return false;
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            if (!parts[i].matches("[0-9]{1,3}")) return false;
            octets[i] = Integer.parseInt(parts[i]);
            if (octets[i] > 255) return false;
        }
        return octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127;
    }

    /**
     * {@code adult} and {@code family} name the two CleanBrowsing filters; anything
     * else must be a DNS-over-TLS hostname.
     *
     * @throws IllegalArgumentException for a value that is not a hostname
     */
    public static String resolveHost(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        switch (value) {
            case "adult":
                return ADULT_FILTER_HOST;
            case "family":
                return FAMILY_FILTER_HOST;
            default:
                if (value.length() > 253 || !HOST.matcher(value).matches()) {
                    throw new IllegalArgumentException("A family filter host must be a DNS-over-TLS hostname");
                }
                return value;
        }
    }

    /**
     * Parses the QR provisioning value: {@code adult}, {@code family}, a hostname,
     * or {@code off}.
     */
    public static Settings parseProvisioning(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (value.equals("off")) {
            return Settings.OFF;
        }
        return new Settings(true, value);
    }

    /** {@code base} raised by {@link #FLOOR} while the filter is on. */
    public static Map<SystemPolicyControl, Boolean> choicesFor(
            Map<SystemPolicyControl, Boolean> base, boolean filterOn) {
        if (!filterOn) {
            return base;
        }
        Map<SystemPolicyControl, Boolean> choices = new LinkedHashMap<>(base);
        for (SystemPolicyControl control : FLOOR) {
            choices.put(control, true);
        }
        return choices;
    }

    public enum Outcome {
        /** Off, and nothing of ours on the device. */
        NOT_CONFIGURED,
        /** Private DNS is pinned to the host, and Chrome's DoH is off. Both read back. */
        APPLIED,
        /** A filter this app applied was removed: Private DNS is back to automatic. */
        CLEARED,
        /**
         * DNS goes through the Mac: the home filter's DNS-only mode pins Tailscale and
         * the tailnet resolver (with the public fallback while the Mac is down). This
         * profile only turned Chrome's DoH off.
         */
        THROUGH_MAC,
        /** The full home filter (proxy) is on, and it owns DNS and Chrome. */
        SUPERSEDED_BY_HOME_FILTER,
        /** Below Android 10 there is no device owner Private DNS API. */
        UNSUPPORTED,
        /** A write was refused, or the read-back did not match. */
        FAILED
    }

    /**
     * @param fault           whether the pass must report unverified. True for FAILED,
     *                        and for UNSUPPORTED while the filter is asked to be on,
     *                        because then the device is not filtered.
     * @param appliedOnDevice whether a setting of ours may be on the device, so a
     *                        later disable restores it
     */
    public record Result(Outcome outcome, String detail, boolean fault, boolean appliedOnDevice) {}

    /** The platform seam. Modes are {@code DevicePolicyManager.PRIVATE_DNS_MODE_*}. */
    public interface Gateway {
        int privateDnsMode();

        String privateDnsHost();

        /** A {@code PRIVATE_DNS_SET_*} result code. */
        int setPrivateDnsHost(String host);

        /**
         * Durably records, before {@link #setPrivateDnsHost}, that this app pins
         * {@code host}. A network-off later clears only a recorded provider.
         */
        default boolean recordPin(String host) {
            return true;
        }

        /** A pass found {@code host} pinned without writing it: an earlier write was accepted. */
        default void pinAccepted(String host) {
        }

        /** A {@code PRIVATE_DNS_SET_*} result code. */
        int setPrivateDnsAutomatic();

        boolean chromeInstalled();

        Map<String, Object> chromeRestrictions();

        void setChromeRestrictions(Map<String, Object> restrictions);
    }

    /**
     * One reconciliation. It reads first and writes only what differs. Before the
     * first write, {@code recordAttempt} durably records that a setting of ours may be
     * on the device; if it cannot, nothing is written.
     */
    /** Which home filter is on, which decides who owns DNS. */
    public enum HomeFilterMode { OFF, FULL, DNS_ONLY }

    public static Result reconcile(int sdk, Settings settings, boolean previouslyApplied, boolean homeFilterOn,
                                   Gateway gateway, BooleanSupplier recordAttempt) {
        return reconcile(sdk, settings, previouslyApplied,
                homeFilterOn ? HomeFilterMode.FULL : HomeFilterMode.OFF, gateway, recordAttempt);
    }

    public static Result reconcile(int sdk, Settings settings, boolean previouslyApplied, HomeFilterMode homeFilter,
                                   Gateway gateway, BooleanSupplier recordAttempt) {
        return reconcile(sdk, settings, previouslyApplied, homeFilter, gateway, recordAttempt, false);
    }

    /**
     * @param networkOffPending while a network-off is owed, turning the filter off
     *                          leaves Private DNS to the ownership-aware release
     *                          ({@link #releaseOwnedPin}) and cleans up only Chrome
     */
    static Result reconcile(int sdk, Settings settings, boolean previouslyApplied, HomeFilterMode homeFilter,
                            Gateway gateway, BooleanSupplier recordAttempt, boolean networkOffPending) {
        Settings wanted = settings == null ? Settings.OFF : settings;
        if (homeFilter == HomeFilterMode.FULL) {
            return new Result(Outcome.SUPERSEDED_BY_HOME_FILTER, "home-filter", false, previouslyApplied);
        }
        if (homeFilter == HomeFilterMode.DNS_ONLY && wanted.enabled()) {
            try {
                return chromeOnly(previouslyApplied, gateway, recordAttempt);
            } catch (RuntimeException failure) {
                return new Result(Outcome.FAILED, failure.getClass().getSimpleName().toLowerCase(Locale.ROOT),
                        true, true);
            }
        }
        if (!wanted.enabled() && !previouslyApplied) {
            return new Result(Outcome.NOT_CONFIGURED, "", false, false);
        }
        if (sdk < MIN_SDK) {
            return new Result(Outcome.UNSUPPORTED, "sdk-" + sdk, wanted.enabled(), previouslyApplied);
        }
        try {
            return wanted.enabled()
                    ? apply(wanted.host(), previouslyApplied, gateway, recordAttempt)
                    : clear(gateway, networkOffPending);
        } catch (RuntimeException failure) {
            return new Result(Outcome.FAILED, failure.getClass().getSimpleName().toLowerCase(Locale.ROOT),
                    true, true);
        }
    }

    private static Result apply(String host, boolean previouslyApplied, Gateway gateway, BooleanSupplier recordAttempt) {
        boolean dnsMatches = dnsMatches(gateway, host);
        // Accepted only on a pass that finds the pin without writing it.
        if (dnsMatches) gateway.pinAccepted(host);
        boolean chromeMatches = !gateway.chromeInstalled() || chromeDohOff(gateway.chromeRestrictions());
        if (dnsMatches && chromeMatches) {
            return new Result(Outcome.APPLIED, host, false, true);
        }
        if (!recordAttempt.getAsBoolean()) {
            return new Result(Outcome.FAILED, "record-write-failed", true, previouslyApplied);
        }
        if (!dnsMatches) {
            if (!gateway.recordPin(host)) {
                return new Result(Outcome.FAILED, "record-write-failed", true, true);
            }
            int code = gateway.setPrivateDnsHost(host);
            if (code != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) {
                // For example PRIVATE_DNS_SET_ERROR_HOST_NOT_SERVING: the host does not answer DoT.
                return new Result(Outcome.FAILED, "dns-set-error-" + code, true, true);
            }
            if (!dnsMatches(gateway, host)) {
                return new Result(Outcome.FAILED, "dns-readback-mismatch", true, true);
            }
        }
        if (!chromeMatches) {
            Map<String, Object> merged = new LinkedHashMap<>(gateway.chromeRestrictions());
            merged.put(CHROME_DOH_KEY, CHROME_DOH_OFF);
            gateway.setChromeRestrictions(merged);
            if (!chromeDohOff(gateway.chromeRestrictions())) {
                return new Result(Outcome.FAILED, "chrome-doh-readback-mismatch", true, true);
            }
        }
        return new Result(Outcome.APPLIED, host, false, true);
    }

    /** The Mac owns DNS; only Chrome's own DoH is turned off. */
    private static Result chromeOnly(boolean previouslyApplied, Gateway gateway, BooleanSupplier recordAttempt) {
        if (!gateway.chromeInstalled() || chromeDohOff(gateway.chromeRestrictions())) {
            return new Result(Outcome.THROUGH_MAC, "", false, previouslyApplied || gateway.chromeInstalled());
        }
        if (!recordAttempt.getAsBoolean()) {
            return new Result(Outcome.FAILED, "record-write-failed", true, previouslyApplied);
        }
        Map<String, Object> merged = new LinkedHashMap<>(gateway.chromeRestrictions());
        merged.put(CHROME_DOH_KEY, CHROME_DOH_OFF);
        gateway.setChromeRestrictions(merged);
        return chromeDohOff(gateway.chromeRestrictions())
                ? new Result(Outcome.THROUGH_MAC, "", false, true)
                : new Result(Outcome.FAILED, "chrome-doh-readback-mismatch", true, true);
    }

    private static Result clear(Gateway gateway, boolean networkOffPending) {
        if (!networkOffPending && gateway.privateDnsMode() == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME) {
            int code = gateway.setPrivateDnsAutomatic();
            if (code != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR
                    || gateway.privateDnsMode() == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME) {
                return new Result(Outcome.FAILED, "dns-clear-failed", true, true);
            }
        }
        if (gateway.chromeInstalled() && gateway.chromeRestrictions().containsKey(CHROME_DOH_KEY)) {
            Map<String, Object> remaining = new LinkedHashMap<>(gateway.chromeRestrictions());
            remaining.remove(CHROME_DOH_KEY);
            gateway.setChromeRestrictions(remaining);
        }
        return new Result(Outcome.CLEARED, "", false, false);
    }

    /**
     * Marks a record started on a device whose pins may predate the record: until a
     * family filter pass finds a recorded pin in force without writing it, the
     * built-in providers still count as this app's. Not a hostname, and never owned
     * itself.
     */
    static final String LEGACY_PINS = "*built-in";

    /**
     * Whether {@code host} is a Private DNS provider this app pinned.
     *
     * @param recorded the providers recorded before each pin this app wrote, or
     *                 null on a device whose pins predate that record. Then, and
     *                 while the record holds {@link #LEGACY_PINS}, the two built-in
     *                 providers count as this app's as well.
     */
    static boolean ownsPin(Set<String> recorded, String host) {
        if (host == null || host.isBlank()) return false;
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        if (LEGACY_PINS.equals(normalized)) return false;
        if (recorded != null && recorded.contains(normalized)) return true;
        return (recorded == null || recorded.contains(LEGACY_PINS))
                && (ADULT_FILTER_HOST.equals(normalized) || FAMILY_FILTER_HOST.equals(normalized));
    }

    /** What a network-off found when it read Private DNS back. */
    enum Release {
        /** Nothing of this app's is stored, and nothing was written: the intended state, read back. */
        SETTLED,
        /** A pin of this app's was put back to automatic and read back in this pass. */
        WRITTEN,
        /** The mode is unknown, a write was refused, or the read-back did not match. */
        FAILED
    }

    /**
     * Network-off with the family filter off: Private DNS goes back to automatic when
     * the provider Android stores is one this app pinned, read back as automatic with
     * no stored provider. Another provider, and the off mode, are kept on purpose.
     */
    static Release releaseOwnedPin(Gateway gateway, Predicate<String> owned) {
        try {
            int mode = gateway.privateDnsMode();
            if (mode != DevicePolicyManager.PRIVATE_DNS_MODE_OFF
                    && mode != DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC
                    && mode != DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME) {
                return Release.FAILED;
            }
            if (mode == DevicePolicyManager.PRIVATE_DNS_MODE_OFF) return Release.SETTLED;
            String host = gateway.privateDnsHost();
            if (mode == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME && (host == null || host.isBlank())) {
                // Strict mode that names no provider is an incomplete read-back, not a kept provider.
                return Release.FAILED;
            }
            if (!owned.test(host)) return Release.SETTLED;
            if (gateway.setPrivateDnsAutomatic() != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) {
                return Release.FAILED;
            }
            String stored = gateway.privateDnsHost();
            return gateway.privateDnsMode() == DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC
                    && (stored == null || stored.isEmpty()) ? Release.WRITTEN : Release.FAILED;
        } catch (RuntimeException unreadable) {
            return Release.FAILED;
        }
    }

    /** Network-off with the family filter on again: settled only once its own pin reads back. */
    static Release takenOver(Gateway gateway, String host) {
        try {
            return dnsMatches(gateway, host) ? Release.SETTLED : Release.FAILED;
        } catch (RuntimeException unreadable) {
            return Release.FAILED;
        }
    }

    private static boolean dnsMatches(Gateway gateway, String host) {
        return gateway.privateDnsMode() == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
                && host.equalsIgnoreCase(String.valueOf(gateway.privateDnsHost()));
    }

    private static boolean chromeDohOff(Map<String, Object> restrictions) {
        return restrictions != null && CHROME_DOH_OFF.equals(restrictions.get(CHROME_DOH_KEY));
    }

    /** The real platform gateway. Its calls throw below Android 10, which {@link #reconcile} never reaches. */
    public static Gateway android(DevicePolicyManager dpm, ComponentName admin, PackageManager packages) {
        return android(dpm, admin, packages, host -> true, host -> { });
    }

    /**
     * The platform gateway, with {@code pinRecorder} run before every Private DNS
     * pin and {@code acceptance} after Android reads one back.
     */
    static Gateway android(DevicePolicyManager dpm, ComponentName admin, PackageManager packages,
                           Predicate<String> pinRecorder, Consumer<String> acceptance) {
        return new Gateway() {
            @Override
            public boolean recordPin(String host) {
                return pinRecorder.test(host);
            }

            @Override
            public void pinAccepted(String host) {
                acceptance.accept(host);
            }

            @Override
            public int privateDnsMode() {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) throw new UnsupportedOperationException();
                return dpm.getGlobalPrivateDnsMode(admin);
            }

            @Override
            public String privateDnsHost() {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) throw new UnsupportedOperationException();
                return dpm.getGlobalPrivateDnsHost(admin);
            }

            @Override
            public int setPrivateDnsHost(String host) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) throw new UnsupportedOperationException();
                return dpm.setGlobalPrivateDnsModeSpecifiedHost(admin, host);
            }

            @Override
            public int setPrivateDnsAutomatic() {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) throw new UnsupportedOperationException();
                return dpm.setGlobalPrivateDnsModeOpportunistic(admin);
            }

            @Override
            public boolean chromeInstalled() {
                try {
                    packages.getPackageInfo(CHROME, PackageManager.MATCH_UNINSTALLED_PACKAGES);
                    return true;
                } catch (PackageManager.NameNotFoundException absent) {
                    return false;
                }
            }

            @Override
            public Map<String, Object> chromeRestrictions() {
                android.os.Bundle bundle = dpm.getApplicationRestrictions(admin, CHROME);
                LinkedHashMap<String, Object> values = new LinkedHashMap<>();
                if (bundle != null) {
                    for (String key : bundle.keySet()) {
                        @SuppressWarnings("deprecation")
                        Object value = bundle.get(key);
                        values.put(key, value);
                    }
                }
                return values;
            }

            @Override
            public void setChromeRestrictions(Map<String, Object> restrictions) {
                android.os.Bundle bundle = new android.os.Bundle();
                for (Map.Entry<String, Object> entry : restrictions.entrySet()) {
                    Object value = entry.getValue();
                    if (value instanceof Boolean flag) {
                        bundle.putBoolean(entry.getKey(), flag);
                    } else if (value instanceof Integer number) {
                        bundle.putInt(entry.getKey(), number);
                    } else if (value instanceof Long number) {
                        bundle.putLong(entry.getKey(), number);
                    } else if (value instanceof String text) {
                        bundle.putString(entry.getKey(), text);
                    } else if (value instanceof String[] list) {
                        bundle.putStringArray(entry.getKey(), list);
                    } else if (value instanceof android.os.Bundle nested) {
                        bundle.putBundle(entry.getKey(), nested);
                    } else if (value instanceof android.os.Parcelable[] parcels) {
                        bundle.putParcelableArray(entry.getKey(), parcels);
                    }
                }
                dpm.setApplicationRestrictions(admin, CHROME, bundle);
            }
        };
    }
}
