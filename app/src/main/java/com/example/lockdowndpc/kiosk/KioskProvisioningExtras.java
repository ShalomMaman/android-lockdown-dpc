package com.example.lockdowndpc.kiosk;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Reads the initial kiosk profile a provisioning QR code carries in
 * {@code android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE}.
 *
 * <p>Pure and free of Android APIs so the whole grammar is unit tested. It only
 * decides the <em>shape</em>; whether the profile is usable on this device is
 * still {@link KioskConfigValidator}'s decision, exactly as for a profile an
 * administrator saves in the console.
 *
 * <p>Keys (all values are strings; {@code dg.kiosk.enter} may also be a boolean):
 * <pre>
 * dg.kiosk.v               "1"                                   required
 * dg.kiosk.mode            SINGLE_SITE | MULTI_SITE | SINGLE_APP required
 * dg.kiosk.url             the site                              SINGLE_SITE only
 * dg.kiosk.site.N.label    tile label, N = 1..{@value KioskSites#MAX_SITES}   MULTI_SITE only
 * dg.kiosk.site.N.url      tile address                          MULTI_SITE only
 * dg.kiosk.origins         extra allowed origins, comma separated MULTI_SITE only, optional
 * dg.kiosk.app.N.package   app tile package, N = 1..{@value KioskSites#MAX_APPS}    MULTI_SITE only, optional
 * dg.kiosk.app.N.label     app tile label                        MULTI_SITE only, optional
 * dg.kiosk.app             package name                          SINGLE_APP only
 * dg.kiosk.enter           "true" (default) locks at once, "false" only arms
 * </pre>
 *
 * <p>Anything else under {@code dg.kiosk.} is refused rather than ignored: a
 * misspelt key on a printed QR code must stop enrolment on the first tablet, not
 * produce a class of tablets with a silently different kiosk. The grammar has no
 * key for an administrator PIN or any other credential, by design.
 */
public final class KioskProvisioningExtras {

    public static final String PREFIX = "dg.kiosk.";
    public static final String KEY_VERSION = PREFIX + "v";
    public static final String KEY_MODE = PREFIX + "mode";
    public static final String KEY_URL = PREFIX + "url";
    public static final String KEY_APP = PREFIX + "app";
    public static final String KEY_ORIGINS = PREFIX + "origins";
    public static final String KEY_ENTER = PREFIX + "enter";
    static final String SITE_PREFIX = PREFIX + "site.";
    static final String APP_PREFIX = PREFIX + "app.";
    static final String VERSION = "1";
    /** Matches the provisioning tool's per-value ceiling. */
    static final int MAX_VALUE_LENGTH = 512;

    /** Read access to the admin-extras bundle, so tests need no Android types. */
    public interface Source {
        Set<String> keys();

        Object get(String key);
    }

    public enum Status {
        /** The QR code carries no kiosk profile. Provisioning continues unchanged. */
        ABSENT,
        /** A well-formed profile, still to be validated against the device. */
        PRESENT,
        /** A malformed profile. Provisioning must stop with {@link Parsed#error()}. */
        INVALID
    }

    /**
     * @param config the profile when {@link Status#PRESENT}, otherwise {@code null}
     * @param enter  whether the device should lock into the kiosk immediately
     * @param error  a short diagnostic code when {@link Status#INVALID}, otherwise {@code ""}
     */
    public record Parsed(Status status, KioskConfig config, boolean enter, String error) {
        static Parsed absent() {
            return new Parsed(Status.ABSENT, null, false, "");
        }

        static Parsed invalid(String error) {
            return new Parsed(Status.INVALID, null, false, error);
        }
    }

    private KioskProvisioningExtras() {}

    public static Parsed parse(Source source) {
        if (source == null) {
            return Parsed.absent();
        }
        Set<String> keys = new TreeSet<>();
        for (String key : source.keys()) {
            if (key != null && key.startsWith(PREFIX)) {
                keys.add(key);
            }
        }
        if (keys.isEmpty()) {
            return Parsed.absent();
        }
        if (!VERSION.equals(text(source, KEY_VERSION))) {
            return Parsed.invalid("unsupported-version");
        }
        String modeName = text(source, KEY_MODE);
        if (modeName == null) {
            return Parsed.invalid("missing-mode");
        }
        KioskMode mode;
        try {
            mode = KioskMode.valueOf(modeName.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException unknown) {
            return Parsed.invalid("unknown-mode");
        }

        Set<String> allowed = new TreeSet<>(Set.of(KEY_VERSION, KEY_MODE, KEY_ENTER));
        KioskConfig config;
        switch (mode) {
            case SINGLE_SITE -> {
                allowed.add(KEY_URL);
                String url = text(source, KEY_URL);
                if (isBlank(url)) {
                    return Parsed.invalid("missing-url");
                }
                config = KioskConfig.singleSite(url);
            }
            case SINGLE_APP -> {
                allowed.add(KEY_APP);
                String app = text(source, KEY_APP);
                if (isBlank(app)) {
                    return Parsed.invalid("missing-app");
                }
                config = KioskConfig.singleApp(app);
            }
            case MULTI_SITE -> {
                allowed.add(KEY_ORIGINS);
                List<KioskSite> sites = new ArrayList<>();
                for (int index = 1; ; index++) {
                    String labelKey = SITE_PREFIX + index + ".label";
                    String urlKey = SITE_PREFIX + index + ".url";
                    boolean hasLabel = keys.contains(labelKey);
                    boolean hasUrl = keys.contains(urlKey);
                    if (!hasLabel && !hasUrl) {
                        break;
                    }
                    if (index > KioskSites.MAX_SITES) {
                        return Parsed.invalid("too-many-sites");
                    }
                    String label = text(source, labelKey);
                    String url = text(source, urlKey);
                    if (isBlank(label) || isBlank(url)) {
                        return Parsed.invalid("incomplete-site");
                    }
                    allowed.add(labelKey);
                    allowed.add(urlKey);
                    sites.add(new KioskSite(label, url));
                }
                if (sites.isEmpty()) {
                    return Parsed.invalid("missing-sites");
                }
                List<String> origins = new ArrayList<>();
                String originList = text(source, KEY_ORIGINS);
                if (keys.contains(KEY_ORIGINS) && originList == null) {
                    return Parsed.invalid("malformed-value");
                }
                if (originList != null) {
                    for (String origin : originList.split(",", -1)) {
                        if (isBlank(origin)) {
                            return Parsed.invalid("empty-origin");
                        }
                        origins.add(origin.trim());
                    }
                }
                List<KioskApp> apps = new ArrayList<>();
                for (int index = 1; ; index++) {
                    String packageKey = APP_PREFIX + index + ".package";
                    String labelKey = APP_PREFIX + index + ".label";
                    boolean hasPackage = keys.contains(packageKey);
                    boolean hasLabel = keys.contains(labelKey);
                    if (!hasPackage && !hasLabel) {
                        break;
                    }
                    if (index > KioskSites.MAX_APPS) {
                        return Parsed.invalid("too-many-apps");
                    }
                    String packageName = text(source, packageKey);
                    if (isBlank(packageName)) {
                        return Parsed.invalid("incomplete-app");
                    }
                    String label = hasLabel ? text(source, labelKey) : "";
                    if (label == null) {
                        return Parsed.invalid("malformed-value");
                    }
                    allowed.add(packageKey);
                    allowed.add(labelKey);
                    apps.add(new KioskApp(label, packageName));
                }
                config = KioskConfig.multiSite(sites, origins, apps);
            }
            default -> {
                return Parsed.invalid("unknown-mode");
            }
        }

        for (String key : keys) {
            if (!allowed.contains(key)) {
                return Parsed.invalid("unexpected-key");
            }
        }
        for (String key : keys) {
            if (!KEY_ENTER.equals(key) && text(source, key) == null) {
                return Parsed.invalid("malformed-value");
            }
        }

        Boolean enter = flag(source.get(KEY_ENTER), keys.contains(KEY_ENTER));
        if (enter == null) {
            return Parsed.invalid("malformed-enter");
        }
        return new Parsed(Status.PRESENT, config, enter, "");
    }

    /** A string value within the length ceiling, or {@code null}. */
    private static String text(Source source, String key) {
        Object value = source.get(key);
        if (!(value instanceof String string) || string.length() > MAX_VALUE_LENGTH) {
            return null;
        }
        return string;
    }

    private static Boolean flag(Object value, boolean present) {
        if (!present) {
            return Boolean.TRUE;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof String string) {
            if ("true".equals(string)) return Boolean.TRUE;
            if ("false".equals(string)) return Boolean.FALSE;
        }
        return null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
