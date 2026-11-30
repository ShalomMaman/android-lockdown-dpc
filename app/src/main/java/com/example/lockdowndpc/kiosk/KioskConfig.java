package com.example.lockdowndpc.kiosk;

import java.util.ArrayList;
import java.util.List;

/**
 * Administrator-authored kiosk configuration.
 *
 * <p>Storage-shaped and free of Android APIs. Whether a configuration is
 * <em>usable</em> is decided by {@link KioskConfigValidator}, never by this
 * record, so a stored value that has become stale (target uninstalled, site
 * policy tightened) is caught on every apply rather than trusted.
 *
 * @param sites        the tiles of a {@link KioskMode#MULTI_SITE} kiosk, in order;
 *                     empty for every other mode
 * @param extraOrigins extra allowed origins of a multi-site kiosk, as entered or
 *                     stored; empty for every other mode
 */
public record KioskConfig(
        KioskMode mode,
        String targetPackage,
        String siteUrl,
        List<KioskSite> sites,
        List<String> extraOrigins
) {

    public static final KioskConfig OFF = new KioskConfig(KioskMode.OFF, "", "");

    public KioskConfig {
        mode = mode == null ? KioskMode.OFF : mode;
        targetPackage = targetPackage == null ? "" : targetPackage.trim();
        siteUrl = siteUrl == null ? "" : siteUrl.trim();
        sites = withoutNulls(sites);
        extraOrigins = withoutNulls(extraOrigins);
    }

    /** The pre-0.6 shape: every profile except multi-site. */
    public KioskConfig(KioskMode mode, String targetPackage, String siteUrl) {
        this(mode, targetPackage, siteUrl, List.of(), List.of());
    }

    public static KioskConfig singleApp(String targetPackage) {
        return new KioskConfig(KioskMode.SINGLE_APP, targetPackage, "");
    }

    public static KioskConfig singleSite(String siteUrl) {
        return new KioskConfig(KioskMode.SINGLE_SITE, "", siteUrl);
    }

    public static KioskConfig multiSite(List<KioskSite> sites, List<String> extraOrigins) {
        return new KioskConfig(KioskMode.MULTI_SITE, "", "", sites, extraOrigins);
    }

    public boolean requiresAppTarget() {
        return mode == KioskMode.SINGLE_APP;
    }

    public boolean requiresSite() {
        return mode == KioskMode.SINGLE_SITE;
    }

    public boolean requiresSites() {
        return mode == KioskMode.MULTI_SITE;
    }

    private static <T> List<T> withoutNulls(List<T> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        List<T> copy = new ArrayList<>();
        for (T value : values) {
            if (value != null) {
                copy.add(value);
            }
        }
        return List.copyOf(copy);
    }
}
