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
 * @param apps         installed-app tiles of a multi-site kiosk, shown after the
 *                     site tiles and allowlisted for lock task while the kiosk is
 *                     active; ignored by every other mode
 * @param navigation   where the kiosk WebView may navigate; always
 *                     {@link KioskNavigation#SITES} outside the site modes
 */
public record KioskConfig(
        KioskMode mode,
        String targetPackage,
        String siteUrl,
        List<KioskSite> sites,
        List<String> extraOrigins,
        List<KioskApp> apps,
        KioskNavigation navigation
) {

    public static final KioskConfig OFF = new KioskConfig(KioskMode.OFF, "", "");

    public KioskConfig {
        mode = mode == null ? KioskMode.OFF : mode;
        targetPackage = targetPackage == null ? "" : targetPackage.trim();
        siteUrl = siteUrl == null ? "" : siteUrl.trim();
        sites = withoutNulls(sites);
        extraOrigins = withoutNulls(extraOrigins);
        apps = withoutNulls(apps);
        // Only a WebView kiosk navigates; every other profile is "sites" so that
        // equality, the store and the export never carry a meaningless value.
        navigation = navigation == null || !(mode == KioskMode.SINGLE_SITE || mode == KioskMode.MULTI_SITE)
                ? KioskNavigation.SITES : navigation;
    }

    /** The 0.7.5 shape: sites-only navigation. */
    public KioskConfig(
            KioskMode mode,
            String targetPackage,
            String siteUrl,
            List<KioskSite> sites,
            List<String> extraOrigins,
            List<KioskApp> apps
    ) {
        this(mode, targetPackage, siteUrl, sites, extraOrigins, apps, KioskNavigation.SITES);
    }

    /** This profile with {@code next} as its navigation. */
    public KioskConfig withNavigation(KioskNavigation next) {
        return new KioskConfig(mode, targetPackage, siteUrl, sites, extraOrigins, apps, next);
    }

    /** The 0.6.0 shape: a multi-site kiosk without app tiles. */
    public KioskConfig(
            KioskMode mode,
            String targetPackage,
            String siteUrl,
            List<KioskSite> sites,
            List<String> extraOrigins
    ) {
        this(mode, targetPackage, siteUrl, sites, extraOrigins, List.of());
    }

    /** The pre-0.6 shape: every profile except multi-site. */
    public KioskConfig(KioskMode mode, String targetPackage, String siteUrl) {
        this(mode, targetPackage, siteUrl, List.of(), List.of(), List.of());
    }

    public static KioskConfig singleApp(String targetPackage) {
        return new KioskConfig(KioskMode.SINGLE_APP, targetPackage, "");
    }

    public static KioskConfig singleSite(String siteUrl) {
        return new KioskConfig(KioskMode.SINGLE_SITE, "", siteUrl);
    }

    public static KioskConfig multiSite(List<KioskSite> sites, List<String> extraOrigins) {
        return multiSite(sites, extraOrigins, List.of());
    }

    public static KioskConfig multiSite(
            List<KioskSite> sites,
            List<String> extraOrigins,
            List<KioskApp> apps
    ) {
        return new KioskConfig(KioskMode.MULTI_SITE, "", "", sites, extraOrigins, apps);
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

    /**
     * The packages this profile asks lock task to permit next to Device Guard:
     * the single-app target, or the app tiles of a multi-site kiosk, each once.
     * Not checked against the device here; the controller drops a refused one.
     */
    public List<String> pinnedPackages() {
        List<String> packages = new ArrayList<>();
        if (mode == KioskMode.SINGLE_APP) {
            if (!targetPackage.isEmpty()) {
                packages.add(targetPackage);
            }
        } else if (mode == KioskMode.MULTI_SITE) {
            for (KioskApp app : apps) {
                if (!app.packageName().isEmpty() && !packages.contains(app.packageName())) {
                    packages.add(app.packageName());
                }
            }
        }
        return List.copyOf(packages);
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
