package com.example.lockdowndpc.kiosk;

/**
 * One installed-app tile of a multi-site kiosk, shown after the site tiles.
 *
 * <p>Storage-shaped and free of Android APIs, like {@link KioskSite}. The label
 * is optional: an empty label shows the application's own (sanitized) name.
 * Whether the package is acceptable is decided by {@link KioskSites#normalize}
 * (shape) and {@link KioskConfigValidator} (what the device reports), never here.
 */
public record KioskApp(String label, String packageName) {

    public KioskApp {
        label = label == null ? "" : label.trim();
        packageName = packageName == null ? "" : packageName.trim();
    }
}
