package com.example.lockdowndpc.kiosk;

/**
 * One tile of a multi-site kiosk: the label a student sees and the HTTPS
 * address the tile opens.
 *
 * <p>Storage-shaped and free of Android APIs, like {@link KioskConfig}. Whether
 * a site is usable is decided by {@link KioskSites#normalize}, never here.
 */
public record KioskSite(String label, String url) {

    public KioskSite {
        label = label == null ? "" : label.trim();
        url = url == null ? "" : url.trim();
    }
}
