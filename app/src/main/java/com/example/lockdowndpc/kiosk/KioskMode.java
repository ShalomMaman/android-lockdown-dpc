package com.example.lockdowndpc.kiosk;

/**
 * The explicit operating profiles of Maakeh.
 *
 * <p>{@link #OFF} keeps the historic managed app filtering behaviour untouched.
 * Kiosk is opt-in: an upgrade never selects {@link #SINGLE_APP},
 * {@link #SINGLE_SITE} or {@link #MULTI_SITE} on its own.
 */
public enum KioskMode {
    /** Managed app filtering only. No lock task, no HOME takeover. */
    OFF,
    /** Lock task pinned to exactly one administrator-selected application. */
    SINGLE_APP,
    /** Lock task pinned to the in-app WebView host on exactly one HTTPS origin. */
    SINGLE_SITE,
    /**
     * Lock task pinned to the in-app WebView host, behind a launcher of one to
     * {@link KioskSites#MAX_SITES} administrator-chosen HTTPS sites. Navigation is
     * confined to the union of those sites' origins and any extra allowed origins.
     */
    MULTI_SITE;

    public static KioskMode fromStoredName(String stored) {
        if (stored == null) {
            return OFF;
        }
        try {
            return valueOf(stored);
        } catch (IllegalArgumentException ignored) {
            // Unknown or corrupted preference values fail closed to managed filtering.
            return OFF;
        }
    }
}
