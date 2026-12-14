package com.example.lockdowndpc.kiosk;

/**
 * Where the kiosk WebView of a site kiosk may navigate ({@code kiosk.navigation}).
 *
 * <p>{@link #SITES}, the default, confines every main-frame navigation to the
 * configured sites and extra allowed origins. {@link #OPEN} lets it reach any
 * {@code https://} address, for sites that load pages from origins nobody can
 * list in advance. Containment then comes from lock task alone: the student
 * still cannot leave the kiosk app, every non-HTTPS scheme is still refused, and
 * downloads, file access and external intents stay blocked.
 *
 * <p>Only {@link KioskMode#SINGLE_SITE} and {@link KioskMode#MULTI_SITE} carry
 * it; every other profile reads as {@link #SITES}.
 */
public enum KioskNavigation {
    SITES("sites"),
    OPEN("open");

    /** The value in a policy document and in the kiosk store. */
    public final String wire;

    KioskNavigation(String wire) {
        this.wire = wire;
    }

    /** The navigation named {@code value}, or null when it names none. */
    public static KioskNavigation fromWire(String value) {
        for (KioskNavigation navigation : values()) {
            if (navigation.wire.equals(value)) {
                return navigation;
            }
        }
        return null;
    }

    /** A stored value; absent or damaged reads as {@link #SITES}, never as open. */
    public static KioskNavigation fromStored(String stored) {
        KioskNavigation navigation = fromWire(stored);
        return navigation == null ? SITES : navigation;
    }

    public boolean open() {
        return this == OPEN;
    }
}
