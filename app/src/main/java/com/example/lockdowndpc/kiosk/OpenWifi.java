package com.example.lockdowndpc.kiosk;

/**
 * The rules of the PIN-less Wi-Fi picker that {@code kiosk.wifiAccess: "open"}
 * turns on, free of Android types so they can be tested on their own.
 *
 * <p>With open Wi-Fi access anyone at the kiosk may join any network: a visible
 * one, or one added by name with open, WPA2 or WPA3 personal security and a
 * password typed on the device. The school accepted this because the kiosk still
 * limits browsing to its allowlisted sites. What does not change: the save goes
 * through the Device Owner ({@link KioskWifi#add}), lock task stays on,
 * {@code DISALLOW_CONFIG_WIFI} stays on and the Settings app is never opened.
 *
 * <p>It does not depend on the management mode (a remotely managed kiosk and one
 * under its local PIN both offer it), on {@code kiosk.adminControls} (a fleet
 * policy cannot set that local field) or on whether the device is online.
 */
public final class OpenWifi {

    /** Open access was withdrawn, or the kiosk no longer holds the device, before the save; nothing was done. */
    public static final String NOT_OFFERED = "open-wifi-not-offered";

    /** At most this many PIN-less adds a day are written to the security log; the rest only count. */
    public static final int DAILY_LOG_CAP = 10;

    private OpenWifi() {}

    /**
     * Whether the PIN-less Wi-Fi entry is offered: the presentation asks for open
     * access, the kiosk is configured to hold the device, and lock task is active now.
     */
    public static boolean offered(KioskPresentation.WifiAccess access, boolean contained, boolean lockTask) {
        return access == KioskPresentation.WifiAccess.OPEN && contained && lockTask;
    }

    /**
     * The value-free outcome a PIN-less attempt leaves in the PIN-less counter: the
     * result code and the security type. Never the network name or the password.
     */
    public static String counterOutcome(String code, KioskWifi.Security security) {
        return (code == null ? "" : code) + ":" + (security == null ? "" : security.name());
    }
}
