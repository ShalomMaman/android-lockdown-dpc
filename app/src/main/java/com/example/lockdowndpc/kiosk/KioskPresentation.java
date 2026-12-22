package com.example.lockdowndpc.kiosk;

import android.app.admin.DevicePolicyManager;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * How a kiosk looks and what the student may reach besides the sites: the
 * status bar, the power menu, the site header, the launcher title, per-tile
 * icons and colours, and whether the last open site comes back after a reboot.
 *
 * <p>Kept apart from {@link KioskConfig}, which decides containment. Nothing in
 * here can widen what the device may navigate to: an icon URL is only fetched
 * from an origin the kiosk already allows, and the lock-task features it can
 * turn on are limited to {@link DevicePolicyManager#LOCK_TASK_FEATURE_SYSTEM_INFO}
 * (read-only clock, battery and Wi-Fi) and
 * {@link DevicePolicyManager#LOCK_TASK_FEATURE_GLOBAL_ACTIONS} (the power menu).
 * Notifications, Overview and the keyguard stay off.
 *
 * @param statusBar        null for the mode default (on for site kiosks)
 * @param powerMenu        null for the mode default (on for site kiosks)
 * @param tiles            per-site extras, by site index; may be shorter than the sites
 * @param locale           "" to follow the device, or one of {@link #LOCALES}
 * @param controls         the PIN-guarded administrator sheet and the device
 *                         settings the kiosk keeps (brightness, media volume)
 * @param wifiAccess       who may change Wi-Fi from inside the kiosk; null for
 *                         {@link WifiAccess#APPROVED}
 */
public record KioskPresentation(
        Boolean statusBar,
        Boolean powerMenu,
        SiteHeader siteHeader,
        Corner homeButtonCorner,
        String title,
        boolean rememberLastSite,
        List<Tile> tiles,
        String locale,
        Controls controls,
        WifiAccess wifiAccess
) {
    /**
     * Languages the kiosk screens ship in. Arabic and Russian are not listed:
     * the build refuses a partial translation of the console, so they arrive
     * with a full one (the policy keys, the label maps and the RTL switch are
     * already language-agnostic).
     */
    public static final List<String> LOCALES = List.of("he", "en");

    public static final KioskPresentation DEFAULT =
            new KioskPresentation(null, null, SiteHeader.AUTO_HIDE, Corner.BOTTOM_END, "", false, List.of(), "",
                    Controls.DEFAULT);

    public static final int MAX_TITLE_LENGTH = KioskSites.MAX_LABEL_LENGTH;
    public static final int MAX_ICON_LENGTH = 2048;
    private static final Pattern COLOR = Pattern.compile("^#[0-9A-Fa-f]{6}$");

    public KioskPresentation {
        siteHeader = siteHeader == null ? SiteHeader.AUTO_HIDE : siteHeader;
        homeButtonCorner = homeButtonCorner == null ? Corner.BOTTOM_END : homeButtonCorner;
        title = title == null ? "" : title.trim();
        tiles = tiles == null ? List.of() : List.copyOf(tiles);
        locale = locale == null ? "" : locale.trim();
        controls = controls == null ? Controls.DEFAULT : controls;
        // Absent and "approved" are one value, so an export re-imports unchanged.
        wifiAccess = wifiAccess == null ? WifiAccess.APPROVED : wifiAccess;
    }

    /** With the default Wi-Fi access ({@link WifiAccess#APPROVED}). */
    public KioskPresentation(Boolean statusBar, Boolean powerMenu, SiteHeader siteHeader, Corner homeButtonCorner,
                             String title, boolean rememberLastSite, List<Tile> tiles, String locale,
                             Controls controls) {
        this(statusBar, powerMenu, siteHeader, homeButtonCorner, title, rememberLastSite, tiles, locale, controls,
                null);
    }

    /** With the default controls. */
    public KioskPresentation(Boolean statusBar, Boolean powerMenu, SiteHeader siteHeader, Corner homeButtonCorner,
                             String title, boolean rememberLastSite, List<Tile> tiles, String locale) {
        this(statusBar, powerMenu, siteHeader, homeButtonCorner, title, rememberLastSite, tiles, locale,
                Controls.DEFAULT);
    }

    /** Without a locale override. */
    public KioskPresentation(Boolean statusBar, Boolean powerMenu, SiteHeader siteHeader, Corner homeButtonCorner,
                             String title, boolean rememberLastSite, List<Tile> tiles) {
        this(statusBar, powerMenu, siteHeader, homeButtonCorner, title, rememberLastSite, tiles, "");
    }

    /** This presentation with {@code next} as its controls. */
    public KioskPresentation withControls(Controls next) {
        return new KioskPresentation(statusBar, powerMenu, siteHeader, homeButtonCorner, title, rememberLastSite,
                tiles, locale, next, wifiAccess);
    }

    /** This presentation with {@code next} as its Wi-Fi access. */
    public KioskPresentation withWifiAccess(WifiAccess next) {
        return new KioskPresentation(statusBar, powerMenu, siteHeader, homeButtonCorner, title, rememberLastSite,
                tiles, locale, controls, next);
    }

    /** Whether anyone at the kiosk may join any Wi-Fi network without a PIN ({@code kiosk.wifiAccess: "open"}). */
    public boolean openWifi() {
        return wifiAccess == WifiAccess.OPEN;
    }

    /**
     * Who may change Wi-Fi from inside the kiosk ({@code kiosk.wifiAccess}).
     *
     * <p>{@link #APPROVED}, the default: only the administrator sheet behind the
     * local PIN adds a network; without a PIN a remotely managed kiosk with no
     * network may only re-enable the profiles a policy or the QR code approved.
     *
     * <p>{@link #OPEN}: anyone at the kiosk may join any network, with a name and
     * password typed on the device, through the Device Owner. Lock task, the site
     * allowlist and {@code DISALLOW_CONFIG_WIFI} stay as they are; the Settings app
     * is never opened. Unlike the sheet's other fields, a signed fleet policy may
     * set this one.
     */
    public enum WifiAccess {
        APPROVED("approved"), OPEN("open");

        public final String wire;

        WifiAccess(String wire) {
            this.wire = wire;
        }

        /** The value for {@code wire}, or null when absent or unknown. */
        public static WifiAccess fromWire(String value) {
            for (WifiAccess access : values()) {
                if (access.wire.equals(value)) {
                    return access;
                }
            }
            return null;
        }
    }

    /**
     * The kiosk administrator sheet and the device settings a kiosk keeps.
     *
     * <p>None of these widens containment: the sheet opens only after the
     * administrator PIN, never leaves lock task and never opens a maintenance
     * window; brightness and volume are display and sound levels.
     *
     * @param adminControls null for the default (on): the small settings icon next
     *                      to the clock, which asks for the administrator PIN
     * @param brightness    null leaves the device setting alone; 0–255 a fixed
     *                      level; {@link #BRIGHTNESS_AUTO} adaptive brightness
     * @param volume        null leaves it alone; 0–100, percent of the media stream
     */
    public record Controls(Boolean adminControls, Integer brightness, Integer volume) {
        public static final int BRIGHTNESS_AUTO = -1;
        public static final int MAX_BRIGHTNESS = 255;
        public static final int MAX_VOLUME = 100;
        public static final Controls DEFAULT = new Controls(null, null, null);

        public boolean adminControlsEnabled() {
            return adminControls == null || adminControls;
        }

        public Controls withBrightness(Integer value) {
            return new Controls(adminControls, value, volume);
        }

        public Controls withVolume(Integer value) {
            return new Controls(adminControls, brightness, value);
        }

        /** Stable problem codes; empty when valid. */
        public List<String> problems() {
            List<String> errors = new ArrayList<>();
            if (brightness != null && (brightness < BRIGHTNESS_AUTO || brightness > MAX_BRIGHTNESS)) {
                errors.add("controls:brightness-invalid");
            }
            if (volume != null && (volume < 0 || volume > MAX_VOLUME)) {
                errors.add("controls:volume-invalid");
            }
            return errors;
        }
    }

    /**
     * The label of site {@code index} for {@code language}: its translation when
     * one is configured, else the site's own label.
     */
    public String label(int index, KioskSite site, String language) {
        String translated = tile(index).labels().get(language);
        return translated == null || translated.isEmpty() ? site.label() : translated;
    }

    /** How the site view shows its "all sites" bar. */
    public enum SiteHeader {
        COMPACT("compact"), AUTO_HIDE("autoHide"), HIDDEN("hidden");

        public final String wire;

        SiteHeader(String wire) {
            this.wire = wire;
        }

        public static SiteHeader fromWire(String value) {
            for (SiteHeader header : values()) {
                if (header.wire.equals(value)) {
                    return header;
                }
            }
            return null;
        }
    }

    /** Where the floating home button sits in {@link SiteHeader#HIDDEN} mode. */
    public enum Corner {
        TOP_START("topStart"), TOP_END("topEnd"), BOTTOM_START("bottomStart"), BOTTOM_END("bottomEnd");

        public final String wire;

        Corner(String wire) {
            this.wire = wire;
        }

        public static Corner fromWire(String value) {
            for (Corner corner : values()) {
                if (corner.wire.equals(value)) {
                    return corner;
                }
            }
            return null;
        }
    }

    /**
     * Per-site extras.
     *
     * @param icon  "" (site favicon, else a letter), an https URL on an allowed
     *              origin, or a short glyph such as an emoji
     * @param color "" or {@code #RRGGBB}
     */
    public record Tile(String icon, String color, java.util.Map<String, String> labels) {
        public static final Tile NONE = new Tile("", "");

        public Tile {
            icon = icon == null ? "" : icon.trim();
            color = color == null ? "" : color.trim().toUpperCase(Locale.ROOT);
            java.util.TreeMap<String, String> sorted = new java.util.TreeMap<>();
            if (labels != null) {
                labels.forEach((language, text) -> sorted.put(language, text == null ? "" : text.trim()));
            }
            labels = java.util.Collections.unmodifiableMap(sorted);
        }

        public Tile(String icon, String color) {
            this(icon, color, java.util.Map.of());
        }

        public boolean iconIsUrl() {
            return icon.regionMatches(true, 0, "https://", 0, 8);
        }
    }

    public Tile tile(int index) {
        return index >= 0 && index < tiles.size() ? tiles.get(index) : Tile.NONE;
    }

    private static boolean siteMode(KioskMode mode) {
        return mode == KioskMode.SINGLE_SITE || mode == KioskMode.MULTI_SITE;
    }

    public boolean statusBarEnabled(KioskMode mode) {
        return statusBar == null ? siteMode(mode) : statusBar;
    }

    public boolean powerMenuEnabled(KioskMode mode) {
        return powerMenu == null ? siteMode(mode) : powerMenu;
    }

    /**
     * The lock-task feature set for a contained device.
     *
     * @param allowHome what {@link KioskRecoveryPolicy#allowHomeKey} decided
     */
    public int lockTaskFeatures(KioskMode mode, boolean allowHome) {
        int features = DevicePolicyManager.LOCK_TASK_FEATURE_NONE;
        if (allowHome) {
            features |= DevicePolicyManager.LOCK_TASK_FEATURE_HOME;
        }
        if (statusBarEnabled(mode)) {
            features |= DevicePolicyManager.LOCK_TASK_FEATURE_SYSTEM_INFO;
        }
        if (powerMenuEnabled(mode)) {
            features |= DevicePolicyManager.LOCK_TASK_FEATURE_GLOBAL_ACTIONS;
        }
        return features;
    }

    /**
     * The problems with this presentation for {@code siteCount} tiles, as
     * stable codes; empty when valid. Icon URLs must be on {@code allowed}.
     */
    public List<String> validate(int siteCount, List<KioskOrigin> allowed) {
        List<String> errors = new ArrayList<>(controls.problems());
        if (!title.isEmpty()) {
            String titleError = KioskSites.labelProblem(title);
            if (titleError != null) {
                errors.add(titleError.replace("sites:label", "presentation:title"));
            }
        }
        if (!locale.isEmpty() && !LOCALES.contains(locale)) {
            errors.add("presentation:locale-unsupported");
        }
        if (homeButtonCorner == Corner.TOP_START) {
            // The administrator corner lives there; a button on top of it would
            // turn ordinary taps into admin-gesture taps.
            errors.add("presentation:home-button-on-admin-corner");
        }
        if (tiles.size() > Math.max(siteCount, 0)) {
            errors.add("presentation:too-many-tiles");
        }
        for (Tile tile : tiles) {
            if (!tile.color().isEmpty() && !COLOR.matcher(tile.color()).matches()) {
                addOnce(errors, "presentation:color-invalid");
            }
            for (java.util.Map.Entry<String, String> label : tile.labels().entrySet()) {
                if (!LOCALES.contains(label.getKey())) {
                    addOnce(errors, "presentation:label-locale-unsupported");
                } else if (KioskSites.labelProblem(label.getValue()) != null
                        || label.getValue().codePointCount(0, label.getValue().length())
                            > KioskSites.MAX_LABEL_LENGTH) {
                    addOnce(errors, "presentation:label-invalid");
                }
            }
            if (tile.icon().isEmpty()) {
                continue;
            }
            if (tile.iconIsUrl()) {
                KioskUrl.Result url = KioskUrl.normalize(tile.icon());
                if (!url.ok() || tile.icon().length() > MAX_ICON_LENGTH) {
                    addOnce(errors, "presentation:icon-invalid");
                } else if (allowed == null || !allowed.contains(url.value().origin())) {
                    // Fetching an icon is a network request; it never leaves the
                    // origins the kiosk already allows.
                    addOnce(errors, "presentation:icon-origin-not-allowed");
                }
            } else if (tile.icon().codePointCount(0, tile.icon().length()) > 8
                    || KioskSites.labelProblem(tile.icon()) != null) {
                addOnce(errors, "presentation:icon-invalid");
            }
        }
        return errors;
    }

    private static void addOnce(List<String> errors, String code) {
        if (!errors.contains(code)) {
            errors.add(code);
        }
    }
}
