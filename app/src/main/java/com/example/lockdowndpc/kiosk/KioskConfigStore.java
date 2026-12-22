package com.example.lockdowndpc.kiosk;

import android.content.Context;
import android.content.SharedPreferences;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * Persistent kiosk configuration and state.
 *
 * <p>Kept in its own preference file so a kiosk rollback never disturbs the
 * managed-filtering state in {@code lockdown_policy}. Writes use
 * {@code commit()} because reboot restoration reads this before the process is
 * guaranteed to survive, exactly like {@code AllowedAppsStore}.
 */
public final class KioskConfigStore {

    private static final String PREFS = "kiosk_policy";
    private static final String KEY_MODE = "kiosk_mode";
    private static final String KEY_STATE = "kiosk_state";
    private static final String KEY_TARGET_PACKAGE = "kiosk_target_package";
    private static final String KEY_SITE_URL = "kiosk_site_url";
    /** Multi-site tiles, encoded by {@link KioskSites#encodeSites}. Absent before 0.6. */
    private static final String KEY_SITES = "kiosk_sites";
    /** Multi-site extra allowed origins, encoded by {@link KioskSites#encodeValues}. */
    private static final String KEY_EXTRA_ORIGINS = "kiosk_extra_origins";
    /**
     * Multi-site app tiles as (label, package) pairs, encoded by
     * {@link KioskSites#encodeSites}. Absent in stores written before app tiles, which reads as none.
     */
    private static final String KEY_APPS = "kiosk_apps";
    /**
     * {@link KioskNavigation} of a site kiosk, by its wire value. Absent in stores
     * written before 0.7.6, and damaged values, read as "sites".
     */
    private static final String KEY_NAVIGATION = "kiosk_navigation";
    private static final String KEY_HOME_REGISTERED = "kiosk_home_registered";
    private static final String KEY_FAULT_REASON = "kiosk_fault_reason";
    private static final String KEY_ESCAPE_SURFACES_HIDDEN = "kiosk_escape_surfaces_hidden";
    // Presentation (0.6.1). Absent keys read back as KioskPresentation.DEFAULT.
    private static final String KEY_STATUS_BAR = "kiosk_status_bar";
    private static final String KEY_POWER_MENU = "kiosk_power_menu";
    private static final String KEY_SITE_HEADER = "kiosk_site_header";
    private static final String KEY_HOME_CORNER = "kiosk_home_button_corner";
    private static final String KEY_TITLE = "kiosk_title";
    private static final String KEY_REMEMBER_LAST_SITE = "kiosk_remember_last_site";
    /** Per-tile icon and colour, encoded by {@link KioskSites#encodeSites} as (icon, color) pairs. */
    private static final String KEY_TILES = "kiosk_tiles";
    /** Runtime, not policy: the multi-site tile last opened, or -1. */
    private static final String KEY_LAST_SITE = "kiosk_last_site";

    /** Translated tile labels, encoded by {@link KioskSites#encodeValues} as "index:language:label". */
    private static final String KEY_TILE_LABELS = "kiosk_tile_labels";
    /** "" to follow the device, else a {@link KioskPresentation#LOCALES} tag. */
    private static final String KEY_LOCALE = "kiosk_locale";
    /** {@link KioskPresentation.Controls}: "" for the default, else "true" / "false". */
    private static final String KEY_ADMIN_CONTROLS = "kiosk_admin_controls";
    /** "" leaves the device alone, "auto", or a level 0-255. */
    private static final String KEY_BRIGHTNESS = "kiosk_brightness";
    /** "" leaves the device alone, or a percent 0-100. */
    private static final String KEY_VOLUME = "kiosk_volume";
    /** {@link KioskPresentation.WifiAccess}: "" or "approved" for the default, or "open". */
    private static final String KEY_WIFI_ACCESS = "kiosk_wifi_access";
    /** Runtime, not policy: the brightness and volume last applied to the device. */
    private static final String KEY_CONTROLS_APPLIED = "kiosk_controls_applied";

    public static synchronized KioskPresentation readPresentation(Context context) {
        SharedPreferences prefs = prefs(context);
        java.util.List<KioskSite> pairs = KioskSites.decodeSites(prefs.getString(KEY_TILES, ""));
        java.util.List<java.util.Map<String, String>> labels = new java.util.ArrayList<>();
        for (int index = 0; index < pairs.size(); index++) {
            labels.add(new java.util.TreeMap<>());
        }
        for (String entry : KioskSites.decodeValues(prefs.getString(KEY_TILE_LABELS, ""))) {
            String[] parts = entry.split(":", 3);
            try {
                int index = Integer.parseInt(parts[0]);
                if (parts.length == 3 && index >= 0 && index < labels.size()) {
                    labels.get(index).put(parts[1], parts[2]);
                }
            } catch (NumberFormatException damaged) {
                // A damaged entry is dropped; the site's own label still shows.
            }
        }
        java.util.List<KioskPresentation.Tile> tiles = new java.util.ArrayList<>();
        for (int index = 0; index < pairs.size(); index++) {
            tiles.add(new KioskPresentation.Tile(pairs.get(index).label(), pairs.get(index).url(), labels.get(index)));
        }
        return new KioskPresentation(
                tristate(prefs.getString(KEY_STATUS_BAR, "")),
                tristate(prefs.getString(KEY_POWER_MENU, "")),
                KioskPresentation.SiteHeader.fromWire(prefs.getString(KEY_SITE_HEADER, "")),
                KioskPresentation.Corner.fromWire(prefs.getString(KEY_HOME_CORNER, "")),
                prefs.getString(KEY_TITLE, ""),
                prefs.getBoolean(KEY_REMEMBER_LAST_SITE, false),
                tiles,
                prefs.getString(KEY_LOCALE, ""),
                new KioskPresentation.Controls(
                        tristate(prefs.getString(KEY_ADMIN_CONTROLS, "")),
                        brightness(prefs.getString(KEY_BRIGHTNESS, "")),
                        level(prefs.getString(KEY_VOLUME, ""), KioskPresentation.Controls.MAX_VOLUME)),
                // A damaged or unknown value reads as the default: never open by accident.
                KioskPresentation.WifiAccess.fromWire(prefs.getString(KEY_WIFI_ACCESS, "")));
    }

    private static Integer brightness(String stored) {
        return "auto".equals(stored)
                ? Integer.valueOf(KioskPresentation.Controls.BRIGHTNESS_AUTO)
                : level(stored, KioskPresentation.Controls.MAX_BRIGHTNESS);
    }

    /** A stored level, or null when absent or damaged (the device is then left alone). */
    private static Integer level(String stored, int max) {
        try {
            int value = Integer.parseInt(stored);
            return value >= 0 && value <= max ? value : null;
        } catch (NumberFormatException absent) {
            return null;
        }
    }

    private static String encodeBrightness(Integer brightness) {
        return brightness == null ? ""
                : brightness == KioskPresentation.Controls.BRIGHTNESS_AUTO ? "auto" : brightness.toString();
    }

    private static Boolean tristate(String stored) {
        return "true".equals(stored) ? Boolean.TRUE : "false".equals(stored) ? Boolean.FALSE : null;
    }

    static synchronized boolean writePresentation(Context context, KioskPresentation presentation) {
        SharedPreferences prefs = prefs(context);
        java.util.List<KioskSite> pairs = new java.util.ArrayList<>();
        java.util.List<String> labels = new java.util.ArrayList<>();
        for (int index = 0; index < presentation.tiles().size(); index++) {
            KioskPresentation.Tile tile = presentation.tiles().get(index);
            pairs.add(new KioskSite(tile.icon(), tile.color()));
            for (java.util.Map.Entry<String, String> label : tile.labels().entrySet()) {
                labels.add(index + ":" + label.getKey() + ":" + label.getValue());
            }
        }
        SharedPreferences.Editor editor = prefs.edit()
                .putString(KEY_STATUS_BAR, presentation.statusBar() == null ? "" : presentation.statusBar().toString())
                .putString(KEY_POWER_MENU, presentation.powerMenu() == null ? "" : presentation.powerMenu().toString())
                .putString(KEY_SITE_HEADER, presentation.siteHeader().wire)
                .putString(KEY_HOME_CORNER, presentation.homeButtonCorner().wire)
                .putString(KEY_TITLE, presentation.title())
                .putBoolean(KEY_REMEMBER_LAST_SITE, presentation.rememberLastSite())
                .putString(KEY_TILES, KioskSites.encodeSites(pairs))
                .putString(KEY_TILE_LABELS, KioskSites.encodeValues(labels))
                .putString(KEY_LOCALE, presentation.locale())
                .putString(KEY_ADMIN_CONTROLS, presentation.controls().adminControls() == null
                        ? "" : presentation.controls().adminControls().toString())
                .putString(KEY_BRIGHTNESS, encodeBrightness(presentation.controls().brightness()))
                .putString(KEY_VOLUME, presentation.controls().volume() == null
                        ? "" : presentation.controls().volume().toString())
                .putString(KEY_WIFI_ACCESS, presentation.wifiAccess().wire);
        if (!presentation.rememberLastSite()) {
            editor.remove(KEY_LAST_SITE);
        }
        return DurablePreferences.commit(prefs, editor, KEY_STATUS_BAR, KEY_POWER_MENU, KEY_SITE_HEADER,
                KEY_HOME_CORNER, KEY_TITLE, KEY_REMEMBER_LAST_SITE, KEY_TILES, KEY_LAST_SITE,
                KEY_TILE_LABELS, KEY_LOCALE, KEY_ADMIN_CONTROLS, KEY_BRIGHTNESS, KEY_VOLUME, KEY_WIFI_ACCESS);
    }

    /** What {@link KioskDeviceControls} last applied, or "" when nothing is recorded. */
    public static String readAppliedControls(Context context) {
        return prefs(context).getString(KEY_CONTROLS_APPLIED, "");
    }

    /** Runtime bookkeeping of the device controls; no policy choice changes. */
    static void writeAppliedControls(Context context, String applied) {
        if (!applied.equals(readAppliedControls(context))) {
            prefs(context).edit().putString(KEY_CONTROLS_APPLIED, applied).apply();
        }
    }

    public static int readLastSite(Context context) {
        return prefs(context).getInt(KEY_LAST_SITE, -1);
    }

    /** Best effort; only kept while the presentation asks for it. */
    public static void writeLastSite(Context context, int index) {
        prefs(context).edit().putInt(KEY_LAST_SITE, index).apply();
    }

    /** A session clear must durably forget the previous student's tile. */
    public static boolean forgetLastSite(Context context) {
        return prefs(context).edit().remove(KEY_LAST_SITE).commit();
    }

    private KioskConfigStore() {}

    public record Settings(KioskState state, KioskConfig config, String faultReason) {}

    public static synchronized Settings read(Context context) {
        SharedPreferences prefs = prefs(context);
        KioskMode mode = KioskMode.fromStoredName(prefs.getString(KEY_MODE, null));
        KioskState state = KioskState.fromStoredName(prefs.getString(KEY_STATE, null));
        if (mode == KioskMode.OFF) {
            // A mode that failed to load must never present as a locked device.
            state = KioskState.OFF;
        }
        // A store written before multi-site existed has neither site key, which
        // decodes to empty lists: every older profile reads back exactly as it was.
        KioskConfig config = new KioskConfig(
                mode,
                prefs.getString(KEY_TARGET_PACKAGE, ""),
                prefs.getString(KEY_SITE_URL, ""),
                KioskSites.decodeSites(prefs.getString(KEY_SITES, "")),
                KioskSites.decodeValues(prefs.getString(KEY_EXTRA_ORIGINS, "")),
                decodeApps(prefs.getString(KEY_APPS, "")),
                KioskNavigation.fromStored(prefs.getString(KEY_NAVIGATION, ""))
        );
        return new Settings(state, config, prefs.getString(KEY_FAULT_REASON, ""));
    }

    public static KioskConfig readConfig(Context context) {
        return read(context).config();
    }

    public static KioskState readState(Context context) {
        return read(context).state();
    }

    public static boolean isActive(Context context) {
        return readState(context) == KioskState.ACTIVE;
    }

    /**
     * Whether kiosk containment must remain enforced.
     *
     * <p>A fault makes the configured target unusable; it never releases lock
     * task, HOME ownership, or hidden escape surfaces. Keeping this predicate in
     * one place prevents a new enforcement caller from treating FAULT as OFF.
     */
    public static boolean requiresContainment(Context context) {
        return isContainmentState(readState(context));
    }

    public static boolean isContainmentState(KioskState state) {
        return state == KioskState.ACTIVE || state == KioskState.FAULT;
    }

    static synchronized boolean writeConfig(Context context, KioskConfig config,
                                            String normalizedSiteUrl, KioskState state) {
        SharedPreferences prefs = prefs(context);
        SharedPreferences.Editor editor = prefs.edit()
                .putString(KEY_MODE, config.mode().name())
                .putString(KEY_TARGET_PACKAGE, config.targetPackage())
                .putString(KEY_SITE_URL, normalizedSiteUrl == null ? "" : normalizedSiteUrl)
                .putString(KEY_SITES, KioskSites.encodeSites(config.sites()))
                .putString(KEY_EXTRA_ORIGINS, KioskSites.encodeValues(config.extraOrigins()))
                .putString(KEY_APPS, encodeApps(config.apps()))
                .putString(KEY_NAVIGATION, config.navigation().wire)
                .putString(KEY_STATE, state.name())
                .putString(KEY_FAULT_REASON, "");
        return DurablePreferences.commit(prefs, editor,
                KEY_MODE, KEY_TARGET_PACKAGE, KEY_SITE_URL, KEY_SITES, KEY_EXTRA_ORIGINS, KEY_APPS,
                KEY_NAVIGATION, KEY_STATE, KEY_FAULT_REASON);
    }

    /** App tiles as (label, package) pairs in the site encoding. */
    static String encodeApps(java.util.List<KioskApp> apps) {
        java.util.List<KioskSite> pairs = new java.util.ArrayList<>();
        for (KioskApp app : apps) {
            pairs.add(new KioskSite(app.label(), app.packageName()));
        }
        return KioskSites.encodeSites(pairs);
    }

    /**
     * Decodes {@link #encodeApps}. A damaged value decodes to one tile with no
     * package, so the profile fails validation (FAULT) rather than silently
     * losing its app tiles and the HOME route they need.
     */
    static java.util.List<KioskApp> decodeApps(String stored) {
        if (stored == null || stored.isEmpty()) {
            return java.util.List.of();
        }
        java.util.List<KioskSite> pairs = KioskSites.decodeSites(stored);
        if (pairs.isEmpty()) {
            return java.util.List.of(new KioskApp("", ""));
        }
        java.util.List<KioskApp> apps = new java.util.ArrayList<>();
        for (KioskSite pair : pairs) {
            apps.add(new KioskApp(pair.label(), pair.url()));
        }
        return apps;
    }

    static synchronized boolean writeState(Context context, KioskState state, String faultReason) {
        SharedPreferences prefs = prefs(context);
        SharedPreferences.Editor editor = prefs.edit()
                .putString(KEY_STATE, state.name())
                .putString(KEY_FAULT_REASON, faultReason == null ? "" : faultReason);
        return DurablePreferences.commit(prefs, editor, KEY_STATE, KEY_FAULT_REASON);
    }

    static synchronized boolean clear(Context context) {
        SharedPreferences prefs = prefs(context);
        SharedPreferences.Editor editor = prefs.edit()
                .putString(KEY_MODE, KioskMode.OFF.name())
                .putString(KEY_STATE, KioskState.OFF.name())
                .remove(KEY_TARGET_PACKAGE)
                .remove(KEY_SITE_URL)
                .remove(KEY_SITES)
                .remove(KEY_EXTRA_ORIGINS)
                .remove(KEY_APPS)
                .remove(KEY_NAVIGATION)
                .remove(KEY_FAULT_REASON);
        return DurablePreferences.commit(prefs, editor,
                KEY_MODE, KEY_TARGET_PACKAGE, KEY_SITE_URL, KEY_SITES, KEY_EXTRA_ORIGINS, KEY_APPS,
                KEY_NAVIGATION, KEY_STATE, KEY_FAULT_REASON);
    }

    /**
     * Whether a kiosk HOME preference is currently installed. Tracked so exit can
     * revoke exactly what kiosk added instead of clearing every persistent
     * preferred activity unconditionally.
     */
    public static synchronized boolean isHomeRegistered(Context context) {
        return prefs(context).getBoolean(KEY_HOME_REGISTERED, false);
    }

    static synchronized boolean setHomeRegistered(Context context, boolean registered) {
        SharedPreferences prefs = prefs(context);
        return DurablePreferences.commit(prefs,
                prefs.edit().putBoolean(KEY_HOME_REGISTERED, registered), KEY_HOME_REGISTERED);
    }

    /**
     * Whether the last package-policy pass hid the kiosk escape surfaces.
     *
     * <p>The policy engine uses this to stay exactly as it was before 0.5 on
     * devices that never enabled kiosk, while still getting one reconciliation
     * pass that restores those packages after kiosk is switched off.
     */
    public static boolean wasEscapeSurfaceHidingApplied(Context context) {
        return prefs(context).getBoolean(KEY_ESCAPE_SURFACES_HIDDEN, false);
    }

    static synchronized boolean setEscapeSurfaceHidingApplied(Context context, boolean applied) {
        SharedPreferences prefs = prefs(context);
        return DurablePreferences.commit(prefs,
                prefs.edit().putBoolean(KEY_ESCAPE_SURFACES_HIDDEN, applied), KEY_ESCAPE_SURFACES_HIDDEN);
    }

    /**
     * Escape packages this kiosk suspended for its app tiles and still owns
     * ({@link KioskTileContainment}). Runtime state, not policy.
     */
    private static final String KEY_TILE_SUSPENDED = "kiosk_tile_suspended";
    /** Whether the last pass verified every tile containment suspension. */
    private static final String KEY_TILE_CONTAINED = "kiosk_tile_contained";

    public static synchronized java.util.Set<String> readTileSuspended(Context context) {
        return new java.util.LinkedHashSet<>(
                KioskSites.decodeValues(prefs(context).getString(KEY_TILE_SUSPENDED, "")));
    }

    /** Whether app tiles may open: the escape packages are verified suspended. */
    public static boolean isTileContainmentVerified(Context context) {
        return prefs(context).getBoolean(KEY_TILE_CONTAINED, false);
    }

    static synchronized boolean writeTileContainment(
            Context context, java.util.Set<String> owned, boolean verified) {
        SharedPreferences prefs = prefs(context);
        return DurablePreferences.commit(prefs, prefs.edit()
                        .putString(KEY_TILE_SUSPENDED, KioskSites.encodeValues(new java.util.ArrayList<>(owned)))
                        .putBoolean(KEY_TILE_CONTAINED, verified),
                KEY_TILE_SUSPENDED, KEY_TILE_CONTAINED);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
