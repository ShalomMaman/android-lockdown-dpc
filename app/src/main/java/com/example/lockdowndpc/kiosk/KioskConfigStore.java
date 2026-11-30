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
    private static final String KEY_HOME_REGISTERED = "kiosk_home_registered";
    private static final String KEY_FAULT_REASON = "kiosk_fault_reason";
    private static final String KEY_ESCAPE_SURFACES_HIDDEN = "kiosk_escape_surfaces_hidden";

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
                KioskSites.decodeValues(prefs.getString(KEY_EXTRA_ORIGINS, ""))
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
                .putString(KEY_STATE, state.name())
                .putString(KEY_FAULT_REASON, "");
        return DurablePreferences.commit(prefs, editor,
                KEY_MODE, KEY_TARGET_PACKAGE, KEY_SITE_URL, KEY_SITES, KEY_EXTRA_ORIGINS,
                KEY_STATE, KEY_FAULT_REASON);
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
                .remove(KEY_FAULT_REASON);
        return DurablePreferences.commit(prefs, editor,
                KEY_MODE, KEY_TARGET_PACKAGE, KEY_SITE_URL, KEY_SITES, KEY_EXTRA_ORIGINS,
                KEY_STATE, KEY_FAULT_REASON);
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

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
