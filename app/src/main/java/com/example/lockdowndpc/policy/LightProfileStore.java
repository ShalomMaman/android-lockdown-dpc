package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The LIGHT protection profile, for a personal phone.
 *
 * <p>Under LIGHT, a policy pass hides no application: not the built-in browser,
 * store and social catalogues, and not unselected apps. The Play Store stays open.
 * What it enforces is the family filter (DNS through the Mac over Tailscale, or a
 * public family resolver), Chrome's DoH off, and the anti-bypass floor
 * ({@link FamilyFilter#FLOOR}). Other system controls apply only where an
 * administrator chose them explicitly. An administrator may still hide named apps
 * with the app selection in {@code BLOCK_SELECTED} mode, for example a browser
 * with its own DoH. An active kiosk keeps its containment.
 *
 * <p>This relaxes Maakeh's core guarantee, so it is set only by the owner: the QR
 * provisioning extra {@value #PROVISIONING_EXTRA}{@code =light}, or a policy
 * document applied with the administrator PIN ({@link AuthorizedPolicyWriter#setLightProfile}).
 */
public final class LightProfileStore {
    public static final String PROVISIONING_EXTRA = "dg.profile";
    public static final String LIGHT = "light";
    public static final String STANDARD = "standard";

    private static final String PREFS = "light_profile";
    private static final String KEY_ENABLED = "enabled";

    private LightProfileStore() {}

    public static synchronized boolean isEnabled(Context context) {
        return prefs(context).getBoolean(KEY_ENABLED, false);
    }

    /** Package-private: callers go through {@link AuthorizedPolicyWriter} or provisioning. */
    static synchronized boolean write(Context context, boolean light) {
        SharedPreferences preferences = prefs(context);
        boolean committed = DurablePreferences.commit(preferences,
                preferences.edit().putBoolean(KEY_ENABLED, light), KEY_ENABLED);
        if (committed) {
            AuditLog.append(context, AuditEvent.LIGHT_PROFILE_CHANGED, context.getString(
                    light ? R.string.audit_light_profile_on : R.string.audit_light_profile_off));
        }
        return committed;
    }

    /** Stores a committed fleet policy's profile; an unchanged value is neither written nor audited. */
    static synchronized boolean projectRemote(Context context, boolean light) {
        return isEnabled(context) == light || write(context, light);
    }

    /** Records {@code dg.profile} from a local provisioning payload. Anything but "light" or "standard" is ignored. */
    public static void recordFromProvisioning(Context context, Intent intent) {
        PersistableBundle extras = intent == null ? null : IntentCompat.getParcelableExtra(intent,
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, PersistableBundle.class);
        recordProvisioningValue(context, extras == null ? null : extras.getString(PROVISIONING_EXTRA));
    }

    static void recordProvisioningValue(Context context, String raw) {
        if (LIGHT.equals(raw)) {
            // Only with the family filter on: the receiver records the filter first.
            if (FamilyFilterStore.isEnabled(context)) {
                write(context, true);
            } else {
                AuditLog.append(context, AuditEvent.LIGHT_PROFILE_CHANGED,
                        context.getString(R.string.audit_light_profile_refused));
            }
        } else if (STANDARD.equals(raw)) {
            write(context, false);
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
