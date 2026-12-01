package com.example.lockdowndpc.policy;

import android.content.Context;

/**
 * The owner's setup switches. Today one: {@code setup.deferHides}.
 *
 * <p><b>deferHides</b> (default {@code true}): while Android reports setup
 * incomplete ({@code user_setup_complete} is not 1), a policy pass hides nothing:
 * not the built-in catalogue (the Play Store, the Google app, browsers), not the
 * kiosk escape surfaces, not the LIGHT selection, not the social apps and not the
 * catch-all link handlers. The setup wizard still runs and still calls those apps;
 * hiding them under it is what stopped "Android Setup" and deleted the Wi-Fi
 * network it had saved. The hides apply in the first pass after setup completes
 * ({@link SetupCompleteJobService}). Turning the switch off hides during setup as
 * before, except the setup wizard itself, which is always left alone until setup
 * completes ({@link LockdownPackages#leftAloneDuringSetup}).
 */
public final class SetupPolicyStore {
    private static final String PREFS = "setup_policy";
    private static final String KEY_DEFER_HIDES = "defer_hides";
    public static final boolean DEFAULT_DEFER_HIDES = true;

    private SetupPolicyStore() {}

    public static boolean readDeferHides(Context context) {
        return prefs(context).getBoolean(KEY_DEFER_HIDES, DEFAULT_DEFER_HIDES);
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setSetupDeferHides} and the QR seed. */
    static boolean setDefersHides(Context context, boolean defer) {
        return prefs(context).edit().putBoolean(KEY_DEFER_HIDES, defer).commit();
    }

    private static android.content.SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
