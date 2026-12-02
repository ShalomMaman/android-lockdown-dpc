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
 *
 * <p>The deferral is bounded. It starts at the first pass that defers, which on a
 * fresh device is the provisioning pass, and ends {@link #SETUP_DEFERRAL_CAP_MILLIS}
 * later whether or not Android ever reports setup complete; after that every pass
 * hides as if setup were complete (the setup wizard itself is still left alone).
 * While it holds, health carries {@link #HIDES_DEFERRED_FLAG} in the pass errors.
 */
public final class SetupPolicyStore {
    private static final String PREFS = "setup_policy";
    private static final String KEY_DEFER_HIDES = "defer_hides";
    private static final String KEY_DEFERRAL_STARTED_AT = "deferral_started_at";
    public static final boolean DEFAULT_DEFER_HIDES = true;

    /**
     * How long hides may stay deferred after the deferral starts (the provisioning
     * pass). Thirty minutes covers a normal run of the setup wizard with room to
     * spare; a setup that has not finished by then gets the hides anyway.
     */
    public static final long SETUP_DEFERRAL_CAP_MILLIS = 30L * 60L * 1000L;

    /** The health and pass-error flag reported while hides are deferred for setup. */
    public static final String HIDES_DEFERRED_FLAG = "hides-deferred:setup";

    private SetupPolicyStore() {}

    public static boolean readDeferHides(Context context) {
        return prefs(context).getBoolean(KEY_DEFER_HIDES, DEFAULT_DEFER_HIDES);
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setSetupDeferHides} and the QR seed. */
    static boolean setDefersHides(Context context, boolean defer) {
        return prefs(context).edit().putBoolean(KEY_DEFER_HIDES, defer).commit();
    }

    /** When the setup deferral started, or 0 when no pass has deferred yet. */
    static long readDeferralStartedAt(Context context) {
        return prefs(context).getLong(KEY_DEFERRAL_STARTED_AT, 0L);
    }

    /**
     * Records the start of the deferral once; a recorded start is never moved.
     * Returns the start in force, or 0 when it could not be saved.
     */
    static long startDeferralIfAbsent(Context context, long nowMillis) {
        long started = readDeferralStartedAt(context);
        if (started > 0L) {
            return started;
        }
        long start = Math.max(1L, nowMillis);
        return prefs(context).edit().putLong(KEY_DEFERRAL_STARTED_AT, start).commit() ? start : 0L;
    }

    /**
     * Whether a deferral that started at {@code startedAt} still holds at {@code nowMillis}.
     * A clock that reads earlier than the start ends it: moving the date back must not
     * extend the deferral.
     */
    static boolean withinDeferralCap(long startedAt, long nowMillis) {
        if (startedAt <= 0L) {
            return true;
        }
        return nowMillis >= startedAt && nowMillis - startedAt < SETUP_DEFERRAL_CAP_MILLIS;
    }

    private static android.content.SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
