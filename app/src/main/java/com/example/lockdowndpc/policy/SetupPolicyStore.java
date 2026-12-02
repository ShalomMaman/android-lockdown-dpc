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
 * <p>The deferral is bounded and cannot be extended. It starts at the first pass
 * that defers, which on a fresh device is the provisioning pass, and ends once
 * {@link #SETUP_DEFERRAL_CAP_MILLIS} of deferral time has been counted, whether or
 * not Android ever reports setup complete. Deferral time is counted on the
 * monotonic clock ({@code elapsedRealtime}), added up across passes and boots and
 * never reduced, so the wall clock cannot hold it open. A wall clock that reads
 * earlier than the recorded start also ends it. Once ended, a permanent marker is
 * saved and never cleared; after that every pass hides as if setup were complete
 * (the setup wizard itself is still left alone).
 *
 * <p>A pass that defers is stored as not verified: the local state stays
 * {@code APPLYING} with {@link #HIDES_DEFERRED_FLAG} as its error, and the flag is
 * reported in health for as long as the last pass deferred.
 */
public final class SetupPolicyStore {
    private static final String PREFS = "setup_policy";
    private static final String KEY_DEFER_HIDES = "defer_hides";
    private static final String KEY_DEFERRAL_STARTED_AT = "deferral_started_at";
    private static final String KEY_DEFERRAL_COUNTED = "deferral_counted_millis";
    private static final String KEY_DEFERRAL_MARK_REALTIME = "deferral_mark_realtime";
    private static final String KEY_DEFERRAL_MARK_BOOT = "deferral_mark_boot";
    private static final String KEY_DEFERRAL_CAP_REACHED = "deferral_cap_reached";
    private static final String KEY_LAST_PASS_DEFERRED = "last_pass_deferred_hides";
    public static final boolean DEFAULT_DEFER_HIDES = true;

    /**
     * How much deferral time may be counted before the hides apply. Thirty minutes
     * covers a normal run of the setup wizard with room to spare; a setup that has
     * not finished by then gets the hides anyway.
     */
    public static final long SETUP_DEFERRAL_CAP_MILLIS = 30L * 60L * 1000L;

    /**
     * How often the deferral is counted while it holds ({@link SetupCompleteJobService});
     * the platform may run a count up to one more interval late.
     */
    static final long DEFERRAL_CHECKPOINT_MILLIS = 60L * 1000L;

    /**
     * What a reboot during the deferral adds on top of the time since boot. The time
     * between the last count and the shutdown is not known; it is at most a
     * checkpoint interval plus its slack, so that much is assumed.
     */
    static final long DEFERRAL_REBOOT_CREDIT_MILLIS = 2L * DEFERRAL_CHECKPOINT_MILLIS;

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

    /**
     * The deferral's saved state. {@code countedMillis} only ever grows and
     * {@code capReached} is never cleared once set.
     */
    record Deferral(long startedAtWall, long countedMillis, long markRealtime, long markBoot,
                    boolean capReached) {
        boolean holds() {
            return !capReached;
        }

        long remainingMillis() {
            return capReached ? 0L : Math.max(0L, SETUP_DEFERRAL_CAP_MILLIS - countedMillis);
        }
    }

    /**
     * Counts the deferral up to now. Pure: {@code previous} is null before the first
     * deferring pass. Same boot: adds the monotonic time since the last count. A new
     * boot (another boot count, or a monotonic clock below the last count): adds the
     * time since boot plus {@link #DEFERRAL_REBOOT_CREDIT_MILLIS}. The count never goes down. It
     * ends at the cap, or when the wall clock reads earlier than the recorded start.
     */
    static Deferral advance(Deferral previous, long nowWall, long nowRealtime, long boot) {
        if (previous != null && previous.capReached()) {
            return previous;
        }
        long realtime = Math.max(0L, nowRealtime);
        if (previous == null) {
            return new Deferral(Math.max(1L, nowWall), 0L, realtime, boot, false);
        }
        boolean sameBoot = boot == previous.markBoot() && realtime >= previous.markRealtime();
        long added = sameBoot
                ? realtime - previous.markRealtime()
                : saturatingAdd(realtime, DEFERRAL_REBOOT_CREDIT_MILLIS);
        long counted = saturatingAdd(previous.countedMillis(), added);
        boolean ended = counted >= SETUP_DEFERRAL_CAP_MILLIS || nowWall < previous.startedAtWall();
        return new Deferral(previous.startedAtWall(), counted, realtime, boot, ended);
    }

    private static long saturatingAdd(long a, long b) {
        long sum = a + b;
        return sum < a ? Long.MAX_VALUE : sum;
    }

    /** The saved deferral, or null when no pass has deferred yet. */
    static Deferral readDeferral(Context context) {
        android.content.SharedPreferences prefs = prefs(context);
        boolean capReached = prefs.getBoolean(KEY_DEFERRAL_CAP_REACHED, false);
        long started = prefs.getLong(KEY_DEFERRAL_STARTED_AT, 0L);
        if (started <= 0L && !capReached) {
            return null;
        }
        return new Deferral(started,
                Math.max(0L, prefs.getLong(KEY_DEFERRAL_COUNTED, 0L)),
                prefs.getLong(KEY_DEFERRAL_MARK_REALTIME, 0L),
                prefs.getLong(KEY_DEFERRAL_MARK_BOOT, -1L),
                capReached);
    }

    /** Whether the cap has been reached. Permanent: nothing clears it. */
    static boolean deferralCapReached(Context context) {
        return prefs(context).getBoolean(KEY_DEFERRAL_CAP_REACHED, false);
    }

    /**
     * Counts the deferral up to now and saves it. Returns the state in force, or a
     * state with the cap reached when it could not be read or saved, so a storage
     * fault never defers without a bound.
     */
    static synchronized Deferral countDeferral(Context context, long nowWall, long nowRealtime, long boot) {
        try {
            Deferral previous = readDeferral(context);
            Deferral next = advance(previous, nowWall, nowRealtime, boot);
            if (next.equals(previous)) {
                return next;
            }
            android.content.SharedPreferences.Editor edit = prefs(context).edit()
                    .putLong(KEY_DEFERRAL_STARTED_AT, next.startedAtWall())
                    .putLong(KEY_DEFERRAL_COUNTED, next.countedMillis())
                    .putLong(KEY_DEFERRAL_MARK_REALTIME, next.markRealtime())
                    .putLong(KEY_DEFERRAL_MARK_BOOT, next.markBoot());
            if (next.capReached()) {
                edit.putBoolean(KEY_DEFERRAL_CAP_REACHED, true);
            }
            if (edit.commit()) {
                return next;
            }
        } catch (RuntimeException unreadable) {
            // Fall through: ended.
        }
        markCapReached(context);
        return new Deferral(0L, SETUP_DEFERRAL_CAP_MILLIS, 0L, -1L, true);
    }

    /** Ends the deferral for good. */
    static void markCapReached(Context context) {
        try {
            prefs(context).edit().putBoolean(KEY_DEFERRAL_CAP_REACHED, true).commit();
        } catch (RuntimeException ignored) {
            // A pass that cannot save this still sees the fault and does not defer.
        }
    }

    /** Whether the last policy pass held hides back for setup. */
    public static boolean readLastPassDeferredHides(Context context) {
        try {
            return prefs(context).getBoolean(KEY_LAST_PASS_DEFERRED, false);
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    static void recordPassDeferredHides(Context context, boolean deferred) {
        prefs(context).edit().putBoolean(KEY_LAST_PASS_DEFERRED, deferred).commit();
    }

    private static android.content.SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
