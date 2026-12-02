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
 * that defers, which on a fresh device is the provisioning pass. Every deferral
 * check (each pass, and each checkpoint job) decides from saved values only: it adds
 * the monotonic time ({@code elapsedRealtime}) since the last saved check to a count
 * that is saved every time and never reduced, and the deferral ends once that count
 * reaches {@link #SETUP_DEFERRAL_CAP_MILLIS}, whether or not Android ever reports
 * setup complete. Nothing assumes a job ran when it was asked to: a check that runs
 * late counts all the time since the last one.
 *
 * <p>Anything the count cannot see ends the deferral (fails closed): a reboot (the
 * time between the last saved check and the shutdown is unknown, so it is taken to
 * reach the cap), a boot count that cannot be read, a wall clock that reads earlier
 * than the recorded start, a count or marker that cannot be saved or read, and
 * neither a checkpoint nor the cap alarm can be scheduled. A deferral record that
 * is missing although a deferral started before ({@link #DEFERRAL_STARTED_SENTINEL},
 * a no-backup file written before the first record) also ends it, so damaged
 * preferences never restart the window; a first run has neither. A record with any
 * field missing or unparsable (for example the counted time) is damaged and ends it
 * the same way: a lost field never counts as zero. Once ended, a permanent
 * marker is saved with the reason (a checked {@code commit()}) and never cleared;
 * if that write fails, the end still holds for the rest of this process. After that
 * every pass hides as if setup were complete (the setup wizard itself is still left
 * alone). An end other than the cap is logged and written to the audit log.
 *
 * <p>The hides apply at the first check after the deferral ends. There are two
 * independent triggers at the cap: checkpoint jobs, requested every
 * {@link #DEFERRAL_CHECKPOINT_MILLIS} but which Android may run later (for example
 * in Doze), and an alarm set for the moment the cap falls due
 * ({@link SetupCompleteJobService#scheduleCapAlarm}). Any pass that runs sooner
 * applies them then.
 *
 * <p>A pass that defers is stored as not verified: the local state stays
 * {@code APPLYING} with {@link #HIDES_DEFERRED_FLAG} as its error, the pass result
 * carries {@code hidesDeferred}, so the reconciliation record says {@code DEFERRED}
 * rather than {@code VERIFIED} and the verification callback says not verified, and
 * the flag is reported in health for as long as the last pass deferred.
 */
public final class SetupPolicyStore {
    private static final String PREFS = "setup_policy";
    private static final String KEY_DEFER_HIDES = "defer_hides";
    private static final String KEY_DEFERRAL_STARTED_AT = "deferral_started_at";
    private static final String KEY_DEFERRAL_COUNTED = "deferral_counted_millis";
    private static final String KEY_DEFERRAL_MARK_REALTIME = "deferral_mark_realtime";
    private static final String KEY_DEFERRAL_MARK_BOOT = "deferral_mark_boot";
    private static final String KEY_DEFERRAL_CAP_REACHED = "deferral_cap_reached";
    private static final String KEY_DEFERRAL_END_REASON = "deferral_end_reason";
    private static final String KEY_LAST_PASS_DEFERRED = "last_pass_deferred_hides";
    /**
     * A file in the no-backup directory, written (and synced) before the first
     * deferral record is saved and never removed. With it present, a missing
     * deferral record means the saved state was lost, not a first run.
     */
    static final String DEFERRAL_STARTED_SENTINEL = "setup_deferral_started";
    public static final boolean DEFAULT_DEFER_HIDES = true;

    /**
     * How much deferral time may be counted before the hides apply. Thirty minutes
     * covers a normal run of the setup wizard with room to spare; a setup that has
     * not finished by then gets the hides anyway.
     */
    public static final long SETUP_DEFERRAL_CAP_MILLIS = 30L * 60L * 1000L;

    /**
     * How often a checkpoint job is requested while the deferral holds
     * ({@link SetupCompleteJobService}). A request, not a bound: Android may run the
     * job later, and nothing in the count depends on when it runs.
     */
    static final long DEFERRAL_CHECKPOINT_MILLIS = 60L * 1000L;

    /** Why the deferral ended: the saved count reached the cap. */
    static final String END_CAP = "cap";
    /** Why the deferral ended: a reboot during the deferral (unknown gap). */
    static final String END_REBOOT = "reboot";
    /** Why the deferral ended: the boot count could not be read. */
    static final String END_BOOT_UNKNOWN = "boot-count-unknown";
    /** Why the deferral ended: the wall clock read earlier than the start. */
    static final String END_CLOCK = "clock-before-start";
    /** Why the deferral ended: the count could not be read or saved. */
    static final String END_STORAGE = "storage";
    /** Why the deferral ended: the next checkpoint could not be scheduled. */
    static final String END_NOT_SCHEDULED = "checkpoint-not-scheduled";
    /** Why the deferral ended: it had started (the sentinel exists) but its record is gone. */
    static final String END_STATE_LOST = "state-lost";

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
     * {@code capReached} is never cleared once set. {@code endReason} is empty while
     * the deferral holds.
     */
    record Deferral(long startedAtWall, long countedMillis, long markRealtime, long markBoot,
                    boolean capReached, String endReason) {
        // Explicit canonical constructor: Android lint's VersionChecks crashes on a
        // compact record constructor (it has no parameter list in PSI).
        Deferral(long startedAtWall, long countedMillis, long markRealtime, long markBoot,
                 boolean capReached, String endReason) {
            this.startedAtWall = startedAtWall;
            this.countedMillis = countedMillis;
            this.markRealtime = markRealtime;
            this.markBoot = markBoot;
            this.capReached = capReached;
            this.endReason = endReason == null ? "" : endReason;
        }

        boolean holds() {
            return !capReached;
        }

        long remainingMillis() {
            return capReached ? 0L : Math.max(0L, SETUP_DEFERRAL_CAP_MILLIS - countedMillis);
        }

        private Deferral ended(String reason, long counted) {
            return new Deferral(startedAtWall, counted, markRealtime, markBoot, true, reason);
        }
    }

    /**
     * Counts the deferral up to now from the saved state alone. Pure: {@code previous}
     * is null before the first deferring pass. On the same boot it adds the monotonic
     * time since the last saved check, however long that was. Anything else ends the
     * deferral: another boot count or a monotonic clock below the last check (a
     * reboot, whose gap before the shutdown is unknown and so is counted as reaching
     * the cap), an unreadable boot count ({@code boot < 0}), or a wall clock earlier
     * than the recorded start. The count never goes down; it ends at the cap.
     */
    static Deferral advance(Deferral previous, long nowWall, long nowRealtime, long boot) {
        if (previous != null && previous.capReached()) {
            return previous;
        }
        long realtime = Math.max(0L, nowRealtime);
        if (previous == null) {
            Deferral first = new Deferral(Math.max(1L, nowWall), 0L, realtime, boot, false, "");
            // Without a boot count a later reboot could not be seen: never start.
            return boot < 0L ? first.ended(END_BOOT_UNKNOWN, 0L) : first;
        }
        if (boot < 0L) {
            return previous.ended(END_BOOT_UNKNOWN,
                    Math.max(previous.countedMillis(), SETUP_DEFERRAL_CAP_MILLIS));
        }
        if (boot != previous.markBoot() || realtime < previous.markRealtime()) {
            return previous.ended(END_REBOOT,
                    Math.max(previous.countedMillis(), SETUP_DEFERRAL_CAP_MILLIS));
        }
        long counted = saturatingAdd(previous.countedMillis(), realtime - previous.markRealtime());
        Deferral next = new Deferral(previous.startedAtWall(), counted, realtime, boot, false, "");
        if (nowWall < previous.startedAtWall()) {
            return next.ended(END_CLOCK, counted);
        }
        if (counted >= SETUP_DEFERRAL_CAP_MILLIS) {
            return next.ended(END_CAP, counted);
        }
        return next;
    }

    private static long saturatingAdd(long a, long b) {
        long sum = a + b;
        return sum < a ? Long.MAX_VALUE : sum;
    }

    /**
     * Set once this process has ended the deferral, whether or not the marker could
     * be saved: the application context it was ended for and the reason. A marker
     * that was never written lives here, so this process keeps failing closed. Never
     * cleared; keyed by the application context (one per process) so that each
     * Robolectric test, which gets a new application, starts clean.
     */
    private static volatile java.lang.ref.WeakReference<Context> endedInProcessFor;
    private static volatile String endedInProcessReason = "";

    private static boolean endedInProcess(Context context) {
        java.lang.ref.WeakReference<Context> ended = endedInProcessFor;
        return ended != null && ended.get() == context.getApplicationContext();
    }

    private static Deferral endedState(String reason) {
        return new Deferral(0L, SETUP_DEFERRAL_CAP_MILLIS, 0L, -1L, true, reason);
    }

    /**
     * The saved deferral, or null when no pass has deferred yet. Once this process
     * has ended the deferral, an ended state even if the marker was never saved.
     */
    static Deferral readDeferral(Context context) {
        if (endedInProcess(context)) {
            try {
                Deferral saved = readSavedDeferral(context);
                if (saved != null && saved.capReached()) {
                    return saved;
                }
            } catch (RuntimeException unreadable) {
                // The in-process end below.
            }
            return endedState(endedInProcessReason);
        }
        return readSavedDeferral(context);
    }

    /** The keys every saved deferral record has; all are written in one commit. */
    private static final String[] RECORD_KEYS = {
            KEY_DEFERRAL_STARTED_AT, KEY_DEFERRAL_COUNTED,
            KEY_DEFERRAL_MARK_REALTIME, KEY_DEFERRAL_MARK_BOOT};

    /**
     * The saved record. Null only when none of its fields exist (a first run, unless
     * the sentinel says otherwise; see {@link #countDeferral}). A record with any field
     * missing, of the wrong type or out of range is damaged and reads as ended
     * ({@link #END_STATE_LOST}): a lost field never defaults to zero and so never
     * restarts or lengthens the window.
     */
    private static Deferral readSavedDeferral(Context context) {
        android.content.SharedPreferences prefs = prefs(context);
        boolean capReached;
        try {
            capReached = prefs.getBoolean(KEY_DEFERRAL_CAP_REACHED, false);
        } catch (ClassCastException unparsable) {
            return endedState(END_STATE_LOST);
        }
        if (capReached) {
            return new Deferral(readLongOr(prefs, KEY_DEFERRAL_STARTED_AT, 0L),
                    Math.max(0L, readLongOr(prefs, KEY_DEFERRAL_COUNTED, 0L)),
                    readLongOr(prefs, KEY_DEFERRAL_MARK_REALTIME, 0L),
                    readLongOr(prefs, KEY_DEFERRAL_MARK_BOOT, -1L),
                    true, prefs.getString(KEY_DEFERRAL_END_REASON, ""));
        }
        int present = 0;
        for (String key : RECORD_KEYS) {
            if (prefs.contains(key)) present++;
        }
        if (present == 0) {
            // A deferral that ended on its first check has no timing fields and no
            // sentinel, yet its saved end reason says it ended: never a fresh first run.
            if (prefs.contains(KEY_DEFERRAL_END_REASON)) {
                String reason;
                try {
                    reason = prefs.getString(KEY_DEFERRAL_END_REASON, "");
                } catch (ClassCastException unparsable) {
                    reason = "";
                }
                return endedState(reason == null || reason.isEmpty() ? END_STATE_LOST : reason);
            }
            return null;
        }
        if (present != RECORD_KEYS.length) {
            return endedState(END_STATE_LOST);
        }
        long started;
        long counted;
        long markRealtime;
        long markBoot;
        try {
            started = prefs.getLong(KEY_DEFERRAL_STARTED_AT, 0L);
            counted = prefs.getLong(KEY_DEFERRAL_COUNTED, -1L);
            markRealtime = prefs.getLong(KEY_DEFERRAL_MARK_REALTIME, -1L);
            markBoot = prefs.getLong(KEY_DEFERRAL_MARK_BOOT, -1L);
        } catch (ClassCastException unparsable) {
            return endedState(END_STATE_LOST);
        }
        if (started <= 0L || counted < 0L || markRealtime < 0L || markBoot < 0L) {
            return endedState(END_STATE_LOST);
        }
        // The completion fields must agree with the timing fields: a record that
        // still says "holding" must carry no end reason and a count below the cap.
        // Otherwise a lost cap flag would read an ended deferral as active.
        if (prefs.contains(KEY_DEFERRAL_END_REASON) || counted >= SETUP_DEFERRAL_CAP_MILLIS) {
            return endedState(END_STATE_LOST);
        }
        return new Deferral(started, counted, markRealtime, markBoot, false, "");
    }

    /** A field of an ended record, read for display only; anything unreadable is the fallback. */
    private static long readLongOr(android.content.SharedPreferences prefs, String key, long fallback) {
        try {
            return prefs.getLong(key, fallback);
        } catch (ClassCastException unparsable) {
            return fallback;
        }
    }

    /**
     * Whether the deferral has ended. Permanent: nothing clears it. True as well when
     * this process ended it without saving the marker, and when the marker cannot be
     * read (fail closed).
     */
    static boolean deferralCapReached(Context context) {
        if (endedInProcess(context)) {
            return true;
        }
        try {
            Deferral saved = readDeferral(context);
            if (saved == null || !saved.capReached()) {
                return false;
            }
            if (!prefs(context).getBoolean(KEY_DEFERRAL_CAP_REACHED, false)) {
                // Ended by the validated read (a damaged or inconsistent record):
                // save the marker now, so the end holds for good.
                markCapReached(context, saved.endReason());
            }
            return true;
        } catch (RuntimeException unreadable) {
            return true;
        }
    }

    /** Why the deferral ended, or empty while it holds or never started. */
    public static String readDeferralEndReason(Context context) {
        try {
            if (!deferralCapReached(context)) {
                return "";
            }
            String saved = prefs(context).getString(KEY_DEFERRAL_END_REASON, "");
            return saved == null || saved.isEmpty() ? endedInProcessReason : saved;
        } catch (RuntimeException unreadable) {
            return "";
        }
    }

    /**
     * Counts the deferral up to now and saves it. Returns the state in force, or an
     * ended state when it could not be read or saved, so a storage fault never
     * defers without a bound.
     */
    static synchronized Deferral countDeferral(Context context, long nowWall, long nowRealtime, long boot) {
        if (endedInProcess(context)) {
            return readDeferral(context);
        }
        try {
            Deferral previous = readDeferral(context);
            if (previous == null && deferralStartedBefore(context)) {
                // The deferral started once, yet its record is gone (damaged or
                // cleared preferences): never start a new window.
                markCapReached(context, END_STATE_LOST);
                return endedState(END_STATE_LOST);
            }
            if (previous != null && previous.capReached() && !prefs(context).getBoolean(KEY_DEFERRAL_CAP_REACHED, false)) {
                // A damaged record (a field missing or unparsable): ended, never zero.
                markCapReached(context, previous.endReason());
                return readDeferral(context);
            }
            Deferral next = advance(previous, nowWall, nowRealtime, boot);
            if (next.equals(previous)) {
                return next;
            }
            if (next.holds() && !writeDeferralStarted(context)) {
                // Without the sentinel a lost record would look like a first run.
                markCapReached(context, END_STORAGE);
                return endedState(END_STORAGE);
            }
            android.content.SharedPreferences.Editor edit = prefs(context).edit()
                    .putLong(KEY_DEFERRAL_STARTED_AT, next.startedAtWall())
                    .putLong(KEY_DEFERRAL_COUNTED, next.countedMillis())
                    .putLong(KEY_DEFERRAL_MARK_REALTIME, next.markRealtime())
                    .putLong(KEY_DEFERRAL_MARK_BOOT, next.markBoot());
            if (next.capReached()) {
                edit.putBoolean(KEY_DEFERRAL_CAP_REACHED, true)
                        .putString(KEY_DEFERRAL_END_REASON, next.endReason());
            }
            if (edit.commit()) {
                if (next.capReached()) {
                    reportEnded(context, next.endReason());
                }
                return next;
            }
        } catch (RuntimeException unreadable) {
            // Fall through: ended.
        }
        markCapReached(context, END_STORAGE);
        return endedState(END_STORAGE);
    }

    /**
     * Ends the deferral for good, keeping the first saved reason, and reports it.
     * Used where the count itself is fine but the deferral cannot be kept bounded.
     * The end holds in this process first; the marker is then saved with
     * {@code commit()}, whose result is checked. Returns whether the marker is saved:
     * when it is not, this process still treats the deferral as ended, and the
     * failure is logged and audited.
     */
    static synchronized boolean markCapReached(Context context, String reason) {
        boolean first = !endedInProcess(context);
        if (first) {
            endedInProcessReason = reason;
            endedInProcessFor = new java.lang.ref.WeakReference<>(context.getApplicationContext());
        }
        boolean saved;
        try {
            android.content.SharedPreferences prefs = prefs(context);
            if (prefs.getBoolean(KEY_DEFERRAL_CAP_REACHED, false)) {
                return true;
            }
            saved = prefs.edit()
                    .putBoolean(KEY_DEFERRAL_CAP_REACHED, true)
                    .putString(KEY_DEFERRAL_END_REASON, reason)
                    .commit();
        } catch (RuntimeException unsaved) {
            saved = false;
        }
        if (first) {
            reportEnded(context, reason);
        }
        if (!saved) {
            reportEnded(context, END_STORAGE + ":marker-not-saved");
        }
        return saved;
    }

    private static java.io.File deferralStartedFile(Context context) {
        return new java.io.File(context.getApplicationContext().getNoBackupFilesDir(), DEFERRAL_STARTED_SENTINEL);
    }

    /** Whether a deferral has ever started on this device. A check that fails says yes (fail closed). */
    static boolean deferralStartedBefore(Context context) {
        try {
            return deferralStartedFile(context).exists();
        } catch (RuntimeException unreadable) {
            return true;
        }
    }

    /** Writes and syncs the sentinel if it is not there yet. Returns whether it exists afterwards. */
    private static boolean writeDeferralStarted(Context context) {
        try {
            java.io.File file = deferralStartedFile(context);
            if (file.exists()) {
                return true;
            }
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(file)) {
                out.write('1');
                out.getFD().sync();
            }
            return file.exists();
        } catch (java.io.IOException | RuntimeException unsaved) {
            return false;
        }
    }

    /** Logs and audits an end of the deferral other than the cap itself. */
    private static void reportEnded(Context context, String reason) {
        String text = "setup-deferral-ended:" + reason;
        android.util.Log.w("SetupPolicyStore", text);
        if (END_CAP.equals(reason)) {
            return;
        }
        try {
            AuditLog.append(context, AuditEvent.GENERIC, text);
        } catch (RuntimeException unrecorded) {
            android.util.Log.w("SetupPolicyStore", "setup-deferral-end-not-audited");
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
