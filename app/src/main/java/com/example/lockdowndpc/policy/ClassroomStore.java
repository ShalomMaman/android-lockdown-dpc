package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.DeviceName;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.classroom.SessionClear;
import com.example.lockdowndpc.classroom.SessionReset;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.classroom.UpdateRollout;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The classroom switches: the tablet's name, the session reset between
 * students, school hours and the staged update ring, and the runtime state
 * behind them (the last
 * reset, an administrator's override, the screen timeout the resting screen
 * replaced).
 *
 * <p>Every value has a default and is read here. Writes are package-private:
 * callers go through {@link AuthorizedPolicyWriter} (the console behind the
 * administrator PIN, and the shell bridge's {@code apply-policy}), or through
 * {@link #recordFromProvisioning} once, from the QR code's {@code dg.class.*}
 * admin extras.
 */
public final class ClassroomStore {
    /** Admin extras of the QR payload; see {@code tools/provisioning_payload.py}. */
    public static final String EXTRA_DEVICE_NAME = "dg.class.name";

    public static final String EXTRA_SESSION_RESET = "dg.class.reset";
    public static final String EXTRA_SESSION_RESET_TIME = "dg.class.reset.time";

    private static final String PREFS = "classroom";
    private static final String KEY_DEVICE_NAME = "device_name";
    private static final String KEY_RESET_MODE = "session_reset_mode";
    private static final String KEY_RESET_TIME = "session_reset_time";
    private static final String KEY_LAST_CLEARED = "session_last_cleared";
    private static final String KEY_GENERATION = "session_generation";
    private static final String KEY_CLEAR_PENDING = "session_clear_pending";
    private static final String KEY_CLEAR_RETRY_AT = "session_clear_retry_at";
    private static final String KEY_CLEAR_PINLESS = "session_clear_pinless";

    public static final String EXTRA_SCHOOL_HOURS = "dg.class.hours";
    public static final String EXTRA_SCHOOL_HOURS_ZONE = "dg.class.hours.zone";

    private static final String KEY_HOURS_ENABLED = "school_hours_enabled";
    private static final String KEY_HOURS_DAYS = "school_hours_days";
    private static final String KEY_HOURS_START = "school_hours_start";
    private static final String KEY_HOURS_END = "school_hours_end";
    private static final String KEY_HOURS_ZONE = "school_hours_zone";
    private static final String KEY_OVERRIDE_UNTIL = "school_hours_override_until";
    private static final String KEY_SAVED_SCREEN_TIMEOUT = "resting_saved_screen_timeout";

    public static final String EXTRA_UPDATE_RING = "dg.class.update.ring";
    public static final String EXTRA_UPDATE_DELAY = "dg.class.update.delay";

    private static final String KEY_UPDATE_RING = "update_ring";
    private static final String KEY_UPDATE_DELAY = "update_delay_hours";

    private ClassroomStore() {}

    /** The staged-update ring; {@link UpdateRollout#DEFAULT} (general, 24 h) until changed. */
    public static synchronized UpdateRollout readUpdateRollout(Context context) {
        SharedPreferences preferences = prefs(context);
        try {
            return new UpdateRollout(
                    UpdateRollout.Ring.fromWire(preferences.getString(KEY_UPDATE_RING, UpdateRollout.DEFAULT.ring().wire)),
                    preferences.getInt(KEY_UPDATE_DELAY, UpdateRollout.DEFAULT.delayHours()));
        } catch (IllegalArgumentException corrupt) {
            return UpdateRollout.DEFAULT;
        }
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setUpdateRollout} or provisioning. */
    static synchronized boolean setUpdateRollout(Context context, UpdateRollout rollout) {
        if (rollout.equals(readUpdateRollout(context))) {
            return true;
        }
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_UPDATE_RING, rollout.ring().wire)
                .putInt(KEY_UPDATE_DELAY, rollout.delayHours());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_UPDATE_RING, KEY_UPDATE_DELAY);
        if (committed) {
            AuditLog.append(context, AuditEvent.CLASSROOM_UPDATE_RING_CHANGED,
                    context.getString(R.string.audit_classroom_update_ring_saved,
                            FactoryResetProtectionLabels.isolate(rollout.ring().wire + " " + rollout.delayHours() + "h")));
        }
        return committed;
    }

    /** When the kiosk is open; {@link SchoolHours#DEFAULT} (off) until changed. */
    public static synchronized SchoolHours readSchoolHours(Context context) {
        SharedPreferences preferences = prefs(context);
        if (!preferences.contains(KEY_HOURS_DAYS)) {
            return SchoolHours.DEFAULT.withEnabled(preferences.getBoolean(KEY_HOURS_ENABLED, false));
        }
        try {
            return new SchoolHours(
                    preferences.getBoolean(KEY_HOURS_ENABLED, false),
                    SchoolHours.parseDays(java.util.List.of(
                            preferences.getString(KEY_HOURS_DAYS, "").split(","))),
                    SessionReset.parseTime(preferences.getString(KEY_HOURS_START, "")),
                    SessionReset.parseTime(preferences.getString(KEY_HOURS_END, "")),
                    SchoolHours.parseZone(preferences.getString(KEY_HOURS_ZONE, "")));
        } catch (IllegalArgumentException corrupt) {
            // An unreadable record must not open the kiosk outside hours that
            // were switched on: keep the switch, fall back to the default hours.
            return SchoolHours.DEFAULT.withEnabled(preferences.getBoolean(KEY_HOURS_ENABLED, false));
        }
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setSchoolHours} or provisioning. */
    static synchronized boolean setSchoolHours(Context context, SchoolHours hours) {
        if (hours.equals(readSchoolHours(context))) {
            return true;
        }
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putBoolean(KEY_HOURS_ENABLED, hours.enabled())
                .putString(KEY_HOURS_DAYS, String.join(",", hours.dayList()))
                .putString(KEY_HOURS_START, SessionReset.formatTime(hours.start()))
                .putString(KEY_HOURS_END, SessionReset.formatTime(hours.end()))
                .putString(KEY_HOURS_ZONE, hours.zone().getId());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_HOURS_ENABLED, KEY_HOURS_DAYS,
                KEY_HOURS_START, KEY_HOURS_END, KEY_HOURS_ZONE);
        if (committed) {
            AuditLog.append(context, AuditEvent.CLASSROOM_SCHOOL_HOURS_CHANGED,
                    context.getString(R.string.audit_classroom_hours_saved,
                            FactoryResetProtectionLabels.isolate(hours.wireText() + " " + hours.zone().getId())));
            // An app tile open when the hours change is closed now if the kiosk is closed.
            com.example.lockdowndpc.classroom.SchoolHoursScheduler.onChange(context, null);
        }
        return committed;
    }

    /** Until when (wall clock) an administrator opened the kiosk outside school hours; 0 for never. */
    public static synchronized long readOverrideUntil(Context context) {
        return prefs(context).getLong(KEY_OVERRIDE_UNTIL, 0L);
    }

    /** Package-private: {@link AuthorizedPolicyWriter#openOutsideSchoolHours}. 0 ends an override. */
    static synchronized boolean setOverrideUntil(Context context, long untilMillis) {
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit().putLong(KEY_OVERRIDE_UNTIL, untilMillis);
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_OVERRIDE_UNTIL);
        if (committed) {
            AuditLog.append(context, AuditEvent.CLASSROOM_SCHOOL_HOURS_OVERRIDE, untilMillis > 0L
                    ? context.getString(R.string.audit_classroom_hours_override_started)
                    : context.getString(R.string.audit_classroom_hours_override_ended));
            // Opens the tiles now, and closes them again when the override ends.
            com.example.lockdowndpc.classroom.SchoolHoursScheduler.onChange(context, null);
        }
        return committed;
    }

    /** The screen timeout the resting screen replaced, or -1 when none is saved. */
    public static synchronized int readSavedScreenTimeout(Context context) {
        return prefs(context).getInt(KEY_SAVED_SCREEN_TIMEOUT, -1);
    }

    /**
     * Remembers (or with -1 forgets) the screen timeout to put back when the
     * kiosk stops resting. Runtime state for the resting screen, not a policy choice.
     */
    public static synchronized void recordSavedScreenTimeout(Context context, int millis) {
        prefs(context).edit().putInt(KEY_SAVED_SCREEN_TIMEOUT, millis).commit();
    }

    /** An install without a stored setting has session reset off until configured. */
    public static synchronized SessionReset readSessionReset(Context context) {
        return readSessionReset(context, SessionReset.UNCONFIGURED);
    }

    static synchronized SessionReset readProvisioningSessionReset(Context context) {
        return readSessionReset(context, SessionReset.PROVISIONING_DEFAULT);
    }

    private static SessionReset readSessionReset(Context context, SessionReset fallback) {
        SharedPreferences preferences = prefs(context);
        try {
            return new SessionReset(
                    SessionReset.Mode.fromWire(preferences.getString(KEY_RESET_MODE, fallback.mode().wire)),
                    SessionReset.parseTime(preferences.getString(KEY_RESET_TIME, fallback.timeText())));
        } catch (IllegalArgumentException | ClassCastException corrupt) {
            return fallback;
        }
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setSessionReset} or provisioning. Re-arms the nightly alarm. */
    static synchronized boolean setSessionReset(Context context, SessionReset reset) {
        SharedPreferences preferences = prefs(context);
        if (preferences.contains(KEY_RESET_MODE) && reset.equals(readSessionReset(context))) {
            return true;
        }
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_RESET_MODE, reset.mode().wire)
                .putString(KEY_RESET_TIME, reset.timeText());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_RESET_MODE, KEY_RESET_TIME);
        if (committed) {
            AuditLog.append(context, AuditEvent.CLASSROOM_SESSION_RESET_CHANGED,
                    context.getString(R.string.audit_classroom_reset_saved,
                            FactoryResetProtectionLabels.isolate(reset.mode().wire + " " + reset.timeText())));
            SessionResetScheduler.schedule(context);
        }
        return committed;
    }

    /** When the kiosk was last cleared (any trigger), epoch millis; 0 for never. */
    public static synchronized long readLastSessionClear(Context context) {
        return prefs(context).getLong(KEY_LAST_CLEARED, 0L);
    }

    /** Site entry stays blocked through a failed or interrupted clear. */
    public static boolean isSessionClearPending(Context context) {
        return prefs(context).contains(KEY_CLEAR_PENDING);
    }

    /** Attempt count for the current pending clear, or zero when no clear is pending. */
    public static long readSessionClearAttempt(Context context) {
        return prefs(context).getLong(KEY_CLEAR_PENDING, 0L);
    }

    /** Elapsed-time deadline for the pending run, or zero without retry metadata. */
    public static long readSessionClearRetryAt(Context context) {
        return prefs(context).getLong(KEY_CLEAR_RETRY_AT, 0L);
    }

    /** Retries inherit the audit treatment of the action that started the run. */
    public static boolean isSessionClearPinless(Context context) {
        return prefs(context).getBoolean(KEY_CLEAR_PINLESS, false);
    }

    /** Records an interrupted clear using a pending mark without retry metadata. */
    public static boolean recordSessionClearStarted(Context context) {
        return prefs(context).edit().putLong(KEY_CLEAR_PENDING, readSessionClearAttempt(context) + 1L).commit();
    }

    /** Called on the main thread so the live kiosk's listener runs before storage is touched. */
    public static boolean recordSessionClearStarted(Context context, long attempt, long retryAt, boolean pinless) {
        return prefs(context).edit()
                .putLong(KEY_CLEAR_PENDING, attempt)
                .putLong(KEY_CLEAR_RETRY_AT, retryAt)
                .putBoolean(KEY_CLEAR_PINLESS, pinless)
                .commit();
    }

    /** Watches the start of a clear for the lifetime of the kiosk's WebView. */
    public static Runnable watchSessionClearStart(Context context, Runnable onStart) {
        SharedPreferences preferences = prefs(context);
        SharedPreferences.OnSharedPreferenceChangeListener listener = (changed, key) -> {
            if (KEY_CLEAR_PENDING.equals(key) && changed.contains(key)) {
                onStart.run();
            }
        };
        preferences.registerOnSharedPreferenceChangeListener(listener);
        return () -> preferences.unregisterOnSharedPreferenceChangeListener(listener);
    }

    /**
     * Counts clears. A kiosk screen that was showing a site when the count
     * changed drops its WebView, so no page from before the clear survives in memory.
     */
    public static synchronized long readSessionGeneration(Context context) {
        return prefs(context).getLong(KEY_GENERATION, 0L);
    }

    /**
     * Records a clear that already happened. Runtime state, not a policy choice:
     * it changes no setting, and the kiosk and the nightly alarm call it.
     */
    public static synchronized boolean recordSessionCleared(Context context, long atMillis, String trigger) {
        SharedPreferences preferences = prefs(context);
        boolean pinless = SessionClear.TRIGGER_BUTTON.equals(trigger) || isSessionClearPinless(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putLong(KEY_LAST_CLEARED, atMillis)
                .putLong(KEY_GENERATION, preferences.getLong(KEY_GENERATION, 0L) + 1L)
                .remove(KEY_CLEAR_PENDING)
                .remove(KEY_CLEAR_RETRY_AT)
                .remove(KEY_CLEAR_PINLESS);
        if (!DurablePreferences.commit(preferences, editor, KEY_LAST_CLEARED, KEY_GENERATION, KEY_CLEAR_PENDING,
                KEY_CLEAR_RETRY_AT, KEY_CLEAR_PINLESS)) {
            return false;
        }
        AuditLog.recordSessionClearSuccess(context, trigger, pinless);
        return true;
    }

    /** The tablet's name, or {@code ""} when none is set (the default). */
    public static synchronized String readDeviceName(Context context) {
        String stored = prefs(context).getString(KEY_DEVICE_NAME, "");
        return DeviceName.valid(stored) ? DeviceName.normalize(stored) : "";
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setDeviceName} or provisioning. */
    static synchronized boolean setDeviceName(Context context, String name) {
        String normalized = DeviceName.normalize(name);
        if (normalized.equals(readDeviceName(context))) {
            return true;
        }
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit().putString(KEY_DEVICE_NAME, normalized);
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_DEVICE_NAME);
        if (committed) {
            AuditLog.append(context, AuditEvent.CLASSROOM_NAME_CHANGED, normalized.isEmpty()
                    ? context.getString(R.string.audit_classroom_name_cleared)
                    : context.getString(R.string.audit_classroom_name_saved,
                            FactoryResetProtectionLabels.isolate(normalized)));
        }
        return committed;
    }

    /**
     * Records the classroom values a provisioning payload names. A malformed
     * value is ignored and audited; provisioning still completes, because a
     * half-set-up tablet is worse than one with a default.
     */
    public static void recordFromProvisioning(Context context, Intent intent) {
        Values extras = values(intent);
        recordProvisioningValues(context, extras == null ? key -> null : extras);
    }

    /**
     * Records only the tablet's name, for a remotely enrolled tablet: its other
     * settings come from the fleet, but its name is a label for the people who
     * look after it.
     */
    public static void recordNameFromProvisioning(Context context, Intent intent) {
        Values extras = values(intent);
        if (extras != null) {
            recordName(context, extras);
        }
    }

    /** The admin extras, replaced in tests. */
    interface Values {
        String get(String key);
    }

    private static Values values(Intent intent) {
        PersistableBundle extras = intent == null ? null : IntentCompat.getParcelableExtra(intent,
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, PersistableBundle.class);
        return extras == null ? null : extras::getString;
    }

    static void recordProvisioningValues(Context context, Values extras) {
        recordName(context, extras);
        String mode = extras.get(EXTRA_SESSION_RESET);
        String time = extras.get(EXTRA_SESSION_RESET_TIME);
        SessionReset currentReset = readProvisioningSessionReset(context);
        SessionReset reset = currentReset;
        try {
            reset = new SessionReset(
                    mode == null ? currentReset.mode() : SessionReset.Mode.fromWire(mode),
                    time == null ? currentReset.nightlyAt() : SessionReset.parseTime(time));
        } catch (IllegalArgumentException invalid) {
            provisioningInvalid(context, EXTRA_SESSION_RESET);
        }
        setSessionReset(context, reset);
        String hours = extras.get(EXTRA_SCHOOL_HOURS);
        String zone = extras.get(EXTRA_SCHOOL_HOURS_ZONE);
        if (hours != null || zone != null) {
            SchoolHours current = readSchoolHours(context);
            try {
                java.time.ZoneId parsedZone = zone == null ? null : SchoolHours.parseZone(zone);
                setSchoolHours(context, hours == null
                        ? new SchoolHours(current.enabled(), current.days(), current.start(), current.end(), parsedZone)
                        : SchoolHours.parseWire(hours, parsedZone, current));
            } catch (IllegalArgumentException invalid) {
                provisioningInvalid(context, EXTRA_SCHOOL_HOURS);
            }
        }
        String ring = extras.get(EXTRA_UPDATE_RING);
        String delay = extras.get(EXTRA_UPDATE_DELAY);
        if (ring != null || delay != null) {
            UpdateRollout current = readUpdateRollout(context);
            try {
                setUpdateRollout(context, new UpdateRollout(
                        ring == null ? current.ring() : UpdateRollout.Ring.fromWire(ring),
                        delay == null ? current.delayHours() : parseHours(delay)));
            } catch (IllegalArgumentException invalid) {
                provisioningInvalid(context, EXTRA_UPDATE_RING);
            }
        }
    }

    private static int parseHours(String value) {
        if (!value.matches("[0-9]{1,3}")) {
            throw new IllegalArgumentException("update-delay-invalid");
        }
        return Integer.parseInt(value);
    }

    private static void recordName(Context context, Values extras) {
        String name = extras.get(EXTRA_DEVICE_NAME);
        if (name != null) {
            try {
                setDeviceName(context, name);
            } catch (IllegalArgumentException invalid) {
                provisioningInvalid(context, EXTRA_DEVICE_NAME);
            }
        }
    }

    private static void provisioningInvalid(Context context, String extra) {
        AuditLog.append(context, AuditEvent.CLASSROOM_PROVISIONING_INVALID,
                context.getString(R.string.audit_classroom_provisioning_invalid, extra));
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
