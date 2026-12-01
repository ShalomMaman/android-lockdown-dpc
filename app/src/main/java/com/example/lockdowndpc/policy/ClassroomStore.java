package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.DeviceName;
import com.example.lockdowndpc.classroom.SessionReset;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The classroom switches: the tablet's name, the session reset between
 * students, and the runtime record of the last reset.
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

    private ClassroomStore() {}

    /** When the kiosk forgets the last student; {@link SessionReset#DEFAULT} until changed. */
    public static synchronized SessionReset readSessionReset(Context context) {
        SharedPreferences preferences = prefs(context);
        try {
            return new SessionReset(
                    SessionReset.Mode.fromWire(preferences.getString(KEY_RESET_MODE, SessionReset.DEFAULT.mode().wire)),
                    SessionReset.parseTime(preferences.getString(KEY_RESET_TIME, SessionReset.DEFAULT.timeText())));
        } catch (IllegalArgumentException corrupt) {
            return SessionReset.DEFAULT;
        }
    }

    /** Package-private: {@link AuthorizedPolicyWriter#setSessionReset} or provisioning. Re-arms the nightly alarm. */
    static synchronized boolean setSessionReset(Context context, SessionReset reset) {
        if (reset.equals(readSessionReset(context))) {
            return true;
        }
        SharedPreferences preferences = prefs(context);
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
    public static synchronized void recordSessionCleared(Context context, long atMillis, String trigger) {
        SharedPreferences preferences = prefs(context);
        preferences.edit()
                .putLong(KEY_LAST_CLEARED, atMillis)
                .putLong(KEY_GENERATION, preferences.getLong(KEY_GENERATION, 0L) + 1L)
                .commit();
        AuditLog.append(context, AuditEvent.KIOSK_SESSION_CLEARED,
                context.getString(R.string.audit_kiosk_session_cleared, FactoryResetProtectionLabels.isolate(trigger)));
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
        if (extras != null) {
            recordProvisioningValues(context, extras);
        }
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
        if (mode != null || time != null) {
            SessionReset current = readSessionReset(context);
            try {
                setSessionReset(context, new SessionReset(
                        mode == null ? current.mode() : SessionReset.Mode.fromWire(mode),
                        time == null ? current.nightlyAt() : SessionReset.parseTime(time)));
            } catch (IllegalArgumentException invalid) {
                provisioningInvalid(context, EXTRA_SESSION_RESET);
            }
        }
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
