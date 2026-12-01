package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.DeviceName;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The classroom switches: the tablet's name, and (in the PRs that follow) the
 * session reset between students, school hours and the staged update ring.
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

    private static final String PREFS = "classroom";
    private static final String KEY_DEVICE_NAME = "device_name";

    private ClassroomStore() {}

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
