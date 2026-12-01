package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The configured OS update window and the last reconciliation.
 *
 * <p>With nothing configured the window is {@link SystemUpdateWindow#DEFAULT}
 * (02:00–04:00). The owner can change it without the console:
 * <ul>
 *   <li>the {@value #PROVISIONING_EXTRA} admin extra of the QR payload
 *       ({@code tools/provisioning_payload.py --update-window HH:MM-HH:MM});</li>
 *   <li>{@link AuthorizedPolicyWriter#setSystemUpdateWindow} with a local
 *       administrator session (console or the authenticated ADB path).</li>
 * </ul>
 */
public final class SystemUpdateWindowStore {
    public static final String PROVISIONING_EXTRA = "dg.update.window";

    private static final String PREFS = "system_update_window";
    private static final String KEY_WINDOW = "window";
    private static final String KEY_OUTCOME = "outcome";
    private static final String KEY_DETAIL = "detail";

    private SystemUpdateWindowStore() {}

    /** The configured window, or the default. An unreadable record also reads as the default. */
    public static synchronized SystemUpdateWindow.Window readWindow(Context context) {
        String stored = prefs(context).getString(KEY_WINDOW, null);
        if (stored == null) {
            return SystemUpdateWindow.DEFAULT;
        }
        try {
            return SystemUpdateWindow.parse(stored);
        } catch (IllegalArgumentException corrupt) {
            return SystemUpdateWindow.DEFAULT;
        }
    }

    public static synchronized SystemUpdateWindow.Outcome readLastOutcome(Context context) {
        String stored = prefs(context).getString(KEY_OUTCOME, null);
        try {
            return stored == null ? SystemUpdateWindow.Outcome.NOT_APPLIED : SystemUpdateWindow.Outcome.valueOf(stored);
        } catch (IllegalArgumentException unknown) {
            return SystemUpdateWindow.Outcome.FAILED;
        }
    }

    /** Package-private: callers go through {@link AuthorizedPolicyWriter} or provisioning. */
    static synchronized boolean setWindow(Context context, SystemUpdateWindow.Window window) {
        if (window == null) {
            throw new IllegalArgumentException("A window is required");
        }
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit().putString(KEY_WINDOW, window.text());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_WINDOW);
        if (committed) {
            AuditLog.append(context, AuditEvent.UPDATE_WINDOW_CHANGED,
                    context.getString(R.string.audit_update_window_saved, FactoryResetProtectionLabels.isolate(window.text())));
        }
        return committed;
    }

    /** Records the window named in a local provisioning payload. A malformed value is ignored and audited. */
    public static void recordFromProvisioning(Context context, Intent intent) {
        PersistableBundle extras = intent == null ? null : IntentCompat.getParcelableExtra(intent,
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, PersistableBundle.class);
        recordProvisioningValue(context, extras == null ? null : extras.getString(PROVISIONING_EXTRA));
    }

    static void recordProvisioningValue(Context context, String raw) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            setWindow(context, SystemUpdateWindow.parse(raw));
        } catch (IllegalArgumentException invalid) {
            AuditLog.append(context, AuditEvent.UPDATE_WINDOW_UNVERIFIED,
                    context.getString(R.string.audit_update_window_provisioning_invalid));
        }
    }

    static SystemUpdateWindow.Result reconcile(Context context, DevicePolicyManager dpm, ComponentName admin) {
        return reconcile(context, SystemUpdateWindow.android(dpm, admin));
    }

    static SystemUpdateWindow.Result reconcile(Context context, SystemUpdateWindow.Gateway gateway) {
        SystemUpdateWindow.Result result = SystemUpdateWindow.reconcile(readWindow(context), gateway);
        record(context, result);
        return result;
    }

    private static synchronized void record(Context context, SystemUpdateWindow.Result result) {
        SystemUpdateWindow.Outcome previous = readLastOutcome(context);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_OUTCOME, result.outcome().name())
                .putString(KEY_DETAIL, result.detail());
        DurablePreferences.commit(preferences, editor, KEY_OUTCOME, KEY_DETAIL);
        if (previous != result.outcome() && result.outcome() == SystemUpdateWindow.Outcome.FAILED) {
            AuditLog.append(context, AuditEvent.UPDATE_WINDOW_UNVERIFIED,
                    context.getString(R.string.audit_update_window_unverified,
                            FactoryResetProtectionLabels.isolate(result.detail())));
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
