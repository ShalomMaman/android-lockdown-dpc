package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.PersistableBundle;
import android.util.Log;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.security.DurablePreferences;

import java.util.List;

/**
 * The owner's factory reset protection accounts, whether an administrator has
 * confirmed them, and what the last pass found on the device.
 *
 * <p>Ways in:
 * <ul>
 *   <li>The {@value #PROVISIONING_EXTRA} admin extra of the QR provisioning payload
 *       ({@code tools/provisioning_payload.py --frp-account}). It is read once, when
 *       local provisioning completes, and stored <b>unconfirmed</b>. Nothing is
 *       applied until an administrator confirms exactly those IDs.</li>
 *   <li>The system policy console: a local administrator session can change, clear
 *       or confirm the list, behind a confirmation screen that repeats every ID
 *       ({@link AuthorizedPolicyWriter#setFactoryResetProtectionAccounts},
 *       {@link AuthorizedPolicyWriter#confirmFactoryResetProtectionAccounts}).</li>
 * </ul>
 * The PIN-authorized ADB shell bridge ({@code ShellKioskProvider} frp-status,
 * frp-confirm, frp-set) calls the same two writer entry points.
 *
 * <p>The values are account IDs, not credentials, so a preference file is the right
 * home for them.
 */
public final class FactoryResetProtectionStore {
    public static final String PROVISIONING_EXTRA = "dg.frp.accounts";

    private static final String TAG = "FrpStore";
    private static final String PREFS = "factory_reset_protection";
    private static final String KEY_ACCOUNTS = "accounts";
    private static final String KEY_CONFIRMED = "confirmed";
    private static final String KEY_APPLIED = "applied";
    private static final String KEY_ON_DEVICE = "on_device";
    private static final String KEY_OUTCOME = "outcome";
    private static final String KEY_DETAIL = "detail";

    private FactoryResetProtectionStore() {}

    /** The configured accounts, or {@code null} when the record no longer parses. */
    public static synchronized List<String> readAccounts(Context context) {
        try {
            return FactoryResetProtection.parseAccounts(prefs(context).getString(KEY_ACCOUNTS, ""));
        } catch (IllegalArgumentException corrupt) {
            // A record that no longer parses must not silently drop protection.
            // Keep whatever is on the device and report the fault.
            Log.e(TAG, "Stored accounts are unreadable");
            return null;
        }
    }

    /** Whether an administrator confirmed the stored accounts. An empty list needs no confirmation. */
    public static synchronized boolean isConfirmed(Context context) {
        return prefs(context).getBoolean(KEY_CONFIRMED, false);
    }

    public static synchronized boolean wasAppliedOnDevice(Context context) {
        return prefs(context).getBoolean(KEY_APPLIED, false);
    }

    /** The accounts the last pass read back from the device. Empty when none or unknown. */
    public static synchronized List<String> readOnDevice(Context context) {
        try {
            return FactoryResetProtection.parseAccounts(prefs(context).getString(KEY_ON_DEVICE, ""));
        } catch (IllegalArgumentException corrupt) {
            return List.of();
        }
    }

    /** The locale-neutral detail code of the last pass, or empty. */
    public static synchronized String readLastDetail(Context context) {
        return prefs(context).getString(KEY_DETAIL, "");
    }

    public static synchronized FactoryResetProtection.Outcome readLastOutcome(Context context) {
        String stored = prefs(context).getString(KEY_OUTCOME, null);
        try {
            return stored == null ? FactoryResetProtection.Outcome.NOT_CONFIGURED
                    : FactoryResetProtection.Outcome.valueOf(stored);
        } catch (IllegalArgumentException unknown) {
            return FactoryResetProtection.Outcome.FAILED;
        }
    }

    /**
     * Package-private: callers go through {@link AuthorizedPolicyWriter} or provisioning.
     *
     * @param confirmed true only when an administrator saw and accepted exactly these IDs
     */
    static synchronized boolean setAccounts(Context context, List<String> accounts, boolean confirmed) {
        List<String> normalized = FactoryResetProtection.normalize(accounts);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_ACCOUNTS, String.join(",", normalized))
                .putBoolean(KEY_CONFIRMED, confirmed || normalized.isEmpty());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_ACCOUNTS, KEY_CONFIRMED);
        if (committed) {
            AuditLog.append(context, AuditEvent.FRP_CHANGED,
                    context.getString(R.string.audit_frp_accounts_saved, normalized.size()));
        }
        return committed;
    }

    /**
     * Confirms the stored, unconfirmed accounts. {@code expected} must equal them
     * exactly, so a confirmation can never approve a list the administrator did not see.
     */
    static synchronized boolean confirmAccounts(Context context, List<String> expected) {
        List<String> stored = readAccounts(context);
        if (stored == null || stored.isEmpty() || !stored.equals(FactoryResetProtection.normalize(expected))) {
            return false;
        }
        SharedPreferences preferences = prefs(context);
        boolean committed = DurablePreferences.commit(preferences,
                preferences.edit().putBoolean(KEY_CONFIRMED, true), KEY_CONFIRMED);
        if (committed) {
            AuditLog.append(context, AuditEvent.FRP_CHANGED,
                    context.getString(R.string.audit_frp_accounts_confirmed, stored.size()));
        }
        return committed;
    }

    /**
     * Records the accounts named in a local provisioning payload, unconfirmed. A
     * malformed list is refused and audited. Provisioning still completes, because
     * a half-set-up device is worse than one without FRP, and the console shows the gap.
     */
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
            setAccounts(context, FactoryResetProtection.parseAccounts(raw), false);
        } catch (IllegalArgumentException invalid) {
            AuditLog.append(context, AuditEvent.FRP_UNVERIFIED,
                    context.getString(R.string.audit_frp_provisioning_invalid));
        }
    }

    /**
     * Runs one reconciliation on the policy thread and records it. Returns the
     * result so the pass can decide whether it faults protection.
     */
    static FactoryResetProtection.Result reconcile(Context context, DevicePolicyManager dpm, ComponentName admin) {
        return reconcile(context, Build.VERSION.SDK_INT, FactoryResetProtection.android(dpm, admin));
    }

    static FactoryResetProtection.Result reconcile(Context context, int sdk, FactoryResetProtection.Gateway gateway) {
        List<String> accounts = readAccounts(context);
        boolean previouslyApplied = wasAppliedOnDevice(context);
        FactoryResetProtection.Result result = accounts == null
                ? new FactoryResetProtection.Result(
                        FactoryResetProtection.Outcome.FAILED, "stored-accounts-unreadable", previouslyApplied)
                : FactoryResetProtection.reconcile(sdk, accounts, isConfirmed(context), previouslyApplied,
                        gateway, () -> markAttempt(context));
        if (!record(context, result)) {
            return new FactoryResetProtection.Result(FactoryResetProtection.Outcome.FAILED,
                    "record-write-failed", result.appliedOnDevice(), result.onDevice());
        }
        return result;
    }

    /** Written before any FRP write, so a write that lands is never forgotten. */
    private static synchronized boolean markAttempt(Context context) {
        SharedPreferences preferences = prefs(context);
        return DurablePreferences.commit(preferences, preferences.edit().putBoolean(KEY_APPLIED, true), KEY_APPLIED);
    }

    /** The console sentence for the last recorded pass, in the current locale. */
    public static String readStatusText(Context context) {
        FactoryResetProtection.Outcome outcome = readLastOutcome(context);
        String detail = prefs(context).getString(KEY_DETAIL, "");
        if (outcome == FactoryResetProtection.Outcome.AWAITING_CONFIRMATION) {
            List<String> pending = readAccounts(context);
            detail = pending == null ? "" : String.join(", ", pending);
        }
        return FactoryResetProtectionLabels.statusText(context, outcome, readOnDevice(context).size(), detail);
    }

    private static synchronized boolean record(Context context, FactoryResetProtection.Result result) {
        FactoryResetProtection.Outcome previous = readLastOutcome(context);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putBoolean(KEY_APPLIED, result.appliedOnDevice())
                .putString(KEY_OUTCOME, result.outcome().name())
                .putString(KEY_DETAIL, result.detail());
        if (result.onDevice() != null) {
            editor.putString(KEY_ON_DEVICE, String.join(",", result.onDevice()));
        }
        boolean committed = DurablePreferences.commit(preferences, editor,
                KEY_APPLIED, KEY_OUTCOME, KEY_DETAIL, KEY_ON_DEVICE);
        // Audit transitions only: a pass runs on every boot and package change.
        // The event code is locale-neutral; the sentence is in the current locale.
        if (previous != result.outcome()) {
            boolean problem = result.outcome() == FactoryResetProtection.Outcome.FAILED
                    || result.outcome() == FactoryResetProtection.Outcome.UNSUPPORTED;
            AuditLog.append(context, problem ? AuditEvent.FRP_UNVERIFIED : AuditEvent.FRP_CHANGED,
                    context.getString(R.string.audit_frp_status, FactoryResetProtectionLabels.statusText(
                            context, result.outcome(),
                            result.onDevice() == null ? 0 : result.onDevice().size(), result.detail())));
        }
        return committed;
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
