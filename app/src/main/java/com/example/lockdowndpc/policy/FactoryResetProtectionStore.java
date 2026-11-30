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
 * The owner's factory reset protection accounts, and the last reconciliation.
 *
 * <p>Two ways in, both owner-controlled, and neither needs the on-device console:
 * <ul>
 *   <li>the {@value #PROVISIONING_EXTRA} admin extra of the QR provisioning
 *       payload ({@code tools/provisioning_payload.py --frp-account}), read once,
 *       when local provisioning completes;</li>
 *   <li>{@link AuthorizedPolicyWriter#setFactoryResetProtectionAccounts}, which
 *       needs a live local administrator session. That is the entry point for the
 *       console and for the authenticated ADB shell configuration path.</li>
 * </ul>
 * The values are account IDs, not credentials, so a preference file is the right
 * home for them.
 */
public final class FactoryResetProtectionStore {
    public static final String PROVISIONING_EXTRA = "dg.frp.accounts";

    private static final String TAG = "FrpStore";
    private static final String PREFS = "factory_reset_protection";
    private static final String KEY_ACCOUNTS = "accounts";
    private static final String KEY_APPLIED = "applied";
    private static final String KEY_OUTCOME = "outcome";
    private static final String KEY_DETAIL = "detail";

    private FactoryResetProtectionStore() {}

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

    public static synchronized boolean wasAppliedOnDevice(Context context) {
        return prefs(context).getBoolean(KEY_APPLIED, false);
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

    /** Package-private: callers go through {@link AuthorizedPolicyWriter} or provisioning. */
    static synchronized boolean setAccounts(Context context, List<String> accounts) {
        List<String> normalized = FactoryResetProtection.normalize(accounts);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_ACCOUNTS, String.join(",", normalized));
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_ACCOUNTS);
        if (committed) {
            AuditLog.append(context, AuditEvent.FRP_CHANGED,
                    context.getString(R.string.audit_frp_accounts_saved, normalized.size()));
        }
        return committed;
    }

    /**
     * Records the accounts named in a local provisioning payload. A malformed list
     * is refused and audited. Provisioning still completes, because a half-set-up
     * device is worse than one without FRP, and the console shows the gap.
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
            setAccounts(context, FactoryResetProtection.parseAccounts(raw));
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
        FactoryResetProtection.Result result;
        if (accounts == null) {
            result = new FactoryResetProtection.Result(
                    FactoryResetProtection.Outcome.FAILED, "stored-accounts-unreadable", wasAppliedOnDevice(context));
        } else {
            result = FactoryResetProtection.reconcile(sdk, accounts, wasAppliedOnDevice(context), gateway);
        }
        record(context, result, accounts == null ? 0 : accounts.size());
        return result;
    }

    /** The console sentence for the last recorded pass, in the current locale. */
    public static String readStatusText(Context context) {
        List<String> accounts = readAccounts(context);
        String detail = prefs(context).getString(KEY_DETAIL, "");
        return FactoryResetProtectionLabels.statusText(context, readLastOutcome(context),
                accounts == null ? 0 : accounts.size(), detail);
    }

    private static synchronized void record(Context context, FactoryResetProtection.Result result, int accounts) {
        FactoryResetProtection.Outcome previous = readLastOutcome(context);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putBoolean(KEY_APPLIED, result.appliedOnDevice())
                .putString(KEY_OUTCOME, result.outcome().name())
                .putString(KEY_DETAIL, result.detail());
        DurablePreferences.commit(preferences, editor, KEY_APPLIED, KEY_OUTCOME, KEY_DETAIL);
        // Audit transitions only: a pass runs on every boot and package change.
        // The event code is locale-neutral; the sentence is in the current locale.
        if (previous != result.outcome()) {
            boolean problem = result.outcome() == FactoryResetProtection.Outcome.FAILED
                    || result.outcome() == FactoryResetProtection.Outcome.UNSUPPORTED;
            AuditLog.append(context, problem ? AuditEvent.FRP_UNVERIFIED : AuditEvent.FRP_CHANGED,
                    context.getString(R.string.audit_frp_status, FactoryResetProtectionLabels.statusText(
                            context, result.outcome(), accounts, result.detail())));
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
