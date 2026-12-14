package com.example.lockdowndpc.kiosk;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;
import android.util.Log;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AdminPinStore;

import java.util.Set;

/**
 * Stores the initial kiosk profile carried by a provisioning QR code, once, on
 * a freshly provisioned device, so the provisioning compliance pass (the same
 * verified pass every other policy change uses) locks the tablet straight into
 * the kiosk.
 *
 * <p>This is the only kiosk write that does not hold an administrator session,
 * so it is narrow on purpose. It runs only while all of these hold:
 * <ul>
 *   <li>this package is Device Owner and uses local policy;</li>
 *   <li>no administrator PIN exists yet: the device has never been administered;</li>
 *   <li>the kiosk is {@link KioskState#OFF};</li>
 *   <li>no earlier seed was recorded.</li>
 * </ul>
 * Otherwise it changes nothing. The QR code never carries a PIN; the console asks
 * for one at the first administrator entry (see docs/provisioning.md).
 */
public final class KioskProvisioningSeed {

    private static final String TAG = "KioskProvisioningSeed";
    private static final String PREFS = "kiosk_provisioning";
    private static final String KEY_SEEDED = "seeded";

    public enum Outcome {
        /** The QR code carries no kiosk profile. */
        NONE,
        /** The profile was stored; the next policy pass enforces it. */
        SEEDED,
        /** Not a first provisioning, or already seeded: nothing was changed. */
        SKIPPED,
        /** The profile is malformed or unusable. Provisioning must stop. */
        REFUSED
    }

    /** @param code a diagnostic code for {@link Outcome#REFUSED}, otherwise {@code ""} */
    public record Result(Outcome outcome, String code) {
        public boolean refused() {
            return outcome == Outcome.REFUSED;
        }

        static Result of(Outcome outcome) {
            return new Result(outcome, "");
        }

        static Result refused(String code) {
            return new Result(Outcome.REFUSED, code);
        }

        /** For the whole-policy seed ({@code LocalPolicySeed}), which shares these outcomes. */
        public static Result none() {
            return of(Outcome.NONE);
        }

        public static Result skipped() {
            return of(Outcome.SKIPPED);
        }

        public static Result seeded() {
            return of(Outcome.SEEDED);
        }

        public static Result refusedWith(String code) {
            return refused(code);
        }
    }

    static final String EXTRAS_INVALID = "kiosk-provisioning-extras-invalid";
    static final String CONFIG_INVALID = "kiosk-provisioning-config-invalid";
    static final String SAVE_FAILED = "kiosk-provisioning-save-failed";

    private KioskProvisioningSeed() {}

    /** Reads the admin-extras bundle of a provisioning intent and seeds from it. */
    public static Result seedFrom(Context context, Intent provisioningIntent) {
        PersistableBundle extras;
        try {
            extras = provisioningIntent == null ? null : IntentCompat.getParcelableExtra(
                    provisioningIntent, DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
                    PersistableBundle.class);
        } catch (RuntimeException unreadable) {
            return Result.refused(EXTRAS_INVALID + ":unreadable");
        }
        return seed(context, extras);
    }

    public static synchronized Result seed(Context context, PersistableBundle extras) {
        KioskProvisioningExtras.Parsed parsed = KioskProvisioningExtras.parse(source(extras));
        switch (parsed.status()) {
            case ABSENT -> {
                return Result.of(Outcome.NONE);
            }
            case INVALID -> {
                return Result.refused(EXTRAS_INVALID + ":" + parsed.error());
            }
            default -> { }
        }
        Context app = context.getApplicationContext();
        SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (prefs.getBoolean(KEY_SEEDED, false)) {
            return Result.of(Outcome.SKIPPED);
        }
        DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())
                || !ManagementModeStore.read(app).usesLocalPolicy()
                || AdminPinStore.hasPin(app)
                || KioskConfigStore.readState(app) != KioskState.OFF) {
            // Never overwrite a device someone has already administered.
            Log.w(TAG, "kiosk-provisioning-seed-skipped");
            return Result.of(Outcome.SKIPPED);
        }

        KioskConfig config = parsed.config();
        // App tiles are checked against this tablet like a single-app target:
        // a tile app must already be installed when the QR code is scanned.
        KioskConfigValidator.Validation validation = KioskController.validate(app, config);
        if (!validation.valid()) {
            String first = validation.errors().isEmpty() ? "invalid" : validation.errors().get(0);
            return Result.refused(CONFIG_INVALID + ":" + first);
        }
        if (!store(app, config, null, parsed.enter())) {
            return Result.refused(SAVE_FAILED);
        }
        if (!prefs.edit().putBoolean(KEY_SEEDED, true).commit()) {
            Log.w(TAG, "kiosk-provisioning-seed-marker-not-saved");
        }
        return Result.of(Outcome.SEEDED);
    }

    /**
     * Stores a validated profile (and, when given, its presentation) normalized,
     * exactly like {@code KioskController.requestConfigure}, armed or entered, and
     * audits it. Only for a first provisioning: the callers check that the device
     * was never administered.
     */
    public static synchronized boolean store(Context app, KioskConfig config, KioskPresentation presentation,
                                             boolean enter) {
        // App tiles are checked against this tablet like a single-app target.
        KioskConfigValidator.Validation validation = KioskController.validate(app, config);
        if (!validation.valid()) {
            return false;
        }
        KioskConfig stored = validation.sites() == null ? config : validation.sites().toConfig(config.navigation());
        if (presentation != null && !KioskConfigStore.writePresentation(app, presentation)) {
            return false;
        }
        KioskState state = enter ? KioskState.ACTIVE : KioskState.ARMED;
        if (!KioskConfigStore.writeConfig(app, stored, validation.normalizedSiteUrl(), state)) {
            return false;
        }
        KioskController.auditConfigured(app, config, validation);
        AuditLog.append(app, enter ? AuditEvent.KIOSK_STARTED : AuditEvent.KIOSK_CONFIGURED,
                app.getString(R.string.audit_kiosk_provisioned));
        return true;
    }

    private static KioskProvisioningExtras.Source source(PersistableBundle extras) {
        if (extras == null) {
            return null;
        }
        return new KioskProvisioningExtras.Source() {
            @Override
            public Set<String> keys() {
                return extras.keySet();
            }

            @Override
            @SuppressWarnings("deprecation")
            public Object get(String key) {
                return extras.get(key);
            }
        };
    }
}
