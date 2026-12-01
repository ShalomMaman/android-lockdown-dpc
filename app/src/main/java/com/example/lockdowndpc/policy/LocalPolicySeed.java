package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;
import android.util.Log;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskProvisioningSeed;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.security.AdminPinStore;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Stores a whole local policy document carried by the provisioning QR code
 * ({@value #EXTRA}: base64url of the {@code localPolicy} JSON), once, on a freshly
 * provisioned device, so the provisioning compliance pass configures, filters and
 * locks the tablet with no tap after the scan.
 *
 * <p>It follows {@link KioskProvisioningSeed}: the only policy writes that hold no
 * administrator authority, so they run only on a device that was never administered
 * (Device Owner, local policy, no PIN yet, kiosk off, never seeded). The document is
 * validated in full by {@link LocalPolicyDocument#check}, the same schema and console
 * rules {@code apply-policy} uses, before anything is written. A malformed or unusable
 * document stops provisioning with its code on screen.
 *
 * <p>Sections whose console flow needs live device state or a running pass (home
 * filter, built-in exemptions, schedule, system-app opt-ins, a pause) are refused in
 * a QR code; set them afterwards with {@code apply-policy}. Everything else is stored
 * the way its console writer stores it, audited, and enforced by the provisioning pass,
 * except FRP accounts, which wait for confirmation as with {@code --frp-account}.
 */
public final class LocalPolicySeed {
    private static final String TAG = "LocalPolicySeed";
    public static final String EXTRA = "dg.policy";
    private static final String PREFS = "local_policy_provisioning";
    private static final String KEY_SEEDED = "seeded";

    static final String EXTRAS_INVALID = "policy-provisioning-extras-invalid";
    static final String POLICY_INVALID = "policy-provisioning-invalid";
    static final String UNSUPPORTED = "policy-provisioning-unsupported";
    static final String SAVE_FAILED = "policy-provisioning-save-failed";

    private LocalPolicySeed() {}

    /** Reads the admin-extras bundle of a provisioning intent and seeds from it. */
    public static KioskProvisioningSeed.Result seedFrom(Context context, Intent provisioningIntent) {
        PersistableBundle extras;
        try {
            extras = provisioningIntent == null ? null : IntentCompat.getParcelableExtra(
                    provisioningIntent, DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
                    PersistableBundle.class);
        } catch (RuntimeException unreadable) {
            return KioskProvisioningSeed.Result.refusedWith(EXTRAS_INVALID + ":unreadable");
        }
        if (extras == null || !extras.containsKey(EXTRA)) {
            return KioskProvisioningSeed.Result.none();
        }
        String encoded;
        try {
            encoded = extras.getString(EXTRA);
        } catch (RuntimeException wrongType) {
            encoded = null;
        }
        if (encoded == null) {
            // Present but not a string: refused, never silently ignored.
            return KioskProvisioningSeed.Result.refusedWith(EXTRAS_INVALID + ":type");
        }
        for (String key : extras.keySet()) {
            if (key.startsWith(com.example.lockdowndpc.kiosk.KioskProvisioningExtras.PREFIX)) {
                // One source for the kiosk: the document.
                return KioskProvisioningSeed.Result.refusedWith(EXTRAS_INVALID + ":kiosk-twice");
            }
        }
        byte[] json;
        try {
            json = Base64.getUrlDecoder().decode(encoded.trim());
        } catch (IllegalArgumentException invalid) {
            return KioskProvisioningSeed.Result.refusedWith(EXTRAS_INVALID + ":base64");
        }
        return seed(context, json);
    }

    public static synchronized KioskProvisioningSeed.Result seed(Context context, byte[] json) {
        try {
            return seedChecked(context, json);
        } catch (RuntimeException unexpected) {
            // Provisioning must stop with a code, never crash.
            Log.w(TAG, "policy-provisioning-seed-failed", unexpected);
            return KioskProvisioningSeed.Result.refusedWith(SAVE_FAILED + ":" + unexpected.getClass().getSimpleName());
        }
    }

    private static KioskProvisioningSeed.Result seedChecked(Context context, byte[] json) {
        Context app = context.getApplicationContext();
        SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (prefs.getBoolean(KEY_SEEDED, false)) {
            return KioskProvisioningSeed.Result.skipped();
        }
        DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())
                || !ManagementModeStore.read(app).usesLocalPolicy()
                || AdminPinStore.hasPin(app)
                || KioskConfigStore.readState(app) != KioskState.OFF) {
            // Never overwrite a device someone has already administered.
            Log.w(TAG, "policy-provisioning-seed-skipped");
            return KioskProvisioningSeed.Result.skipped();
        }
        LocalPolicyDocument.Checked checked = LocalPolicyDocument.check(app, json);
        if (!checked.getValid()) {
            String first = checked.errors.isEmpty() ? "invalid" : checked.errors.get(0);
            return KioskProvisioningSeed.Result.refusedWith(POLICY_INVALID + ":" + first);
        }
        LocalPolicyDocument.Plan plan = checked.plan;
        LocalPolicySettings.Plan settings = plan.settings;
        String unsupported = settings.homeFilter != null ? "homeFilter"
                : settings.exemptions != null ? "builtInExemptions"
                : settings.scheduleEnabled != null ? "schedule"
                : Boolean.FALSE.equals(settings.protection) ? "protection"
                : plan.apps != null && plan.apps.systemSelection != null ? "apps.systemSelection"
                : null;
        if (unsupported != null) {
            return KioskProvisioningSeed.Result.refusedWith(UNSUPPORTED + ":" + unsupported);
        }
        String failed;
        try {
            failed = store(app, plan);
        } finally {
            if (settings.wifi != null) {
                settings.wifi.wipe();
            }
        }
        if (failed != null) {
            return KioskProvisioningSeed.Result.refusedWith(SAVE_FAILED + ":" + failed);
        }
        if (!prefs.edit().putBoolean(KEY_SEEDED, true).commit()) {
            Log.w(TAG, "policy-provisioning-seed-marker-not-saved");
        }
        AuditLog.append(app, AuditEvent.POLICY_ALLOWLIST_SAVED, app.getString(R.string.audit_policy_provisioned));
        return KioskProvisioningSeed.Result.seeded();
    }

    /** Stores each section the way its console writer does; null, or the section that failed. */
    private static String store(Context app, LocalPolicyDocument.Plan plan) {
        LocalPolicySettings.Plan settings = plan.settings;
        if (Boolean.FALSE.equals(plan.light) && !LightProfileStore.write(app, false)) {
            return "profile";
        }
        if (plan.filter != null) {
            if (!FamilyFilterStore.write(app, plan.filter.familyDns)) {
                return "filter";
            }
            if (plan.filter.tailscale != null && plan.filter.familyDns.enabled()
                    && !FamilyFilterStore.installDnsOnlyRoute(app, plan.filter.tailscale)) {
                return "filter.tailscale";
            }
        }
        if (Boolean.TRUE.equals(plan.light) && !LightProfileStore.write(app, true)) {
            return "profile";
        }
        for (Map.Entry<SystemPolicyControl, Boolean> control : settings.controls.entrySet()) {
            if (!SystemPolicyStore.setRequested(app, control.getKey(), control.getValue())) {
                return "systemControls";
            }
            AuditLog.append(app, AuditEvent.SYSTEM_POLICY_CHANGED, app.getString(
                    R.string.audit_system_policy_changed, control.getKey().storageKey() + "=" + control.getValue()));
        }
        for (Map.Entry<String, Set<String>> pins : settings.pins.entrySet()) {
            if (!AllowedAppsStore.setManagementCertificatePins(app, pins.getKey(), pins.getValue())) {
                return "managementPins";
            }
        }
        // The classroom switches, as the console stores them (the classroom QR extras do the same).
        if (plan.classroom != null) {
            LocalPolicyDocument.ClassroomPlan classroom = plan.classroom;
            if (classroom.deviceName != null && !ClassroomStore.setDeviceName(app, classroom.deviceName)) {
                return "classroom";
            }
            com.example.lockdowndpc.classroom.SessionReset reset =
                    classroom.sessionReset(ClassroomStore.readSessionReset(app));
            if (!ClassroomStore.setSessionReset(app, reset)) {
                return "classroom";
            }
            if (classroom.schoolHours != null && !ClassroomStore.setSchoolHours(app, classroom.schoolHours)) {
                return "classroom";
            }
        }
        // setup.deferHides first: the provisioning pass that follows is the one it governs.
        if (settings.setupDeferHides != null && !SetupPolicyStore.setDefersHides(app, settings.setupDeferHides)) {
            return "setup";
        }
        if (settings.updateWindow != null && !SystemUpdateWindowStore.setWindow(app, settings.updateWindow)) {
            return "systemUpdateWindow";
        }
        // FRP accounts from a QR code wait for confirmation, as with --frp-account: a
        // mistyped ID would lock the owner out after a reset. Applying the same
        // document over ADB (or `dg.py apply`) confirms them.
        if (settings.frpAccounts != null && !FactoryResetProtectionStore.setAccounts(app, settings.frpAccounts, false)) {
            return "frp";
        }
        if (plan.apps != null && !storeApps(app, plan.apps)) {
            return "apps";
        }
        // The QR code's Wi-Fi networks, saved as the Device Owner's own. A platform that
        // will not save one does not stop setup: health reports it, and the tablet keeps
        // the network it joined.
        if (settings.wifi != null) {
            try {
                String wifi = com.example.lockdowndpc.wifi.WifiNetworks.apply(app, settings.wifi);
                if (wifi != null) {
                    Log.w(TAG, wifi);
                }
            } catch (RuntimeException unexpected) {
                Log.w(TAG, "wifi:failed:" + unexpected.getClass().getSimpleName());
            }
        }
        // The seed runs on the main thread during setup. Android 13 and later keep the
        // language in the platform, set without touching the screen; earlier releases
        // would recreate the setup screen mid-pass, so there the language is left to
        // `apply-policy` after enrolment.
        if (settings.locale != null) {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                if (!LocalPolicySettings.applyLocale(app, settings.locale)) {
                    Log.w(TAG, "policy-provisioning-locale-unverified");
                }
            } else {
                Log.w(TAG, "policy-provisioning-locale-deferred");
            }
        }
        if (plan.kiosk != null && plan.kiosk.config.mode() != KioskMode.OFF
                && !KioskProvisioningSeed.store(app, plan.kiosk.config, plan.kiosk.presentation,
                        !Boolean.FALSE.equals(plan.kiosk.locked))) {
            return "kiosk";
        }
        return null;
    }

    /** The app section as {@code AuthorizedPolicyWriter.setAppSection} stores it. */
    private static boolean storeApps(Context app, LocalPolicyDocument.AppsPlan apps) {
        Set<String> managed = new HashSet<>(AllowedAppsStore.getManagedPackages(app));
        for (String packageName : apps.selection) {
            if (!LocalPolicyDocument.isSystemPackage(app, packageName)) {
                managed.add(packageName);
            }
        }
        return AllowedAppsStore.setProtectionMode(app, apps.mode)
                && AllowedAppsStore.setAllowedPackages(app, apps.selection, managed,
                        AllowedAppsStore.getAdminSelectedSystemPackages(app))
                && (apps.playCompatibility == null
                        || PlayStoreCompatibilityStore.setEnabled(app, apps.playCompatibility));
    }
}
