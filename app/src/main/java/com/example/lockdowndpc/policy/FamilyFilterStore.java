package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.PersistableBundle;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.security.DurablePreferences;

/**
 * The light family filter's settings and the last reconciliation.
 *
 * <p>Ways in, all owner-controlled:
 * <ul>
 *   <li>the {@value #PROVISIONING_EXTRA} admin extra of the QR payload
 *       ({@code tools/provisioning_payload.py --family-dns adult|family|HOST}), so a
 *       phone comes up filtered straight from the setup wizard;</li>
 *   <li>the {@code filter.familyDns} section of the local policy document (ADB
 *       {@code apply-policy});</li>
 *   <li>{@link AuthorizedPolicyWriter#setFamilyFilter} with a console session or a
 *       PIN-proven shell call.</li>
 * </ul>
 */
public final class FamilyFilterStore {
    public static final String PROVISIONING_EXTRA = "dg.filter.familyDns";

    private static final String PREFS = "family_filter";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_HOST = "host";
    private static final String KEY_MAC_DNS = "mac_dns";
    private static final String KEY_ON_MAC_DOWN = "on_mac_down";
    private static final String KEY_APPLIED = "applied";
    private static final String KEY_OUTCOME = "outcome";
    private static final String KEY_DETAIL = "detail";
    private static final String KEY_INSTALLED_PRIVATE_DNS = "installed_private_dns";
    private static final String KEY_INSTALLING_PRIVATE_DNS = "installing_private_dns";
    private static final String KEY_PENDING_PRIVATE_DNS = "pending_private_dns";

    private FamilyFilterStore() {}

    public static synchronized FamilyFilter.Settings read(Context context) {
        SharedPreferences prefs = prefs(context);
        try {
            return new FamilyFilter.Settings(prefs.getBoolean(KEY_ENABLED, false),
                    prefs.getString(KEY_HOST, FamilyFilter.DEFAULT_HOST),
                    prefs.getString(KEY_MAC_DNS, ""),
                    FamilyFilter.OnMacDown.parse(prefs.getString(KEY_ON_MAC_DOWN, null)));
        } catch (IllegalArgumentException corrupt) {
            // An unreadable value keeps the filter on with the public default resolver
            // (never off, never through an unknown Mac), and the pass reports it.
            return new FamilyFilter.Settings(prefs.getBoolean(KEY_ENABLED, false), FamilyFilter.DEFAULT_HOST);
        }
    }

    /** Whether the stored settings parse. When they don't, {@link #read} falls back and the pass faults. */
    public static synchronized boolean isReadable(Context context) {
        SharedPreferences prefs = prefs(context);
        try {
            new FamilyFilter.Settings(prefs.getBoolean(KEY_ENABLED, false),
                    prefs.getString(KEY_HOST, FamilyFilter.DEFAULT_HOST), prefs.getString(KEY_MAC_DNS, ""),
                    FamilyFilter.OnMacDown.parse(prefs.getString(KEY_ON_MAC_DOWN, null)));
            return true;
        } catch (IllegalArgumentException corrupt) {
            return false;
        }
    }

    /** Whether the filter is asked to be on, which is what raises {@link FamilyFilter#FLOOR}. */
    public static boolean isEnabled(Context context) {
        return read(context).enabled();
    }

    public static synchronized boolean wasAppliedOnDevice(Context context) {
        return prefs(context).getBoolean(KEY_APPLIED, false);
    }

    public static synchronized FamilyFilter.Outcome readLastOutcome(Context context) {
        String stored = prefs(context).getString(KEY_OUTCOME, null);
        try {
            return stored == null ? FamilyFilter.Outcome.NOT_CONFIGURED : FamilyFilter.Outcome.valueOf(stored);
        } catch (IllegalArgumentException unknown) {
            return FamilyFilter.Outcome.FAILED;
        }
    }

    public static synchronized String readLastDetail(Context context) {
        return prefs(context).getString(KEY_DETAIL, "");
    }

    /** Package-private: callers go through {@link AuthorizedPolicyWriter} or provisioning. */
    static synchronized boolean write(Context context, FamilyFilter.Settings settings) {
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putBoolean(KEY_ENABLED, settings.enabled())
                .putString(KEY_HOST, settings.host())
                .putString(KEY_MAC_DNS, settings.macDns())
                .putString(KEY_ON_MAC_DOWN, settings.onMacDown().name());
        boolean committed = DurablePreferences.commit(preferences, editor,
                KEY_ENABLED, KEY_HOST, KEY_MAC_DNS, KEY_ON_MAC_DOWN);
        if (committed) {
            AuditLog.append(context, AuditEvent.FAMILY_FILTER_CHANGED, settings.enabled()
                    ? context.getString(R.string.audit_family_filter_on,
                            FactoryResetProtectionLabels.isolate(settings.host()))
                    : context.getString(R.string.audit_family_filter_off));
        }
        return committed;
    }

    /**
     * Stores what a committed fleet policy carries. Every remote pass re-projects, so
     * an unchanged value is not written again and is not audited again.
     */
    static synchronized boolean projectRemote(Context context, FamilyFilter.Settings settings) {
        if (isReadable(context) && read(context).equals(settings)) {
            return true;
        }
        return write(context, settings);
    }

    static synchronized boolean beginNetworkOff(Context context, DevicePolicyManager dpm, ComponentName admin) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || pendingPrivateDnsHost(context) != null) return true;
        SharedPreferences preferences = prefs(context);
        String installed = preferences.getString(KEY_INSTALLED_PRIVATE_DNS, null);
        String current = dpm.getGlobalPrivateDnsHost(admin);
        boolean provider = dpm.getGlobalPrivateDnsMode(admin) == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        String attempt = preferences.getString(KEY_INSTALLING_PRIVATE_DNS, null);
        if (provider && attempt != null && attempt.equalsIgnoreCase(current)) installed = attempt;
        if (installed == null) {
            if (!provider || !FamilyFilter.DEFAULT_HOST.equalsIgnoreCase(current)) return true;
            installed = current;
        }
        if (!installed.equalsIgnoreCase(current)) return true;
        return DurablePreferences.commit(preferences,
                preferences.edit().putString(KEY_PENDING_PRIVATE_DNS, installed), KEY_PENDING_PRIVATE_DNS);
    }

    static synchronized String pendingPrivateDnsHost(Context context) {
        return prefs(context).getString(KEY_PENDING_PRIVATE_DNS, null);
    }

    static synchronized boolean finishNetworkOff(Context context, String liveHost) {
        SharedPreferences preferences = prefs(context);
        if (!preferences.contains(KEY_PENDING_PRIVATE_DNS)) return true;
        SharedPreferences.Editor editor = preferences.edit().remove(KEY_PENDING_PRIVATE_DNS);
        String installed = preferences.getString(KEY_INSTALLED_PRIVATE_DNS, null);
        if (installed != null && !installed.equalsIgnoreCase(liveHost)) editor.remove(KEY_INSTALLED_PRIVATE_DNS);
        String attempt = preferences.getString(KEY_INSTALLING_PRIVATE_DNS, null);
        if (attempt != null && !attempt.equalsIgnoreCase(liveHost)) editor.remove(KEY_INSTALLING_PRIVATE_DNS);
        return DurablePreferences.commit(preferences, editor, KEY_PENDING_PRIVATE_DNS, KEY_INSTALLED_PRIVATE_DNS,
                KEY_INSTALLING_PRIVATE_DNS);
    }

    static synchronized int installPrivateDnsPin(Context context, DevicePolicyManager dpm, ComponentName admin,
                                                  String host) {
        boolean provider = dpm.getGlobalPrivateDnsMode(admin) == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        String current = dpm.getGlobalPrivateDnsHost(admin);
        if (provider && host.equalsIgnoreCase(current)) {
            return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        }
        // A crash between the Android write and our readback leaves an intent, which
        // is attributable only if Android now reports that provider as active.
        SharedPreferences preferences = prefs(context);
        String attempt = preferences.getString(KEY_INSTALLING_PRIVATE_DNS, null);
        SharedPreferences.Editor prepare = preferences.edit().putString(KEY_INSTALLING_PRIVATE_DNS, host);
        if (provider && attempt != null && attempt.equalsIgnoreCase(current)) {
            prepare.putString(KEY_INSTALLED_PRIVATE_DNS, attempt);
        }
        if (!DurablePreferences.commit(preferences, prepare, KEY_INSTALLING_PRIVATE_DNS, KEY_INSTALLED_PRIVATE_DNS)) {
            return DevicePolicyManager.PRIVATE_DNS_SET_ERROR_FAILURE_SETTING;
        }
        int result = dpm.setGlobalPrivateDnsModeSpecifiedHost(admin, host);
        SharedPreferences.Editor finish = preferences.edit().remove(KEY_INSTALLING_PRIVATE_DNS);
        String readback = dpm.getGlobalPrivateDnsHost(admin);
        if (dpm.getGlobalPrivateDnsMode(admin) == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME
                && host.equalsIgnoreCase(readback)) {
            finish.putString(KEY_INSTALLED_PRIVATE_DNS, readback);
        }
        if (!DurablePreferences.commit(preferences, finish, KEY_INSTALLING_PRIVATE_DNS, KEY_INSTALLED_PRIVATE_DNS)) {
            return DevicePolicyManager.PRIVATE_DNS_SET_ERROR_FAILURE_SETTING;
        }
        return result;
    }

    static synchronized int setPrivateDnsAutomatic(Context context, DevicePolicyManager dpm, ComponentName admin) {
        int result = dpm.setGlobalPrivateDnsModeOpportunistic(admin);
        if (result != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) return result;
        SharedPreferences preferences = prefs(context);
        String installed = preferences.getString(KEY_INSTALLED_PRIVATE_DNS, null);
        String attempt = preferences.getString(KEY_INSTALLING_PRIVATE_DNS, null);
        if (installed == null && attempt == null) return result;
        String current = dpm.getGlobalPrivateDnsHost(admin);
        SharedPreferences.Editor editor = preferences.edit();
        if (installed != null && !installed.equalsIgnoreCase(current)) editor.remove(KEY_INSTALLED_PRIVATE_DNS);
        if (attempt != null && !attempt.equalsIgnoreCase(current)) editor.remove(KEY_INSTALLING_PRIVATE_DNS);
        if (!DurablePreferences.commit(preferences, editor, KEY_INSTALLED_PRIVATE_DNS, KEY_INSTALLING_PRIVATE_DNS)) {
            return DevicePolicyManager.PRIVATE_DNS_SET_ERROR_FAILURE_SETTING;
        }
        return result;
    }

    /** Records the filter named in a local provisioning payload. A malformed value is ignored and audited. */
    public static void recordFromProvisioning(Context context, Intent intent) {
        PersistableBundle extras = intent == null ? null : IntentCompat.getParcelableExtra(intent,
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, PersistableBundle.class);
        if (extras == null) {
            return;
        }
        recordProvisioning(context, extras.getString(PROVISIONING_EXTRA), extras.getString("dg.filter.macDns"),
                extras.getString("dg.filter.onMacDown"), extras.getString("dg.filter.tailnet"),
                extras.getString("dg.filter.loginUrl"), extras.getString("dg.filter.org"),
                extras.getString("dg.filter.vpnSigner"));
    }

    /**
     * Stores the DNS-only Tailscale route as the home filter, enabled. Only when no
     * home filter is configured yet, or the same route is: a full (proxy) filter, a
     * different route and any teardown stay with the console's home filter screen.
     *
     * @return whether the stored home filter is now exactly this route, enabled
     */
    static synchronized boolean installDnsOnlyRoute(Context context, HomeFilterPolicy.Config route) {
        if (!route.dnsOnly()) {
            return false;
        }
        HomeFilterPolicy.Settings current = HomeFilterStore.read(context);
        if (current.configured()) {
            return current.enabled() && route.equals(current.config());
        }
        HomeFilterStore.write(context, new HomeFilterPolicy.Settings(route, true, null, false));
        AuditLog.append(context, AuditEvent.HOME_FILTER_CHANGED,
                context.getString(R.string.audit_family_filter_route_set));
        return true;
    }

    static void recordProvisioningValue(Context context, String raw) {
        recordProvisioning(context, raw, null, null, null, null, null, null);
    }

    /**
     * The full provisioning form: the filter, the Mac's tailnet DNS and outage
     * behaviour, and the Tailscale route. Each value is optional.
     */
    static void recordProvisioning(Context context, String raw, String macDns, String onMacDown,
                                   String tailnet, String loginUrl, String organization, String vpnSigner) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            FamilyFilter.Settings parsed = FamilyFilter.parseProvisioning(raw);
            FamilyFilter.Settings settings = new FamilyFilter.Settings(parsed.enabled(), parsed.host(),
                    macDns, FamilyFilter.OnMacDown.parse(onMacDown));
            HomeFilterPolicy.Config route = tailnet == null || tailnet.isBlank() ? null
                    : FamilyFilter.tailscaleRoute(tailnet, loginUrl, organization, vpnSigner);
            write(context, settings);
            if (route != null && settings.enabled()) {
                installDnsOnlyRoute(context, route);
            }
        } catch (IllegalArgumentException invalid) {
            AuditLog.append(context, AuditEvent.FAMILY_FILTER_UNVERIFIED,
                    context.getString(R.string.audit_family_filter_provisioning_invalid));
        }
    }

    static FamilyFilter.Result reconcile(Context context, DevicePolicyManager dpm, ComponentName admin,
                                         FamilyFilter.HomeFilterMode homeFilter, boolean deferPrivateDnsClear) {
        return reconcile(context, Build.VERSION.SDK_INT, homeFilter,
                FamilyFilter.android(dpm, admin, context.getPackageManager(), context), deferPrivateDnsClear);
    }

    static FamilyFilter.Result reconcile(Context context, int sdk, boolean homeFilterOn, FamilyFilter.Gateway gateway) {
        return reconcile(context, sdk,
                homeFilterOn ? FamilyFilter.HomeFilterMode.FULL : FamilyFilter.HomeFilterMode.OFF, gateway);
    }

    static FamilyFilter.Result reconcile(Context context, int sdk, FamilyFilter.HomeFilterMode homeFilter,
                                         FamilyFilter.Gateway gateway) {
        return reconcile(context, sdk, homeFilter, gateway, false);
    }

    private static FamilyFilter.Result reconcile(Context context, int sdk, FamilyFilter.HomeFilterMode homeFilter,
                                                 FamilyFilter.Gateway gateway, boolean deferPrivateDnsClear) {
        FamilyFilter.Result result = FamilyFilter.reconcile(sdk, read(context), wasAppliedOnDevice(context),
                homeFilter, gateway, () -> markAttempt(context), deferPrivateDnsClear);
        if (!isReadable(context)) {
            // Applied with the safe fallback settings, but never silently.
            result = new FamilyFilter.Result(FamilyFilter.Outcome.FAILED, "stored-settings-unreadable", true,
                    result.appliedOnDevice());
        }
        if (!record(context, result)) {
            return new FamilyFilter.Result(FamilyFilter.Outcome.FAILED, "record-write-failed", true,
                    result.appliedOnDevice());
        }
        return result;
    }

    private static synchronized boolean markAttempt(Context context) {
        SharedPreferences preferences = prefs(context);
        return DurablePreferences.commit(preferences, preferences.edit().putBoolean(KEY_APPLIED, true), KEY_APPLIED);
    }

    private static synchronized boolean record(Context context, FamilyFilter.Result result) {
        FamilyFilter.Outcome previous = readLastOutcome(context);
        SharedPreferences preferences = prefs(context);
        SharedPreferences.Editor editor = preferences.edit()
                .putBoolean(KEY_APPLIED, result.appliedOnDevice())
                .putString(KEY_OUTCOME, result.outcome().name())
                .putString(KEY_DETAIL, result.detail());
        boolean committed = DurablePreferences.commit(preferences, editor, KEY_APPLIED, KEY_OUTCOME, KEY_DETAIL);
        if (previous != result.outcome()) {
            AuditLog.append(context, result.fault() ? AuditEvent.FAMILY_FILTER_UNVERIFIED
                            : AuditEvent.FAMILY_FILTER_CHANGED,
                    context.getString(R.string.audit_family_filter_status,
                            FamilyFilterLabels.statusText(context, result.outcome(), result.detail())));
        }
        return committed;
    }

    /** The console sentence for the last pass, in the current locale. */
    public static String readStatusText(Context context) {
        return FamilyFilterLabels.statusText(context, readLastOutcome(context), readLastDetail(context));
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
