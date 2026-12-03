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

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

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
    /** Every Private DNS provider this app pinned; absent on a device whose pins predate the record. */
    private static final String KEY_OWNED_PINS = "owned_private_dns";
    /** A network-off whose Private DNS release has not been read back yet. */
    private static final String KEY_NETWORK_OFF = "network_off_pending";
    /** A pin written while a network-off is pending; that pass cannot end the obligation. */
    private static final String KEY_PIN_WRITTEN = "network_off_pin_written";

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

    /**
     * Records, before Private DNS is pinned to {@code host}, that this app installs
     * that provider. Both filters pin through here.
     */
    static synchronized boolean recordOwnedPin(Context context, String host) {
        SharedPreferences preferences = prefs(context);
        Set<String> recorded = preferences.getStringSet(KEY_OWNED_PINS, null);
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        boolean pending = preferences.getBoolean(KEY_NETWORK_OFF, false);
        if (recorded != null && recorded.contains(normalized)) {
            // A write while a network-off is pending is marked, so only a later pass that
            // finds the pin without writing it can end the obligation.
            return !pending || preferences.getBoolean(KEY_PIN_WRITTEN, false) || DurablePreferences.commit(
                    preferences, preferences.edit().putBoolean(KEY_PIN_WRITTEN, true), KEY_PIN_WRITTEN);
        }
        Set<String> owned = new HashSet<>();
        if (recorded == null) {
            // Pins from before the record may still be on the device. The built-in
            // providers stay this app's until Android accepts a recorded pin.
            owned.add(FamilyFilter.LEGACY_PINS);
        } else {
            owned.addAll(recorded);
        }
        owned.add(normalized);
        SharedPreferences.Editor editor = preferences.edit().putStringSet(KEY_OWNED_PINS, owned);
        if (pending) editor.putBoolean(KEY_PIN_WRITTEN, true);
        return DurablePreferences.commit(preferences, editor, KEY_OWNED_PINS, KEY_PIN_WRITTEN);
    }

    /**
     * After a pass finds {@code host} pinned without writing it: any older pin has
     * been replaced, so the built-in providers no longer count as this app's by
     * default. The pass that wrote the pin keeps them, as does a failed write.
     */
    static synchronized void pinAccepted(Context context, String host) {
        SharedPreferences preferences = prefs(context);
        Set<String> recorded = preferences.getStringSet(KEY_OWNED_PINS, null);
        if (recorded == null || !recorded.contains(FamilyFilter.LEGACY_PINS)
                || !recorded.contains(host.trim().toLowerCase(Locale.ROOT))) {
            return;
        }
        Set<String> owned = new HashSet<>(recorded);
        owned.remove(FamilyFilter.LEGACY_PINS);
        DurablePreferences.commit(preferences, preferences.edit().putStringSet(KEY_OWNED_PINS, owned),
                KEY_OWNED_PINS);
    }

    /**
     * Records that a network-off owes a Private DNS release. The remote projection
     * calls it before the pass changes anything, so the obligation survives an
     * interrupted pass and a replacement policy.
     *
     * <p>On a device whose pins predate the ownership record, the family filter's saved
     * host, when the filter was applied, is recorded as this app's here: before the
     * projection replaces the saved settings, and alongside the built-in providers.
     */
    static synchronized boolean beginNetworkOff(Context context) {
        SharedPreferences preferences = prefs(context);
        if (preferences.getBoolean(KEY_NETWORK_OFF, false)) return true;
        SharedPreferences.Editor editor = preferences.edit().putBoolean(KEY_NETWORK_OFF, true);
        if (preferences.getStringSet(KEY_OWNED_PINS, null) == null && wasAppliedOnDevice(context)
                && isReadable(context)) {
            Set<String> owned = new HashSet<>();
            owned.add(FamilyFilter.LEGACY_PINS);
            owned.add(read(context).host().trim().toLowerCase(Locale.ROOT));
            editor.putStringSet(KEY_OWNED_PINS, owned);
        }
        return DurablePreferences.commit(preferences, editor, KEY_NETWORK_OFF, KEY_OWNED_PINS);
    }

    static synchronized boolean networkOffPending(Context context) {
        return prefs(context).getBoolean(KEY_NETWORK_OFF, false);
    }

    /**
     * The Private DNS step of a pending network-off. The caller runs it only after a
     * verified home filter teardown with no home filter in force.
     *
     * <ul>
     *   <li>Family filter off: a provider this app pinned goes back to automatic and is
     *   read back as automatic with no stored provider. Another provider, and the off
     *   mode, are kept on purpose. An unknown mode is a failure.</li>
     *   <li>Family filter on again: settled only once its own pin reads back. Strict
     *   mode that names no provider is a failure.</li>
     * </ul>
     *
     * <p>The obligation and the ownership record end only on a later pass that finds
     * that state without writing anything: neither this release nor a pin written
     * since the last check (a replacement family filter's, say) ends it on the pass
     * that wrote it.
     *
     * @param mayEnd false while other evidence the obligation needs is missing
     * @return whether Private DNS is in its intended state now
     */
    static synchronized boolean finishNetworkOff(Context context, int sdk, FamilyFilter.Gateway gateway,
                                                 boolean mayEnd) {
        SharedPreferences preferences = prefs(context);
        if (!preferences.getBoolean(KEY_NETWORK_OFF, false)) return true;
        FamilyFilter.Settings family = read(context);
        Set<String> recorded = preferences.getStringSet(KEY_OWNED_PINS, null);
        FamilyFilter.Release release = sdk < FamilyFilter.MIN_SDK ? FamilyFilter.Release.SETTLED
                : family.enabled() ? FamilyFilter.takenOver(gateway, family.host())
                : FamilyFilter.releaseOwnedPin(gateway, host -> FamilyFilter.ownsPin(recorded, host));
        if (release == FamilyFilter.Release.FAILED) return false;
        if (preferences.getBoolean(KEY_PIN_WRITTEN, false)) {
            // A pin was written since the last check, for example by a replacement family
            // filter: read back, but not yet by a pass that did not write it. A marker
            // that cannot be cleared only delays the end by a pass.
            DurablePreferences.commit(preferences, preferences.edit().remove(KEY_PIN_WRITTEN), KEY_PIN_WRITTEN);
            return true;
        }
        if (release == FamilyFilter.Release.WRITTEN || !mayEnd) return true;
        SharedPreferences.Editor editor = preferences.edit().remove(KEY_NETWORK_OFF).remove(KEY_PIN_WRITTEN);
        if (!family.enabled() && (recorded == null || !recorded.isEmpty())) {
            // Read back twice with nothing of this app's in force. An empty record is not the legacy state.
            editor.putStringSet(KEY_OWNED_PINS, new HashSet<>());
        }
        return DurablePreferences.commit(preferences, editor, KEY_NETWORK_OFF, KEY_OWNED_PINS, KEY_PIN_WRITTEN);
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
                                         FamilyFilter.HomeFilterMode homeFilter) {
        return reconcile(context, Build.VERSION.SDK_INT, homeFilter, FamilyFilter.android(dpm, admin,
                context.getPackageManager(), host -> recordOwnedPin(context, host),
                host -> pinAccepted(context, host)));
    }

    static FamilyFilter.Result reconcile(Context context, int sdk, boolean homeFilterOn, FamilyFilter.Gateway gateway) {
        return reconcile(context, sdk,
                homeFilterOn ? FamilyFilter.HomeFilterMode.FULL : FamilyFilter.HomeFilterMode.OFF, gateway);
    }

    static FamilyFilter.Result reconcile(Context context, int sdk, FamilyFilter.HomeFilterMode homeFilter,
                                         FamilyFilter.Gateway gateway) {
        FamilyFilter.Result result = FamilyFilter.reconcile(sdk, read(context), wasAppliedOnDevice(context),
                homeFilter, gateway, () -> markAttempt(context), networkOffPending(context));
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
