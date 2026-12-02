package com.example.lockdowndpc.wifi;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;
import android.util.Log;

import androidx.core.content.IntentCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskProvisioningSeed;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.wifi.WifiNetworkInstaller.State;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The Device Owner's own Wi-Fi networks: the provisioning network saved once from
 * the QR code, and their state read back by every policy pass.
 *
 * <p>Saving the QR code's network as this app's own configuration is what keeps
 * the tablet online after setup. The network Android joined during setup belongs
 * to whichever setup component saved it, and is deleted with that component when
 * the kiosk hides it ({@link WifiNetworkInstaller}).
 *
 * <p>No passphrase is stored, logged, audited or reported. It exists only in the
 * {@code char[]} parsed from the admin extras, and is wiped when the save returns.
 */
public final class WifiNetworks {
    private static final String TAG = "WifiNetworks";
    private static final String PREFS = "wifi_provisioning";
    private static final String KEY_SEEDED = "seeded";

    private static final String FSI = new String(Character.toChars(0x2068));
    private static final String PDI = new String(Character.toChars(0x2069));

    private WifiNetworks() {}

    /**
     * Saves the provisioning network from the admin extras, once. Returns a refusal
     * only for malformed extras (setup stops with the code, as for the kiosk seed);
     * a platform that will not save the network is recorded and reported, and setup
     * continues on the network Android already joined.
     */
    public static KioskProvisioningSeed.Result seedFromProvisioning(Context context, Intent intent) {
        Map<String, Object> extras;
        try {
            extras = adminExtras(intent);
        } catch (RuntimeException unreadable) {
            return KioskProvisioningSeed.Result.refusedWith(WifiProvisioningExtras.INVALID + ":unreadable");
        }
        WifiProvisioningExtras.Parsed parsed = WifiProvisioningExtras.parse(extras);
        if (parsed.refusal() != null) {
            return KioskProvisioningSeed.Result.refusedWith(parsed.refusal());
        }
        if (!parsed.present()) {
            return KioskProvisioningSeed.Result.none();
        }
        char[] secret = parsed.secret();
        try {
            Context app = context.getApplicationContext();
            SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            DevicePolicyManager dpm = app.getSystemService(DevicePolicyManager.class);
            if (prefs.getBoolean(KEY_SEEDED, false)
                    || dpm == null || !dpm.isDeviceOwnerApp(app.getPackageName())) {
                return KioskProvisioningSeed.Result.skipped();
            }
            WifiNetworkInstaller.Result result = save(app, parsed.spec(), secret, WifiNetworkStore.Source.PROVISIONING);
            if (result.state() == State.FAILED) {
                // Not marked done: the PROFILE_PROVISIONING_COMPLETE fallback still has
                // the extras and tries once more. Nothing later can, with no passphrase kept.
                Log.w(TAG, result.code());
                return KioskProvisioningSeed.Result.skipped();
            }
            if (!prefs.edit().putBoolean(KEY_SEEDED, true).commit()) {
                Log.w(TAG, "wifi-provisioning-marker-not-saved");
            }
            return KioskProvisioningSeed.Result.seeded();
        } catch (RuntimeException unexpected) {
            // Setup continues on the network Android joined; health reports the failure.
            String code = "wifi:failed:" + unexpected.getClass().getSimpleName();
            Log.w(TAG, code);
            try {
                WifiNetworkStore.put(context, new WifiNetworkStore.Entry(parsed.spec().ssid(),
                        parsed.spec().security(), parsed.spec().hidden(), WifiNetworkStore.Source.PROVISIONING,
                        -1, State.FAILED, code));
            } catch (RuntimeException unrecorded) {
                Log.w(TAG, "wifi-state-not-saved");
            }
            return KioskProvisioningSeed.Result.skipped();
        } finally {
            WifiNetworkSpec.wipe(secret);
        }
    }

    /**
     * Applies a checked {@code wifi.networks} plan ({@link WifiPolicyPlan}). Saves
     * come first and removals last, so a network that fails to save never leaves the
     * tablet without the ones it had; a configuration of another security type is
     * dropped only once its replacement is saved. Null on success, else the first
     * error code. The caller owns the plan and wipes its passphrases.
     */
    public static String apply(Context context, WifiPolicyPlan plan) {
        return apply(context, plan, new AndroidWifiGateway(context));
    }

    static String apply(Context context, WifiPolicyPlan plan, WifiNetworkInstaller.Saving gateway) {
        synchronized (WifiNetworkStore.class) {
            String first = null;
            List<WifiNetworkStore.Entry> before = WifiNetworkStore.read(context);
            for (WifiPolicyPlan.Save network : plan.save) {
                WifiNetworkInstaller.Result result = save(context, gateway, network.spec(), network.secret(),
                        WifiNetworkStore.Source.POLICY);
                if (result.state() == State.FAILED) {
                    first = first == null ? "wifi:save-failed" : first;
                    continue;
                }
                for (WifiNetworkStore.Entry previous : before) {
                    if (previous.ssid().equals(network.spec().ssid())
                            && previous.security() != network.spec().security()
                            && previous.networkId() != result.networkId()) {
                        // Another security is another platform configuration: drop the old one.
                        WifiNetworkInstaller.uninstall(gateway, previous.ssid(), previous.networkId());
                    }
                }
            }
            if (first != null) {
                // A network failed to save: keep every network the tablet has, so it
                // stays reachable; the owner re-sends the document once it is fixed.
                return first;
            }
            List<WifiNetworkStore.Entry> stored = new ArrayList<>(WifiNetworkStore.read(context));
            boolean removed = false;
            for (WifiNetworkStore.Entry entry : plan.remove) {
                if (!WifiNetworkInstaller.uninstall(gateway, entry.ssid(), entry.networkId())) {
                    first = first == null ? "wifi:remove-failed" : first;
                    continue;
                }
                removed |= stored.removeIf(existing -> existing.ssid().equals(entry.ssid()));
                AuditLog.append(context, AuditEvent.WIFI_NETWORK_CHANGED,
                        context.getString(R.string.audit_wifi_removed, isolate(entry.ssid())));
            }
            if (removed && !WifiNetworkStore.write(context, stored)) {
                first = first == null ? "wifi:store-failed" : first;
            }
            return first;
        }
    }

    /** Saves one network through the platform, records it (no passphrase) and audits it. */
    public static WifiNetworkInstaller.Result save(Context context, WifiNetworkSpec spec, char[] secret,
                                                   WifiNetworkStore.Source source) {
        return save(context, new AndroidWifiGateway(context), spec, secret, source);
    }

    static WifiNetworkInstaller.Result save(Context context, WifiNetworkInstaller.Saving gateway, WifiNetworkSpec spec,
                                            char[] secret, WifiNetworkStore.Source source) {
        WifiNetworkInstaller.Result result = gateway.supports(spec.security())
                ? WifiNetworkInstaller.install(gateway, spec, secret)
                : WifiNetworkInstaller.Result.failed("wifi:security-unsupported-on-device");
        WifiNetworkStore.put(context, new WifiNetworkStore.Entry(spec.ssid(), spec.security(), spec.hidden(),
                source, result.networkId(), result.state(), result.code()));
        AuditLog.append(context, result.state() == State.FAILED
                        ? AuditEvent.WIFI_NETWORK_UNVERIFIED : AuditEvent.WIFI_NETWORK_CHANGED,
                context.getString(result.state() == State.FAILED ? R.string.audit_wifi_failed : R.string.audit_wifi_saved,
                        isolate(spec.ssid()), result.code()));
        return result;
    }

    /**
     * Reads every saved network back by SSID and records its state; audits a network
     * that disappeared or came back. Advisory: a missing network never fails the
     * pass, because a kiosk without Wi-Fi is still a contained kiosk.
     *
     * @return the networks that are not {@link State#CONFIGURED}, as {@code wifi:<state>} codes
     */
    public static List<String> reconcile(Context context) {
        // One lock across read, platform read-back and write, so a save landing in
        // between (the provisioning fallback) is never overwritten by a stale list.
        synchronized (WifiNetworkStore.class) {
            return reconcileLocked(context);
        }
    }

    private static List<String> reconcileLocked(Context context) {
        List<WifiNetworkStore.Entry> entries = WifiNetworkStore.read(context);
        List<String> notes = new ArrayList<>();
        if (entries.isEmpty()) {
            return notes;
        }
        AndroidWifiGateway gateway = new AndroidWifiGateway(context);
        Map<Integer, String> visible = WifiNetworkInstaller.visibleNetworks(gateway);
        List<WifiNetworkStore.Entry> updated = new ArrayList<>();
        boolean changed = false;
        for (WifiNetworkStore.Entry entry : entries) {
            WifiNetworkStore.Entry now = readBack(entry, visible);
            if (!now.equals(entry)) {
                changed = true;
                if (now.state() == State.MISSING && entry.state() != State.MISSING) {
                    AuditLog.append(context, AuditEvent.WIFI_NETWORK_UNVERIFIED,
                            context.getString(R.string.audit_wifi_missing, isolate(entry.ssid())));
                } else if (now.state() == State.CONFIGURED && entry.state() == State.MISSING) {
                    AuditLog.append(context, AuditEvent.WIFI_NETWORK_CHANGED,
                            context.getString(R.string.audit_wifi_restored, isolate(entry.ssid())));
                }
            }
            updated.add(now);
            if (now.state() != State.CONFIGURED) {
                notes.add("wifi:" + now.state().name().toLowerCase(java.util.Locale.ROOT));
            }
        }
        if (changed && !WifiNetworkStore.write(context, updated)) {
            Log.w(TAG, "wifi-state-not-saved");
        }
        return notes;
    }

    /** One entry against the networks the platform shows; null {@code visible}: unreadable. */
    static WifiNetworkStore.Entry readBack(WifiNetworkStore.Entry entry, Map<Integer, String> visible) {
        if (entry.state() == State.FAILED) {
            // Never saved: nothing to read back until the owner sends it again.
            return entry;
        }
        if (visible == null) {
            return entry.state() == State.UNVERIFIED ? entry : entry.withState(State.UNVERIFIED,
                    entry.networkId(), "wifi:readback-unavailable");
        }
        int id = WifiNetworkInstaller.find(visible, entry.ssid(), entry.networkId());
        if (id < 0) {
            return entry.state() == State.MISSING ? entry
                    : entry.withState(State.MISSING, -1, "wifi:readback-missing");
        }
        return entry.state() == State.CONFIGURED && entry.networkId() == id ? entry
                : entry.withState(State.CONFIGURED, id, "wifi:saved");
    }

    @SuppressWarnings("deprecation")
    private static Map<String, Object> adminExtras(Intent intent) {
        if (intent == null) {
            return null;
        }
        PersistableBundle bundle = IntentCompat.getParcelableExtra(
                intent, DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, PersistableBundle.class);
        if (bundle == null) {
            return null;
        }
        Map<String, Object> values = new HashMap<>();
        for (String key : bundle.keySet()) {
            if (key.startsWith(WifiProvisioningExtras.PREFIX)) {
                values.put(key, bundle.get(key));
            }
        }
        return values;
    }

    /** First-strong isolation, so a Hebrew or Latin SSID cannot reorder the sentence around it. */
    public static String isolate(String ssid) {
        return FSI + ssid + PDI;
    }
}
