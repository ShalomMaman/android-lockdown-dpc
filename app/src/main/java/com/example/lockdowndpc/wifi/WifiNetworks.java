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
     * dropped only once every save of the pass is done. Null on success, else the
     * first error code, else the first warning; {@link #applyAll} returns every code.
     * The caller owns the plan and wipes its passphrases.
     */
    public static String apply(Context context, WifiPolicyPlan plan) {
        return apply(context, plan, new AndroidWifiGateway(context));
    }

    /** Every code of one {@link #apply} pass, errors first; see {@link Applied}. */
    public static Applied applyAll(Context context, WifiPolicyPlan plan) {
        return applyAll(context, plan, new AndroidWifiGateway(context));
    }

    static String apply(Context context, WifiPolicyPlan plan, WifiNetworkInstaller.Saving gateway) {
        return applyAll(context, plan, gateway).first();
    }

    /**
     * The codes of one pass. {@code errors}: a save or removal that did not happen.
     * {@code warnings}: what was saved but deserves the owner's attention
     * ({@link #isWarning}, today {@link WifiNetworkInstaller#OWNED_ELSEWHERE}). A
     * warning is never dropped because an error was found too.
     */
    public record Applied(List<String> errors, List<String> warnings) {
        public Applied {
            errors = List.copyOf(errors);
            warnings = List.copyOf(warnings);
        }

        /** The first error, else the first warning, else null. */
        public String first() {
            return !errors.isEmpty() ? errors.get(0) : warnings.isEmpty() ? null : warnings.get(0);
        }

        /** Every code, errors first. */
        public List<String> codes() {
            List<String> all = new ArrayList<>(errors);
            all.addAll(warnings);
            return all;
        }
    }

    static Applied applyAll(Context context, WifiPolicyPlan plan, WifiNetworkInstaller.Saving gateway) {
        synchronized (WifiNetworkStore.class) {
            List<String> errors = new ArrayList<>();
            List<String> warnings = new ArrayList<>();
            try {
                return applyLocked(context, plan, gateway, errors, warnings);
            } catch (RuntimeException unexpected) {
                // Whatever the pass reached is kept: a warning a save already reported
                // (wifi:owned-elsewhere) is never dropped because a later step threw.
                addOnce(errors, "wifi:failed:" + unexpected.getClass().getSimpleName());
                return new Applied(errors, warnings);
            }
        }
    }

    /** The body of {@link #applyAll}, with the store lock held; codes accumulate in the given lists. */
    private static Applied applyLocked(Context context, WifiPolicyPlan plan, WifiNetworkInstaller.Saving gateway,
                                       List<String> errors, List<String> warnings) {
        List<WifiNetworkStore.Entry> before = WifiNetworkStore.read(context);
        List<WifiNetworkStore.Pending> replaced = new ArrayList<>();
        for (WifiPolicyPlan.Save network : plan.save) {
            WifiNetworkStore.Entry previous = tracked(before, network.spec().ssid());
            Saved saved = saveReplacing(context, gateway, previous,
                    network.spec(), network.secret(), WifiNetworkStore.Source.POLICY, false);
            WifiNetworkInstaller.Result result = saved.result();
            if (result.state() == State.FAILED) {
                addOnce(errors, "wifi:save-failed");
            } else if (isWarning(result.code())) {
                addOnce(warnings, result.code());
            }
            if (saved.replacedDeferred()) {
                // The one record the save wrote for the replaced id, by its identity.
                replaced.add(saved.replacedRecord());
            }
        }
        if (!errors.isEmpty()) {
            // A network failed to save: keep every network the tablet has, so it
            // stays reachable; the owner re-sends the document once it is fixed.
            // No cleanup either: a rejected replacement leaves the old entry
            // tracked, and its pending record stays as the kiosk save leaves it.
            // The warnings of the saves that did succeed are still reported.
            return new Applied(errors, warnings);
        }
        for (WifiNetworkStore.Pending previous : replaced) {
            removeReplaced(context, gateway, previous);
        }
        // Configurations replaced now or on an earlier pass whose removal is not
        // confirmed yet: try again. Only what is still recorded after that counts.
        boolean replacedPending = retryPending(context, gateway)[1] > 0;
        if (replacedPending) {
            // Reported, but the document's other removals still go ahead.
            addOnce(errors, "wifi:remove-failed");
        }
        List<WifiNetworkStore.Entry> stored = new ArrayList<>(WifiNetworkStore.read(context));
        boolean removed = false;
        for (WifiNetworkStore.Entry entry : plan.remove) {
            // A read-back that could not prove the entry this app's is never removed on
            // that basis: only a listing that confirms it (the Android 12+ ownership
            // read) may, now or from its pending record later.
            boolean unproven = READBACK_UNPROVEN.equals(entry.code());
            if (!unproven && !WifiNetworkInstaller.provenOwn(State.CONFIGURED, entry.code())) {
                // Another app's configuration (or one this app cannot prove it
                // created): never removed. The document no longer lists it, so it
                // is no longer tracked; the platform keeps it as it is.
                removed |= stored.removeIf(existing -> existing.ssid().equals(entry.ssid()));
                continue;
            }
            boolean idFromThisBoot = !unproven && WifiNetworkStore.wasIdRecordedThisBoot(context, entry);
            if (!WifiNetworkInstaller.uninstall(gateway, entry.ssid(), entry.networkId(), entry.security(),
                    idFromThisBoot)) {
                addOnce(errors, "wifi:remove-failed");
                // Not confirmed: the document no longer keeps this network, so it
                // becomes a pending removal (with the boot its id was issued in)
                // that every later pass, the recurring one included, retries and
                // reports as wifi:remove-pending, exactly like a replaced
                // configuration. Without that record it stays tracked instead.
                if (WifiNetworkStore.addPendingRemoval(context, entry)) {
                    removed |= stored.removeIf(existing -> existing.ssid().equals(entry.ssid()));
                }
                continue;
            }
            removed |= stored.removeIf(existing -> existing.ssid().equals(entry.ssid()));
            AuditLog.append(context, AuditEvent.WIFI_NETWORK_CHANGED,
                    context.getString(R.string.audit_wifi_removed, isolate(entry.ssid())));
        }
        if (removed && !WifiNetworkStore.write(context, stored)) {
            addOnce(errors, "wifi:store-failed");
        }
        return new Applied(errors, warnings);
    }

    private static void addOnce(List<String> codes, String code) {
        if (!codes.contains(code)) {
            codes.add(code);
        }
    }

    /**
     * A save, and whether the configuration it replaced (if any) is gone.
     * {@code replacedDeferred}: a configuration of another security type was replaced
     * and its removal was left to the caller (it stays pending until then).
     * {@code replacedRecord}: the pending record written for it (with its identity),
     * or null.
     */
    public record Saved(WifiNetworkInstaller.Result result, boolean replacedRemoved, boolean replacedDeferred,
                        WifiNetworkStore.Pending replacedRecord) {
        public Saved(WifiNetworkInstaller.Result result, boolean replacedRemoved) {
            this(result, replacedRemoved, false, null);
        }
    }

    /** Whether a code {@link #apply} returned is a warning: the network was saved and enabled. */
    public static boolean isWarning(String code) {
        return WifiNetworkInstaller.OWNED_ELSEWHERE.equals(code);
    }

    /** The store's entry for {@code ssid}, or null. */
    public static WifiNetworkStore.Entry tracked(List<WifiNetworkStore.Entry> entries, String ssid) {
        WifiNetworkStore.Entry found = null;
        for (WifiNetworkStore.Entry entry : entries) {
            if (entry.ssid().equals(ssid)) {
                found = entry;
            }
        }
        return found;
    }

    /**
     * Saves {@code spec} where the store may already track its SSID as
     * {@code previous}. Another security type is another platform configuration,
     * so the old one is removed once the new one is saved. Its id is recorded as
     * pending removal before the save overwrites the store's entry, and forgotten
     * only once the removal is confirmed; a failed removal is audited, reported
     * ({@link Saved#replacedRemoved} false) and retried on every later pass
     * ({@link #retryPendingRemovals}). A save the platform rejects leaves the
     * store's entry and the pending record as they were: the old configuration is
     * still the tablet's, and stays tracked. A replaced configuration this app cannot
     * prove it created ({@link WifiNetworkInstaller#provenOwn}) is never removed: it
     * is only no longer tracked. Call with the store lock held.
     */
    public static Saved saveReplacing(Context context, WifiNetworkInstaller.Saving gateway,
                                      WifiNetworkStore.Entry previous, WifiNetworkSpec spec, char[] secret,
                                      WifiNetworkStore.Source source) {
        return saveReplacing(context, gateway, previous, spec, secret, source, true);
    }

    /**
     * {@link #saveReplacing}; without {@code removeNow} a replaced configuration is
     * left pending for the caller ({@link Saved#replacedDeferred}), which removes it
     * with {@link #removeReplaced} once every save of its pass is known to be safe.
     */
    static Saved saveReplacing(Context context, WifiNetworkInstaller.Saving gateway,
                               WifiNetworkStore.Entry previous, WifiNetworkSpec spec, char[] secret,
                               WifiNetworkStore.Source source, boolean removeNow) {
        boolean held = previous != null && previous.ssid().equals(spec.ssid()) && previous.networkId() >= 0;
        // Another app's configuration under the old security type is left as it is.
        boolean replacing = held && previous.security() != spec.security()
                && !WifiNetworkInstaller.ownershipUnproven(previous.code());
        // Android 8 to 11 cannot name a creator: an update in place of a configuration
        // this app recorded as its own creation keeps that creator. The record proves
        // only its own id, and only within the boot it was recorded in: after a reboot
        // the platform may hand that id to another configuration. A save that returns
        // any other id, or an id from an earlier or unknown boot, is not proven ours.
        // Read before the save: storing the new entry under the same SSID and id
        // records that id's boot as this one.
        boolean previousIdFromThisBoot = held && WifiNetworkStore.wasIdRecordedThisBoot(context, previous);
        int provenOwnId = held && previous.security() == spec.security()
                && WifiNetworkInstaller.provenOwn(previous.state(), previous.code())
                && previousIdFromThisBoot ? previous.networkId() : -1;
        WifiNetworkStore.Pending recorded = replacing ? WifiNetworkStore.recordPendingRemoval(context, previous) : null;
        if (replacing && recorded == null) {
            // Without that record the old id would be lost: change nothing.
            return new Saved(WifiNetworkInstaller.Result.failed("wifi:store-failed"), true);
        }
        // A rejected save (no id) never overwrites the entry of a configuration the
        // tablet still has: its id stays tracked, and any pending record stays too.
        WifiNetworkInstaller.Result result = save(context, gateway, spec, secret, source, held, provenOwnId);
        if (!replacing || result.networkId() < 0) {
            return new Saved(result, true);
        }
        if (result.networkId() == previous.networkId() && previousIdFromThisBoot) {
            // The platform updated the old configuration in place. An id equal to one
            // recorded in an earlier (or unknown) boot proves nothing: ids may be handed
            // out again at boot, so that record stays pending and only the removal path
            // ({@link WifiNetworkInstaller#presence}) may clear it.
            WifiNetworkStore.dropPending(context, recorded);
            return new Saved(result, true);
        }
        if (!removeNow) {
            return new Saved(result, false, true, recorded);
        }
        return new Saved(result, removeReplaced(context, gateway, recorded));
    }

    /**
     * Removes the configuration a save under another security type replaced, named by
     * its pending record {@code previous}, and forgets that one record once it is
     * gone; a removal that is not confirmed is audited and stays pending. Another
     * record for the same SSID and id (another id boot) is left as it is. True when
     * it is gone. Call with the store lock held.
     */
    static boolean removeReplaced(Context context, WifiNetworkInstaller.Gateway gateway,
                                  WifiNetworkStore.Pending previous) {
        // The pending record carries the boot the old id was issued in: within it the
        // id alone may remove where Android 8 to 11 cannot list networks, but only for
        // a record that carries ownership provenance.
        WifiNetworkStore.Pending record = storedRecord(context, previous);
        if (removePending(gateway, record, WifiNetworkStore.sameBoot(context, record))) {
            WifiNetworkStore.dropPending(context, record);
            return true;
        }
        AuditLog.append(context, AuditEvent.WIFI_NETWORK_UNVERIFIED,
                context.getString(R.string.audit_wifi_replaced_pending, isolate(previous.entry().ssid())));
        return false;
    }

    /**
     * The stored pending record with {@code key}'s identity ({@link WifiNetworkStore.Pending#seq}),
     * never one found by matching fields. Without one: {@code key} with an unknown
     * boot and no provenance, so only a confirming listing may remove it (and
     * dropping it forgets nothing else).
     */
    private static WifiNetworkStore.Pending storedRecord(Context context, WifiNetworkStore.Pending key) {
        WifiNetworkStore.Pending stored = WifiNetworkStore.pendingBySeq(context, key.seq());
        return stored != null ? stored : new WifiNetworkStore.Pending(key.entry(), -1, false, key.seq());
    }

    /**
     * The one removal step for a pending record: within the boot that issued its id
     * the stored id is used (by itself only for a record with ownership provenance,
     * where Android 8 to 11 cannot list networks); otherwise only a complete listing
     * of this app's networks can remove it.
     */
    private static boolean removePending(WifiNetworkInstaller.Gateway gateway, WifiNetworkStore.Pending record,
                                         boolean sameBoot) {
        WifiNetworkStore.Entry old = record.entry();
        if (!sameBoot) {
            return WifiNetworkInstaller.uninstallReplacedAfterReboot(gateway, old.ssid(), old.networkId(),
                    old.security());
        }
        return record.ownProven()
                ? WifiNetworkInstaller.uninstallReplaced(gateway, old.ssid(), old.networkId(), old.security())
                : WifiNetworkInstaller.uninstallListedOnly(gateway, old.ssid(), old.networkId(), old.security(), true);
    }

    /**
     * Tries again to remove each configuration still pending removal: one a save
     * under another security type replaced, and one a document dropped whose
     * removal was not confirmed. One the store
     * tracks again by SSID and security is live and never removed; it is forgotten at
     * once within the recording boot, and after an unknown or changed boot only once
     * the ownership read confirms the tracked network. Within
     * the boot that issued its id the stored id is used, and an entry tracked under the
     * same id is live too when that entry's id was also issued in this boot; a number
     * match with a tracked entry whose id is not confirmed in this boot keeps the
     * record pending. After a reboot (or where either boot is unknown) ids may
     * have been handed out again, so an id match alone never clears a record: it is
     * removed only once the Android 12+ ownership read lists that exact id, SSID and
     * security as this app's (or forgotten once that complete read no longer carries
     * the SSID and security at all), and anything less keeps it pending (and
     * reported). Every decision is {@link WifiNetworkInstaller#presence}, except that
     * within the recording boot, on Android 8 to 11 with no readable listing, the
     * stored id alone removes a record that carries ownership provenance
     * ({@link WifiNetworkStore.Pending#ownProven}; a record without it stays pending
     * and reported) ({@link WifiNetworkInstaller#uninstall(WifiNetworkInstaller.Gateway,
     * String, int, WifiNetworkSpec.Security, boolean)}); the record goes only when the
     * platform's remove returns true.
     * Call with the store lock held.
     *
     * @return how many are still pending
     */
    static int retryPendingRemovals(Context context, WifiNetworkInstaller.Gateway gateway) {
        return retryPending(context, gateway)[0];
    }

    /**
     * {@link #retryPendingRemovals} with a second count: {index 0} records still
     * pending, {index 1} of them whose removal failed. A record only kept because
     * the network the store tracks again is not confirmed yet (a rejected security
     * change followed by a reboot, on a release that cannot read ownership) is
     * a warning, not a failure: the original network is live and later sections go on.
     */
    private static int[] retryPending(Context context, WifiNetworkInstaller.Gateway gateway) {
        List<WifiNetworkStore.Pending> pending = WifiNetworkStore.readPending(context);
        if (pending.isEmpty()) {
            return new int[] {0, 0};
        }
        int failed = 0;
        List<WifiNetworkStore.Entry> current = WifiNetworkStore.read(context);
        List<WifiNetworkStore.Pending> left = new ArrayList<>();
        for (WifiNetworkStore.Pending record : pending) {
            WifiNetworkStore.Entry old = record.entry();
            // Checked first: ids are only comparable within the boot that issued them.
            boolean sameBoot = WifiNetworkStore.sameBoot(context, record);
            WifiNetworkStore.Entry trackedAgain = current.stream().filter(entry ->
                    entry.ssid().equals(old.ssid()) && entry.security() == old.security())
                    .findFirst().orElse(null);
            // A tracked entry under the same number names the same configuration only
            // when both ids were issued in this boot.
            boolean idTracked = sameBoot && current.stream().anyMatch(entry ->
                    entry.networkId() == old.networkId() && WifiNetworkStore.wasIdRecordedThisBoot(context, entry));
            boolean numberTracked = current.stream().anyMatch(entry ->
                    entry.networkId() >= 0 && entry.networkId() == old.networkId());
            if (sameBoot && trackedAgain == null && !idTracked && numberTracked) {
                // The number matches a tracked entry whose id is not confirmed in this
                // boot: neither proof the network is still wanted nor safe to remove
                // by. The record stays pending and reported.
                left.add(record);
                continue;
            }
            boolean live = trackedAgain != null || idTracked;
            if (live) {
                // Never removed. After an unknown or changed boot the stored ids cannot
                // be trusted, so the record (and the warning) stays until the ownership
                // read lists the tracked network itself.
                if (!sameBoot && trackedAgain != null && !WifiNetworkInstaller.ownedAsAmong(gateway,
                        trackedAgain.ssid(), trackedAgain.networkId(), trackedAgain.security())) {
                    left.add(record);
                }
                continue;
            }
            // A record without ownership provenance (an older build) never takes the
            // id-only path: it waits for a listing that confirms it, pending and reported.
            boolean gone = removePending(gateway, record, sameBoot);
            if (!gone) {
                left.add(record);
                failed++;
            }
        }
        if (left.size() != pending.size() && !WifiNetworkStore.writePendingRemovals(context, left)) {
            return new int[] {pending.size(), pending.size()};
        }
        return new int[] {left.size(), failed};
    }

    /** Saves one network through the platform, records it (no passphrase) and audits it. */
    public static WifiNetworkInstaller.Result save(Context context, WifiNetworkSpec spec, char[] secret,
                                                   WifiNetworkStore.Source source) {
        return save(context, new AndroidWifiGateway(context), spec, secret, source);
    }

    static WifiNetworkInstaller.Result save(Context context, WifiNetworkInstaller.Saving gateway, WifiNetworkSpec spec,
                                            char[] secret, WifiNetworkStore.Source source) {
        return save(context, gateway, spec, secret, source, false, -1);
    }

    /** With {@code keepOnReject}, a save the platform rejected (no id) leaves the stored entry as it was. */
    private static WifiNetworkInstaller.Result save(Context context, WifiNetworkInstaller.Saving gateway,
                                                    WifiNetworkSpec spec, char[] secret,
                                                    WifiNetworkStore.Source source, boolean keepOnReject,
                                                    int provenOwnId) {
        WifiNetworkInstaller.Result result = gateway.supports(spec.security())
                ? WifiNetworkInstaller.install(gateway, spec, secret, provenOwnId)
                : WifiNetworkInstaller.Result.failed("wifi:security-unsupported-on-device");
        if (!keepOnReject || result.networkId() >= 0) {
            WifiNetworkStore.put(context, new WifiNetworkStore.Entry(spec.ssid(), spec.security(), spec.hidden(),
                    source, result.networkId(), result.state(), result.code()));
        }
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
        return reconcile(context, new AndroidWifiGateway(context));
    }

    public static List<String> reconcile(Context context, WifiNetworkInstaller.Gateway gateway) {
        synchronized (WifiNetworkStore.class) {
            return reconcileLocked(context, gateway);
        }
    }

    private static List<String> reconcileLocked(Context context, WifiNetworkInstaller.Gateway gateway) {
        List<String> notes = new ArrayList<>();
        if (retryPendingRemovals(context, gateway) > 0) {
            notes.add("wifi:remove-pending");
        }
        List<WifiNetworkStore.Entry> entries = WifiNetworkStore.read(context);
        if (entries.isEmpty()) {
            return notes;
        }
        Map<Integer, String> visible = WifiNetworkInstaller.visibleNetworks(gateway);
        boolean ownList = ownershipKnowable(gateway);
        List<WifiNetworkStore.Entry> updated = new ArrayList<>();
        boolean changed = false;
        for (WifiNetworkStore.Entry entry : entries) {
            WifiNetworkStore.Entry now = readBack(entry, visible, ownList,
                    WifiNetworkStore.wasIdRecordedThisBoot(context, entry));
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
            if (WifiNetworkInstaller.OWNED_ELSEWHERE.equals(now.code())) {
                notes.add(WifiNetworkInstaller.OWNED_ELSEWHERE);
            }
        }
        if (changed && !WifiNetworkStore.write(context, updated)) {
            Log.w(TAG, "wifi-state-not-saved");
        }
        return notes;
    }

    private static boolean ownershipKnowable(WifiNetworkInstaller.Gateway gateway) {
        try {
            return gateway.ownershipKnowable();
        } catch (RuntimeException unknown) {
            // Fail closed: a list of every app's networks proves nothing about a new id.
            return false;
        }
    }

    /** {@link #readBack(WifiNetworkStore.Entry, Map, boolean)} against this app's own list. */
    static WifiNetworkStore.Entry readBack(WifiNetworkStore.Entry entry, Map<Integer, String> visible) {
        return readBack(entry, visible, true);
    }

    /**
     * {@link #readBack(WifiNetworkStore.Entry, Map, boolean, boolean)} with the
     * recorded id's boot unknown, so the id is never evidence on Android 8 to 11.
     */
    static WifiNetworkStore.Entry readBack(WifiNetworkStore.Entry entry, Map<Integer, String> visible,
                                           boolean ownList) {
        return readBack(entry, visible, ownList, false);
    }

    /** {@link WifiNetworkInstaller#READBACK_UNPROVEN}: listed again on Android 8 to 11, not proven this app's. */
    public static final String READBACK_UNPROVEN = WifiNetworkInstaller.READBACK_UNPROVEN;

    /**
     * One entry against the networks the platform shows; null {@code visible}:
     * unreadable. {@code ownList}: {@code visible} holds only this app's networks
     * (Android 12+), which resolves any entry not recorded as another app's.
     * Where it lists every app's networks (Android 8 to 11), the SSID found under
     * another id than the recorded one is not proven this app's: a saved entry is
     * recorded {@link WifiNetworkInstaller#OWNED_ELSEWHERE}, never removed.
     * {@code idFromThisBoot}: the recorded id was recorded in the current boot
     * ({@link WifiNetworkStore#wasIdRecordedThisBoot}). On Android 8 to 11 the SSID under
     * the recorded id counts as this app's only then: ids may be handed out again at
     * boot. Otherwise a saved or unverified entry is kept as recorded, and one that
     * was missing (or already {@link #READBACK_UNPROVEN}) is recorded
     * {@link #READBACK_UNPROVEN}: uncertain, not another app's, so a later conclusive
     * read can still confirm it.
     *
     * <p>No recorded code is final against conclusive evidence. On Android 12+ a
     * readable own list that shows the SSID makes the entry this app's
     * ({@link State#CONFIGURED}, {@code wifi:saved}, under the listed id), whatever it
     * was recorded as, {@link WifiNetworkInstaller#OWNED_ELSEWHERE} included; one that
     * lacks it leaves an entry recorded as another app's as it is. On Android 8 to 11
     * an entry recorded as another app's stays so, and an entry whose ownership is
     * unproven (missing, or {@link #READBACK_UNPROVEN}) stays unproven through an
     * unreadable read: it is recorded {@link #READBACK_UNPROVEN}, never the plain
     * {@code wifi:readback-unavailable} that a later read under another id would turn
     * into {@link WifiNetworkInstaller#OWNED_ELSEWHERE}. Nothing here makes another
     * app's configuration this app's on Android 8 to 11.
     */
    static WifiNetworkStore.Entry readBack(WifiNetworkStore.Entry entry, Map<Integer, String> visible,
                                           boolean ownList, boolean idFromThisBoot) {
        if (entry.state() == State.FAILED) {
            // Never saved: nothing to read back until the owner sends it again.
            return entry;
        }
        if (WifiNetworkInstaller.ownershipUnproven(entry.code())) {
            // Recorded as another app's (or not proven this app's). Only this app's own
            // list (Android 12+), readable and showing the SSID, is conclusive: it never
            // shows another app's network. Anything else keeps the entry as recorded,
            // so the warning and the setup guard stay.
            int own = ownList && visible != null ? WifiNetworkInstaller.find(visible, entry.ssid(),
                    entry.networkId()) : -1;
            return own < 0 ? entry : entry.withState(State.CONFIGURED, own, "wifi:saved");
        }
        if (visible == null) {
            if (entry.state() == State.MISSING || READBACK_UNPROVEN.equals(entry.code())) {
                // Ownership unproven before this read: an unreadable list proves nothing,
                // so the entry stays unproven until a conclusive read.
                return entry.state() == State.UNVERIFIED && READBACK_UNPROVEN.equals(entry.code()) ? entry
                        : entry.withState(State.UNVERIFIED, entry.networkId(), READBACK_UNPROVEN);
            }
            return entry.state() == State.UNVERIFIED ? entry : entry.withState(State.UNVERIFIED,
                    entry.networkId(), "wifi:readback-unavailable");
        }
        int id = WifiNetworkInstaller.find(visible, entry.ssid(), entry.networkId());
        if (id < 0) {
            // An empty list may be a timed-out read: keep the stored id, so a later
            // removal still knows which configuration to check and retry.
            return entry.state() == State.MISSING ? entry
                    : entry.withState(State.MISSING, visible.isEmpty() ? entry.networkId() : -1,
                            "wifi:readback-missing");
        }
        // Missing before (or listed again without proof): what is listed now is not
        // known to be this app's configuration, nor another app's.
        boolean uncertain = entry.state() == State.MISSING || READBACK_UNPROVEN.equals(entry.code());
        if (!ownList && uncertain && !idFromThisBoot) {
            return entry.state() == State.UNVERIFIED && entry.networkId() == id ? entry
                    : entry.withState(State.UNVERIFIED, id, READBACK_UNPROVEN);
        }
        if (!ownList && id != entry.networkId()) {
            return entry.withState(State.CONFIGURED, id, WifiNetworkInstaller.OWNED_ELSEWHERE);
        }
        if (!ownList && !idFromThisBoot) {
            // The same number from an earlier or unknown boot may name another app's
            // configuration now: never promoted to this app's on that basis.
            return entry;
        }
        return entry.state() == State.CONFIGURED && entry.networkId() == id ? entry
                : entry.withState(State.CONFIGURED, id, "wifi:saved");
    }

    private static final String KEY_SETUP_KEPT = "setup_kept_for_network";

    /**
     * Whether hiding, disabling or suspending a setup or provisioning package may
     * delete a saved network ({@link SetupNetworkGuard}); true when that cannot be
     * ruled out, including when anything here fails.
     */
    public static boolean setupMayOwnNetwork(Context context) {
        try {
            synchronized (WifiNetworkStore.class) {
                List<SetupNetworkGuard.Tracked> tracked = new ArrayList<>();
                for (WifiNetworkStore.Entry entry : WifiNetworkStore.read(context)) {
                    tracked.add(new SetupNetworkGuard.Tracked(entry.source() == WifiNetworkStore.Source.POLICY,
                            entry.state(), entry.code()));
                }
                return SetupNetworkGuard.mayDeleteNetwork(new AndroidWifiGateway(context), tracked);
            }
        } catch (RuntimeException unreadable) {
            return true;
        }
    }

    /**
     * Whether the last package pass kept a setup or provisioning package visible for
     * a network ({@link SetupNetworkGuard#KEPT_NETWORK_OWNER}). False when the flag
     * cannot be read; the pass's log line and audit entry still record it.
     */
    public static boolean setupKept(Context context) {
        try {
            return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getBoolean(KEY_SETUP_KEPT, false);
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * Records whether the last package pass kept a setup or provisioning package
     * visible for a network ({@link SetupNetworkGuard#KEPT_NETWORK_OWNER}); logged
     * every pass it applies, audited only when it starts.
     */
    public static void recordSetupKept(Context context, boolean kept) {
        try {
            SharedPreferences prefs = context.getApplicationContext()
                    .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            if (kept) {
                Log.w(TAG, SetupNetworkGuard.KEPT_NETWORK_OWNER);
            }
            if (prefs.getBoolean(KEY_SETUP_KEPT, false) == kept) {
                return;
            }
            prefs.edit().putBoolean(KEY_SETUP_KEPT, kept).apply();
            if (kept) {
                AuditLog.append(context, AuditEvent.WIFI_NETWORK_UNVERIFIED,
                        context.getString(R.string.audit_setup_kept_for_network,
                                SetupNetworkGuard.KEPT_NETWORK_OWNER));
            }
        } catch (RuntimeException unrecorded) {
            Log.w(TAG, "setup-kept-not-recorded");
        }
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
