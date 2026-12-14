package com.example.lockdowndpc.kiosk;

import android.content.Context;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ManagementMode;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AdminPinStore;
import com.example.lockdowndpc.security.AdminSession;
import com.example.lockdowndpc.wifi.WifiNetworkStore;

/**
 * The rules behind the kiosk administrator sheet: the small settings icon next
 * to the kiosk clock, its PIN gate, and the three things the sheet may change
 * (Wi-Fi, brightness, media volume).
 *
 * <ul>
 *   <li>The PIN goes through {@link AdminPinStore#verifyAndUnlock}, the console's
 *       own verification, so a wrong PIN counts toward the same progressive
 *       lockout and a locked store refuses here exactly as in the console.</li>
 *   <li>A match opens the ordinary three-minute administrator session; every
 *       change re-checks it through {@link AdminAuthority#localSession}, and
 *       closing the sheet ends it.</li>
 *   <li>A recovery code never opens the sheet: its grant belongs to the console's
 *       PIN reset screen.</li>
 *   <li>The sheet never leaves lock task and never opens a maintenance window.
 *       Brightness and volume are stored as {@code kiosk.brightness} and
 *       {@code kiosk.volume}, the same fields a policy document sets.</li>
 *   <li>Every change is audited, and no audit line holds a PIN or a Wi-Fi
 *       passphrase.</li>
 * </ul>
 */
public final class KioskAdminControls {

    /** What a PIN attempt did. */
    public enum Gate {
        /** The PIN matched: the sheet opens. */
        OPEN,
        /** Wrong PIN; counted toward the lockout. */
        WRONG,
        /** The lockout is running; nothing was compared. */
        LOCKED,
        /** A recovery code matched; the console's PIN reset takes over. */
        RECOVERY,
        /** No local PIN authority here (remote management, no PIN, controls off). */
        UNAVAILABLE
    }

    public record Unlock(Gate gate, long remainingMillis) {}

    /** What a change did. */
    public enum Change {
        /** Stored and applied to the device. */
        SAVED,
        /** Stored, but the device refused it (reported, retried by the next kiosk pass). */
        NOT_APPLIED,
        /** The administrator session ended or never existed; nothing changed. */
        DENIED,
        /** Refused before anything was stored. */
        FAILED
    }

    /** The outcome code when the administrator session has ended. */
    public static final String SESSION_REQUIRED = "admin-authentication-required";

    private KioskAdminControls() {}

    /**
     * Whether the settings icon is offered: the presentation keeps it, the
     * device is under its local PIN (a remotely managed device has none), a
     * PIN exists, and the kiosk holds the device.
     */
    public static boolean available(Context context, KioskPresentation presentation) {
        return presentation.controls().adminControlsEnabled()
                && ManagementModeStore.read(context) == ManagementMode.LOCAL_PIN
                && !ManagementModeStore.hasCommittedRemoteIntent(context)
                && AdminPinStore.hasPin(context)
                && KioskConfigStore.requiresContainment(context);
    }

    /** Checks {@code pin} with the console's verification and lockout. */
    public static Unlock unlock(Context context, String pin) {
        if (!available(context, KioskConfigStore.readPresentation(context))) {
            return new Unlock(Gate.UNAVAILABLE, 0L);
        }
        AdminPinStore.Verification verification = AdminPinStore.verifyAndUnlock(context, pin);
        switch (verification.status()) {
            case SUCCESS -> {
                if (verification.recoveryGrant() != null) {
                    return new Unlock(Gate.RECOVERY, 0L);
                }
                AuditLog.append(context, AuditEvent.KIOSK_ADMIN_CONTROLS_OPENED,
                        context.getString(R.string.audit_kiosk_admin_controls_opened));
                return new Unlock(Gate.OPEN, 0L);
            }
            case INVALID -> {
                AuditLog.append(context, AuditEvent.KIOSK_ADMIN_CONTROLS_REFUSED,
                        context.getString(R.string.audit_kiosk_admin_controls_refused));
                return new Unlock(Gate.WRONG, 0L);
            }
            case LOCKED -> {
                return new Unlock(Gate.LOCKED, verification.remainingMillis());
            }
            default -> {
                return new Unlock(Gate.UNAVAILABLE, 0L);
            }
        }
    }

    /** Whether the session the sheet was opened with is still live. */
    public static boolean sessionLive(Context context) {
        return AdminAuthority.localSession(context) != null;
    }

    /** Closes the sheet's administrator session. */
    public static void close() {
        AdminSession.lock();
    }

    /** Sets {@code kiosk.brightness}: 0-255, or {@link KioskPresentation.Controls#BRIGHTNESS_AUTO}. */
    public static Change setBrightness(Context context, int brightness) {
        Change change = store(context, current -> current.withBrightness(brightness));
        if (change == Change.SAVED || change == Change.NOT_APPLIED) {
            String level = brightness == KioskPresentation.Controls.BRIGHTNESS_AUTO
                    ? context.getString(R.string.audit_value_auto) : String.valueOf(brightness);
            AuditLog.append(context, AuditEvent.KIOSK_BRIGHTNESS_CHANGED,
                    context.getString(R.string.audit_kiosk_brightness, level));
        }
        return change;
    }

    /** Sets {@code kiosk.volume}: 0-100 percent of the media stream. */
    public static Change setVolume(Context context, int percent) {
        Change change = store(context, current -> current.withVolume(percent));
        if (change == Change.SAVED || change == Change.NOT_APPLIED) {
            AuditLog.append(context, AuditEvent.KIOSK_VOLUME_CHANGED,
                    context.getString(R.string.audit_kiosk_volume, percent));
        }
        return change;
    }

    /**
     * Joins or adds a Wi-Fi network through {@link KioskWifi}. The audit line
     * names the network and its security type, never the passphrase.
     */
    public static KioskWifi.Outcome addWifi(Context context, KioskWifi.Network network, String passphrase) {
        if (!sessionLive(context)) {
            return new KioskWifi.Outcome(false, SESSION_REQUIRED);
        }
        AdminSession.extend();
        KioskWifi.Outcome outcome = KioskWifi.add(context, network, passphrase);
        String ssid = network == null || network.ssid() == null ? "" : BidiText.bidiIsolated(network.ssid());
        String security = network == null || network.security() == null ? "" : network.security().name();
        if (outcome.added()) {
            AuditLog.append(context, AuditEvent.KIOSK_WIFI_ADDED,
                    context.getString(R.string.audit_kiosk_wifi_added, ssid, security));
        } else {
            AuditLog.append(context, AuditEvent.KIOSK_WIFI_FAILED,
                    context.getString(R.string.audit_kiosk_wifi_failed, ssid, security, outcome.code()));
        }
        return outcome;
    }

    /** The outcome code when the open Wi-Fi picker is no longer offered. */
    public static final String OPEN_WIFI_CLOSED = OpenWifi.NOT_OFFERED;

    /**
     * Whether the kiosk offers its Wi-Fi picker to anyone, without a PIN:
     * {@code kiosk.wifiAccess: "open"}, the kiosk configured to hold the device and
     * lock task active now ({@link OpenWifi#offered}). Online or offline, under the
     * local PIN or remote management, whatever {@code kiosk.adminControls} says.
     */
    public static boolean openWifiAvailable(Context context, KioskPresentation presentation) {
        return OpenWifi.offered(presentation.wifiAccess(), KioskConfigStore.requiresContainment(context),
                lockTaskActive(context));
    }

    /**
     * Joins or adds a Wi-Fi network for anyone at the kiosk, without a PIN or an
     * administrator session, through the same Device Owner save as the PIN sheet
     * ({@link KioskWifi#add}). {@link #openWifiAvailable} is re-checked under the
     * Wi-Fi store's lock immediately before the save; when it no longer holds
     * nothing is saved and {@link #OPEN_WIFI_CLOSED} is returned. A network a policy
     * document or the QR code manages is never saved over
     * ({@link KioskWifi#MANAGED_NETWORK}): it is already saved and joins on its own.
     *
     * <p>Every attempt is counted in the PIN-less buffer with its result code and
     * security type; the day's first {@link OpenWifi#DAILY_LOG_CAP} also go to the
     * security log with the network name. The passphrase is never stored, logged or
     * audited.
     */
    public static KioskWifi.Outcome addOpenWifi(Context context, KioskWifi.Network network, String passphrase) {
        return addWhileOpen(context, network, passphrase,
                () -> openWifiAvailable(context, KioskConfigStore.readPresentation(context)));
    }

    /** {@link #addOpenWifi} with {@code eligible} as the full eligibility check (tests replace it). */
    static KioskWifi.Outcome addWhileOpen(Context context, KioskWifi.Network network, String passphrase,
                                          java.util.function.BooleanSupplier eligible) {
        KioskWifi.Outcome outcome;
        synchronized (WifiNetworkStore.class) {
            if (!OfflineWifi.stillEligible(eligible)) {
                outcome = new KioskWifi.Outcome(false, OPEN_WIFI_CLOSED);
            } else if (KioskWifi.managedByAdministrator(context, network)) {
                // An approved network keeps its administrator's password: without a PIN
                // nobody can break the school network by typing a wrong one.
                outcome = new KioskWifi.Outcome(false, KioskWifi.MANAGED_NETWORK);
            } else {
                // The save audits itself too: past the day's cap that entry is held
                // back with this one, so the save cannot flood the security log either.
                outcome = AuditLog.runPinlessCapped(context, AuditEvent.KIOSK_WIFI_OPEN,
                        OpenWifi.DAILY_LOG_CAP, () -> KioskWifi.add(context, network, passphrase));
            }
        }
        KioskWifi.Security security = network == null ? null : network.security();
        String ssid = network == null || network.ssid() == null ? "" : BidiText.bidiIsolated(network.ssid());
        String kind = security == null ? "" : security.name();
        String text = outcome.added()
                ? context.getString(R.string.audit_kiosk_wifi_open_added, ssid, kind)
                : context.getString(R.string.audit_kiosk_wifi_open_failed, ssid, kind, outcome.code());
        AuditLog.recordPinlessLogged(context, AuditEvent.KIOSK_WIFI_OPEN,
                OpenWifi.counterOutcome(outcome.code(), security), text, OpenWifi.DAILY_LOG_CAP);
        return outcome;
    }

    /** The outcome code when the offline Wi-Fi button is no longer offered (the network is back). */
    public static final String OFFLINE_WIFI_CLOSED = OfflineWifi.NOT_ELIGIBLE;

    /**
     * Whether the kiosk offers "Connect to Wi-Fi" without a PIN. The button only
     * reconnects to networks an administrator already approved (saved by a policy
     * document or the provisioning QR code, with their stored credentials); it can
     * never add a network or change a password. Offered only on a remotely managed
     * device (it has no local PIN, so the settings icon is never offered there),
     * only while the kiosk holds the device in lock task, only while the device is
     * known to have no working network (unreadable connectivity counts as online),
     * and only where an approved profile is still saved exactly as approved
     * ({@link KioskWifi#approved}). Without it a
     * remote kiosk that loses its network can only be reached again by spending an
     * emergency recovery code. {@code kiosk.adminControls: false} turns this off
     * together with the icon.
     */
    public static boolean offlineWifiAvailable(Context context, KioskPresentation presentation) {
        return OfflineWifi.offered(presentation.controls().adminControlsEnabled(),
                ManagementModeStore.read(context), ManagementModeStore.hasCommittedRemoteIntent(context),
                KioskConfigStore.requiresContainment(context), lockTaskActive(context),
                KioskWifi.offline(context), !KioskWifi.approved(context).isEmpty());
    }

    /** Whether this task is in lock task now (pinned or locked); false when unreadable. */
    static boolean lockTaskActive(Context context) {
        try {
            android.app.ActivityManager activities = context.getSystemService(android.app.ActivityManager.class);
            return activities != null
                    && activities.getLockTaskModeState() != android.app.ActivityManager.LOCK_TASK_MODE_NONE;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    /**
     * The offline button's only action: asks the platform to reconnect to the
     * approved saved networks ({@link KioskWifi#reconnect}). It takes no network
     * name and no password, so nothing it does can save a network or change a
     * credential. Eligibility ({@link #offlineWifiAvailable}: lock task, remote or a
     * committed remote intent, known offline, a profile still saved exactly as
     * approved) is re-checked under the Wi-Fi store's lock, after any wait for it and
     * immediately before acting; when it no longer holds nothing is done and
     * {@link #OFFLINE_WIFI_CLOSED} is returned. Each attempt is counted in the
     * PIN-less audit buffer ({@link AuditLog#recordPinless}), which never displaces
     * an entry of the security log.
     */
    public static KioskWifi.Outcome reconnectOffline(Context context) {
        synchronized (WifiNetworkStore.class) {
            return reconnectWhileEligible(context, () -> offlineWifiAvailable(context,
                    KioskConfigStore.readPresentation(context)));
        }
    }

    /**
     * {@code eligible} is the full eligibility check. It runs before the action and
     * again immediately before each Wi-Fi action the reconnector takes (radio, each
     * profile), so a change during a wait stops the rest; the sheet is then closed.
     * Deliberately not named "offline": the offline-named entry points take no
     * eligibility object (see KioskAdminControlsTest).
     */
    static KioskWifi.Outcome reconnectWhileEligible(Context context, java.util.function.BooleanSupplier eligible) {
        if (!OfflineWifi.stillEligible(eligible)) {
            return new KioskWifi.Outcome(false, OFFLINE_WIFI_CLOSED);
        }
        KioskWifi.Outcome outcome = KioskWifi.reconnect(context, eligible);
        AuditLog.recordPinless(context, AuditEvent.KIOSK_WIFI_RECONNECT, outcome.code());
        return outcome;
    }

    static KioskWifi.Outcome reconnectOffline(Context context, boolean offered) {
        return reconnectWhileEligible(context, () -> offered);
    }

    private static Change store(Context context,
                                java.util.function.UnaryOperator<KioskPresentation.Controls> controls) {
        AdminAuthority authority = AdminAuthority.localSession(context);
        if (authority == null) {
            return Change.DENIED;
        }
        AdminSession.extend();
        KioskController.Result result = KioskController.requestControls(context, controls, authority);
        if (result.allowed()) {
            return Change.SAVED;
        }
        return switch (result.reason()) {
            case "controls-not-applied" -> Change.NOT_APPLIED;
            case SESSION_REQUIRED -> Change.DENIED;
            default -> Change.FAILED;
        };
    }
}
