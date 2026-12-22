package com.example.lockdowndpc.policy;

import java.util.HashSet;
import java.util.Set;

/** Stable event codes stored on devices and shared in health exports. Never rename or reuse a code. */
public enum AuditEvent {
    GENERIC("audit.generic"),
    PIN_SET("pin.set"),
    PIN_REPLACED("pin.replaced"),
    RECOVERY_ROTATED("admin.recovery.rotated"),
    POLICY_APPLIED("policy.apply"),
    POLICY_APPLY_FAILED("policy.apply.failed"),
    POLICY_PAUSED("policy.pause"),
    POLICY_PAUSE_FAILED("policy.pause.failed"),
    POLICY_MODE_CHANGED("policy.mode.changed"),
    POLICY_ALLOWLIST_SAVED("policy.allowlist.saved"),
    SYSTEM_SELECTION_SAVED("policy.system.selection.saved"),
    SYSTEM_SELECTION_REVOKED("policy.system.selection.revoked"),
    SYSTEM_POLICY_CHANGED("policy.system.control.changed"),
    SYSTEM_POLICY_APPLIED("policy.system.control.applied"),
    SYSTEM_POLICY_UNVERIFIED("policy.system.control.unverified"),
    PLAY_COMPATIBILITY_CHANGED("policy.play.compatibility.changed"),
    SCHEDULE_CHANGED("policy.schedule.changed"),
    POLICY_RESULT_FAILED("policy.result.failed"),
    RECONCILIATION_CRASHED("policy.reconciliation.crashed"),
    PAUSE_RECONCILIATION_CRASHED("policy.pause.reconciliation.crashed"),
    EXEMPTION_GRANTED("exemption.granted"),
    EXEMPTION_REVOKED("exemption.revoked"),
    EXEMPTIONS_CLEARED("exemption.cleared"),
    EXEMPTION_ROUTING_UNVERIFIED("exemption.routing.unverified"),
    EXEMPTION_ROUTING_RECOVERED("exemption.routing.recovered"),
    EXEMPTION_VISIBILITY_CHANGED("exemption.visibility.changed"),
    EXEMPTION_CONTAINMENT_CHANGED("exemption.containment.changed"),
    HOME_FILTER_CHANGED("filter.settings.changed"),
    KIOSK_CONFIGURED("kiosk.configured"),
    KIOSK_CLEARED("kiosk.cleared"),
    KIOSK_STARTED("kiosk.started"),
    KIOSK_START_FAILED("kiosk.start.failed"),
    KIOSK_EXITED("kiosk.exited"),
    KIOSK_ADMIN_ENTRY("kiosk.admin.entry"),
    KIOSK_RESTORED("kiosk.restored"),
    KIOSK_RESTORE_FAILED("kiosk.restore.failed"),
    KIOSK_RESTORE_CRASHED("kiosk.restore.crashed"),
    KIOSK_FAULTED("kiosk.faulted"),
    SHELL_COMMAND("shell.command"),
    MAINTENANCE_OPENED("maintenance.opened"),
    MAINTENANCE_OPEN_FAILED("maintenance.open.failed"),
    MAINTENANCE_CLOSED("maintenance.closed"),
    MAINTENANCE_CLOSE_REASON("maintenance.close.reason"),
    MAINTENANCE_RESTORE_FAILED("maintenance.restore.failed"),
    MANAGEMENT_IDENTITY_REFUSED("management.identity.refused"),
    MANAGEMENT_PIN_ADDED("management.pin.added"),
    MANAGEMENT_PIN_REMOVED("management.pin.removed"),
    UPDATE_CHECK_FAILED("update.check.failed"),
    UPDATE_INSTALL_REQUESTED("update.install.requested"),
    UPDATE_INSTALL_RESULT_IGNORED("update.install.result.ignored"),
    UPDATE_INSTALLED("update.installed"),
    UPDATE_INSTALL_FAILED("update.install.failed"),
    HEALTH_EXPORTED("health.exported"),
    FRP_CHANGED("policy.frp.changed"),
    FRP_UNVERIFIED("policy.frp.unverified"),
    UPDATE_WINDOW_CHANGED("policy.update.window.changed"),
    UPDATE_WINDOW_UNVERIFIED("policy.update.window.unverified"),
    FAMILY_FILTER_CHANGED("policy.family.filter.changed"),
    FAMILY_FILTER_UNVERIFIED("policy.family.filter.unverified"),
    LIGHT_PROFILE_CHANGED("policy.light.profile.changed"),
    WIFI_NETWORK_CHANGED("policy.wifi.changed"),
    WIFI_NETWORK_UNVERIFIED("policy.wifi.unverified"),
    KIOSK_ADMIN_CONTROLS_OPENED("kiosk.admin.controls.opened"),
    KIOSK_ADMIN_CONTROLS_REFUSED("kiosk.admin.controls.refused"),
    KIOSK_BRIGHTNESS_CHANGED("kiosk.brightness.changed"),
    KIOSK_VOLUME_CHANGED("kiosk.volume.changed"),
    KIOSK_WIFI_ADDED("kiosk.wifi.added"),
    KIOSK_WIFI_FAILED("kiosk.wifi.failed"),
    /** "Connect to Wi-Fi" without a PIN asked for the approved saved networks; counted in the PIN-less buffer. */
    KIOSK_WIFI_RECONNECT("kiosk.wifi.reconnect"),
    /**
     * Anyone at the kiosk joined or added a network without a PIN ({@code kiosk.wifiAccess: "open"}):
     * counted in the PIN-less buffer, and the day's first attempts also in the security log.
     */
    KIOSK_WIFI_OPEN("kiosk.wifi.open"),
    CLASSROOM_NAME_CHANGED("policy.classroom.name.changed"),
    CLASSROOM_PROVISIONING_INVALID("policy.classroom.provisioning.invalid"),
    CLASSROOM_SESSION_RESET_CHANGED("policy.classroom.reset.changed"),
    KIOSK_SESSION_CLEARED("kiosk.session.cleared"),
    KIOSK_SESSION_CLEAR_FAILED("kiosk.session.clear.failed"),
    CLASSROOM_SCHOOL_HOURS_CHANGED("policy.classroom.hours.changed"),
    CLASSROOM_SCHOOL_HOURS_OVERRIDE("policy.classroom.hours.override"),
    CLASSROOM_UPDATE_RING_CHANGED("policy.classroom.update.ring.changed"),
    UPDATE_DEFERRED("update.deferred"),
    /** A remote device's offline administrator code opened a timed window. */
    OFFLINE_ADMIN_OPENED("remote.offline.admin.opened"),
    /** The offline administrator window ended (expired, or ended early by the owner). */
    OFFLINE_ADMIN_CLOSED("remote.offline.admin.closed"),
    /** An offline administrator code was refused; counted in the PIN-less buffer. */
    OFFLINE_ADMIN_REFUSED("remote.offline.admin.refused");

    /** Reserved for historical records that were written before event codes existed. */
    public static final String LEGACY_CODE = "legacy";

    private static final Set<String> KNOWN_CODES = collectCodes();

    private final String code;

    AuditEvent(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** Fixed, text-free codes recognized by storage and health export. */
    public static Set<String> knownCodes() {
        return KNOWN_CODES;
    }

    private static Set<String> collectCodes() {
        Set<String> codes = new HashSet<>();
        codes.add(LEGACY_CODE);
        for (AuditEvent event : values()) {
            codes.add(event.code());
        }
        return Set.copyOf(codes);
    }
}
