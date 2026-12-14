package com.example.lockdowndpc.policy;

import static java.util.Map.entry;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

public final class AuditEventTest {
    // These values are persisted and exported. New codes may be added here.
    private static final Map<AuditEvent, String> STABLE_CODES = Map.ofEntries(
            entry(AuditEvent.GENERIC, "audit.generic"),
            entry(AuditEvent.PIN_SET, "pin.set"),
            entry(AuditEvent.PIN_REPLACED, "pin.replaced"),
            entry(AuditEvent.RECOVERY_ROTATED, "admin.recovery.rotated"),
            entry(AuditEvent.POLICY_APPLIED, "policy.apply"),
            entry(AuditEvent.POLICY_APPLY_FAILED, "policy.apply.failed"),
            entry(AuditEvent.POLICY_PAUSED, "policy.pause"),
            entry(AuditEvent.POLICY_PAUSE_FAILED, "policy.pause.failed"),
            entry(AuditEvent.POLICY_MODE_CHANGED, "policy.mode.changed"),
            entry(AuditEvent.POLICY_ALLOWLIST_SAVED, "policy.allowlist.saved"),
            entry(AuditEvent.SYSTEM_SELECTION_SAVED, "policy.system.selection.saved"),
            entry(AuditEvent.SYSTEM_SELECTION_REVOKED, "policy.system.selection.revoked"),
            entry(AuditEvent.SYSTEM_POLICY_CHANGED, "policy.system.control.changed"),
            entry(AuditEvent.SYSTEM_POLICY_APPLIED, "policy.system.control.applied"),
            entry(AuditEvent.SYSTEM_POLICY_UNVERIFIED, "policy.system.control.unverified"),
            entry(AuditEvent.PLAY_COMPATIBILITY_CHANGED, "policy.play.compatibility.changed"),
            entry(AuditEvent.SCHEDULE_CHANGED, "policy.schedule.changed"),
            entry(AuditEvent.POLICY_RESULT_FAILED, "policy.result.failed"),
            entry(AuditEvent.RECONCILIATION_CRASHED, "policy.reconciliation.crashed"),
            entry(AuditEvent.PAUSE_RECONCILIATION_CRASHED, "policy.pause.reconciliation.crashed"),
            entry(AuditEvent.EXEMPTION_GRANTED, "exemption.granted"),
            entry(AuditEvent.EXEMPTION_REVOKED, "exemption.revoked"),
            entry(AuditEvent.EXEMPTIONS_CLEARED, "exemption.cleared"),
            entry(AuditEvent.EXEMPTION_ROUTING_UNVERIFIED, "exemption.routing.unverified"),
            entry(AuditEvent.EXEMPTION_ROUTING_RECOVERED, "exemption.routing.recovered"),
            entry(AuditEvent.EXEMPTION_VISIBILITY_CHANGED, "exemption.visibility.changed"),
            entry(AuditEvent.EXEMPTION_CONTAINMENT_CHANGED, "exemption.containment.changed"),
            entry(AuditEvent.HOME_FILTER_CHANGED, "filter.settings.changed"),
            entry(AuditEvent.KIOSK_CONFIGURED, "kiosk.configured"),
            entry(AuditEvent.KIOSK_CLEARED, "kiosk.cleared"),
            entry(AuditEvent.KIOSK_STARTED, "kiosk.started"),
            entry(AuditEvent.KIOSK_START_FAILED, "kiosk.start.failed"),
            entry(AuditEvent.KIOSK_EXITED, "kiosk.exited"),
            entry(AuditEvent.KIOSK_ADMIN_ENTRY, "kiosk.admin.entry"),
            entry(AuditEvent.KIOSK_RESTORED, "kiosk.restored"),
            entry(AuditEvent.KIOSK_RESTORE_FAILED, "kiosk.restore.failed"),
            entry(AuditEvent.KIOSK_RESTORE_CRASHED, "kiosk.restore.crashed"),
            entry(AuditEvent.KIOSK_FAULTED, "kiosk.faulted"),
            entry(AuditEvent.MAINTENANCE_OPENED, "maintenance.opened"),
            entry(AuditEvent.MAINTENANCE_OPEN_FAILED, "maintenance.open.failed"),
            entry(AuditEvent.MAINTENANCE_CLOSED, "maintenance.closed"),
            entry(AuditEvent.MAINTENANCE_CLOSE_REASON, "maintenance.close.reason"),
            entry(AuditEvent.MAINTENANCE_RESTORE_FAILED, "maintenance.restore.failed"),
            entry(AuditEvent.MANAGEMENT_IDENTITY_REFUSED, "management.identity.refused"),
            entry(AuditEvent.MANAGEMENT_PIN_ADDED, "management.pin.added"),
            entry(AuditEvent.MANAGEMENT_PIN_REMOVED, "management.pin.removed"),
            entry(AuditEvent.UPDATE_CHECK_FAILED, "update.check.failed"),
            entry(AuditEvent.UPDATE_INSTALL_REQUESTED, "update.install.requested"),
            entry(AuditEvent.UPDATE_INSTALL_RESULT_IGNORED, "update.install.result.ignored"),
            entry(AuditEvent.UPDATE_INSTALLED, "update.installed"),
            entry(AuditEvent.UPDATE_INSTALL_FAILED, "update.install.failed"),
            entry(AuditEvent.HEALTH_EXPORTED, "health.exported"),
            entry(AuditEvent.SHELL_COMMAND, "shell.command"),
            entry(AuditEvent.FRP_CHANGED, "policy.frp.changed"),
            entry(AuditEvent.FRP_UNVERIFIED, "policy.frp.unverified"),
            entry(AuditEvent.UPDATE_WINDOW_CHANGED, "policy.update.window.changed"),
            entry(AuditEvent.UPDATE_WINDOW_UNVERIFIED, "policy.update.window.unverified"),
            entry(AuditEvent.FAMILY_FILTER_CHANGED, "policy.family.filter.changed"),
            entry(AuditEvent.FAMILY_FILTER_UNVERIFIED, "policy.family.filter.unverified"),
            entry(AuditEvent.LIGHT_PROFILE_CHANGED, "policy.light.profile.changed"),
            entry(AuditEvent.WIFI_NETWORK_CHANGED, "policy.wifi.changed"),
            entry(AuditEvent.WIFI_NETWORK_UNVERIFIED, "policy.wifi.unverified"),
            entry(AuditEvent.KIOSK_ADMIN_CONTROLS_OPENED, "kiosk.admin.controls.opened"),
            entry(AuditEvent.KIOSK_ADMIN_CONTROLS_REFUSED, "kiosk.admin.controls.refused"),
            entry(AuditEvent.KIOSK_BRIGHTNESS_CHANGED, "kiosk.brightness.changed"),
            entry(AuditEvent.KIOSK_VOLUME_CHANGED, "kiosk.volume.changed"),
            entry(AuditEvent.KIOSK_WIFI_ADDED, "kiosk.wifi.added"),
            entry(AuditEvent.KIOSK_WIFI_FAILED, "kiosk.wifi.failed"),
            entry(AuditEvent.KIOSK_WIFI_RECONNECT, "kiosk.wifi.reconnect"),
            entry(AuditEvent.KIOSK_WIFI_OPEN, "kiosk.wifi.open"),
            entry(AuditEvent.CLASSROOM_NAME_CHANGED, "policy.classroom.name.changed"),
            entry(AuditEvent.CLASSROOM_PROVISIONING_INVALID, "policy.classroom.provisioning.invalid"),
            entry(AuditEvent.CLASSROOM_SESSION_RESET_CHANGED, "policy.classroom.reset.changed"),
            entry(AuditEvent.KIOSK_SESSION_CLEARED, "kiosk.session.cleared"),
            entry(AuditEvent.KIOSK_SESSION_CLEAR_FAILED, "kiosk.session.clear.failed"),
            entry(AuditEvent.CLASSROOM_SCHOOL_HOURS_CHANGED, "policy.classroom.hours.changed"),
            entry(AuditEvent.CLASSROOM_SCHOOL_HOURS_OVERRIDE, "policy.classroom.hours.override"),
            entry(AuditEvent.CLASSROOM_UPDATE_RING_CHANGED, "policy.classroom.update.ring.changed"),
            entry(AuditEvent.UPDATE_DEFERRED, "update.deferred"),
            entry(AuditEvent.OFFLINE_ADMIN_OPENED, "remote.offline.admin.opened"),
            entry(AuditEvent.OFFLINE_ADMIN_CLOSED, "remote.offline.admin.closed"),
            entry(AuditEvent.OFFLINE_ADMIN_REFUSED, "remote.offline.admin.refused"));

    @Test
    public void eventCodesAreStableUniqueAndLowercaseDotted() {
        Map<AuditEvent, String> actual = new HashMap<>();
        for (AuditEvent event : AuditEvent.values()) {
            assertTrue(event.code(), event.code().matches("[a-z]+(\\.[a-z]+)+"));
            actual.put(event, event.code());
        }
        assertEquals(STABLE_CODES, actual);
        assertEquals("legacy", AuditEvent.LEGACY_CODE);
        assertEquals(actual.size() + 1, AuditEvent.knownCodes().size());
    }
}
