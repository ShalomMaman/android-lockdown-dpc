package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.os.PersistableBundle;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.classroom.SessionReset;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.classroom.UpdateRollout;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** The classroom switches: defaults, the console writer, the QR extras and the local policy document. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ClassroomStoreTest {
    static final String NAME = "כיתה ג' – טאבלט 5";

    final Context context = RuntimeEnvironment.getApplication();

    @After
    public void lockSession() {
        AdminSession.lock();
    }

    AdminAuthority localAuthority() {
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        return authority;
    }

    static Intent provisioning(Map<String, String> extras) {
        PersistableBundle bundle = new PersistableBundle();
        extras.forEach(bundle::putString);
        return new Intent(DevicePolicyManager.ACTION_PROVISIONING_SUCCESSFUL)
                .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, bundle);
    }

    LocalPolicyDocument.Checked check(String json) {
        return LocalPolicyDocument.check(context, json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void aTabletHasNoNameUntilTheAdministratorGivesItOne() {
        assertEquals("", ClassroomStore.readDeviceName(context));
        AdminAuthority authority = localAuthority();
        assertTrue(AuthorizedPolicyWriter.setDeviceName(context, authority, " " + NAME + " "));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
        assertTrue(AuditLog.formatted(context).contains(NAME));
        assertThrows(IllegalArgumentException.class,
                () -> AuthorizedPolicyWriter.setDeviceName(context, authority, "x".repeat(41)));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
        assertTrue(AuthorizedPolicyWriter.setDeviceName(context, authority, ""));
        assertEquals("", ClassroomStore.readDeviceName(context));
    }

    @Test
    public void theQrCodeNamesTheTabletAndABadNameIsIgnoredAndAudited() {
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(ClassroomStore.EXTRA_DEVICE_NAME, NAME)));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
        ClassroomStore.recordFromProvisioning(context,
                provisioning(Map.of(ClassroomStore.EXTRA_DEVICE_NAME, "a‮b")));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
        assertTrue(AuditLog.formatted(context).contains(context.getString(
                R.string.audit_classroom_provisioning_invalid, ClassroomStore.EXTRA_DEVICE_NAME)));
        // No extras at all, or no intent, changes nothing.
        ClassroomStore.recordFromProvisioning(context, new Intent());
        ClassroomStore.recordFromProvisioning(context, null);
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
    }

    @Test
    public void aRemotelyEnrolledTabletKeepsOnlyItsName() {
        ClassroomStore.recordNameFromProvisioning(context, provisioning(Map.of(ClassroomStore.EXTRA_DEVICE_NAME, NAME)));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
    }

    @Test
    public void theDocumentCarriesTheNameAndReappliesUnchanged() {
        LocalPolicyDocument.Checked checked = check(
                "{\"schemaVersion\":1,\"classroom\":{\"deviceName\":\"" + NAME + "\"}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(NAME, checked.plan.classroom.deviceName);
        assertNull(checked.plan.kiosk);

        AdminAuthority authority = localAuthority();
        assertEquals(List.of("device-name"), ClassroomSection.save(context, checked.plan.classroom, authority));
        assertEquals(NAME, ClassroomStore.readDeviceName(context));
        assertEquals(List.of(), ClassroomSection.save(context, checked.plan.classroom, authority));

        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"classroom\":{\"deviceName\":\"" + NAME + "\""));
        LocalPolicyDocument.Checked again = check(exported);
        assertTrue(again.errors.toString(), again.getValid());
        assertEquals(List.of(), ClassroomSection.save(context, again.plan.classroom, authority));
    }

    @Test
    public void theDocumentRefusesABadNameWithoutEchoingIt() {
        assertEquals(List.of("classroom:device-name-invalid"),
                check("{\"schemaVersion\":1,\"classroom\":{\"deviceName\":\"a\\u202eb\"}}").errors);
        LocalPolicyDocument.Checked tooLong = check(
                "{\"schemaVersion\":1,\"classroom\":{\"deviceName\":\"" + "x".repeat(41) + "\"}}");
        assertFalse(tooLong.getValid());
        assertFalse(tooLong.errors.toString().contains("xxx"));
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"nickname\":\"x\"}}").getValid());
    }

    @Test
    public void theApplierWritesTheClassroomSectionFirstAndStopsOnARefusal() {
        LocalPolicyDocument.Plan plan = new LocalPolicyDocument.Plan(null, null, null, null,
                new LocalPolicyDocument.ClassroomPlan(NAME));
        LocalPolicyApplier.Outcome refused = LocalPolicyApplier.apply(plan, null, new NoKiosk() {
            @Override
            public List<String> saveClassroom(LocalPolicyDocument.ClassroomPlan classroom, AdminAuthority authority) {
                return ClassroomSection.save(context, classroom, authority);
            }
        });
        assertFalse(refused.ok());
        assertEquals("classroom:device-name:save-failed", refused.code());

        AdminAuthority authority = localAuthority();
        LocalPolicyApplier.Outcome applied = LocalPolicyApplier.apply(plan, authority, new NoKiosk() {
            @Override
            public List<String> saveClassroom(LocalPolicyDocument.ClassroomPlan classroom, AdminAuthority who) {
                return ClassroomSection.save(context, classroom, who);
            }
        });
        assertTrue(applied.ok());
        assertEquals(List.of("classroom:device-name"), applied.steps());
    }

    @Test
    public void sessionResetIsOffOnAnUnconfiguredUpgradeAndArmsTheAlarmWhenEnabled() {
        AdminAuthority authority = localAuthority();
        assertEquals(SessionReset.UNCONFIGURED, ClassroomStore.readSessionReset(context));
        android.app.AlarmManager alarms = context.getSystemService(android.app.AlarmManager.class);
        SessionResetScheduler.schedule(context);
        assertNull(org.robolectric.Shadows.shadowOf(alarms).peekNextScheduledAlarm());

        SessionReset nightly = new SessionReset(SessionReset.Mode.NIGHTLY, SessionReset.parseTime("03:15"));
        assertTrue(AuthorizedPolicyWriter.setSessionReset(context, authority, nightly));
        assertEquals(nightly, ClassroomStore.readSessionReset(context));
        assertNotNull(org.robolectric.Shadows.shadowOf(alarms).peekNextScheduledAlarm());

        assertTrue(AuthorizedPolicyWriter.setSessionReset(context, authority,
                new SessionReset(SessionReset.Mode.BUTTON, SessionReset.DEFAULT_TIME)));
        assertNull(org.robolectric.Shadows.shadowOf(alarms).peekNextScheduledAlarm());
        assertFalse(AuthorizedPolicyWriter.setSessionReset(context, null, SessionReset.PROVISIONING_DEFAULT));
    }

    @Test
    public void newProvisioningStoresBothEvenWithoutAdminExtras() {
        assertTrue(ManagementModeStore.selectLocal(context));
        ClassroomStore.recordFromProvisioning(context, new Intent(DevicePolicyManager.ACTION_PROVISIONING_SUCCESSFUL));
        assertEquals(SessionReset.PROVISIONING_DEFAULT, ClassroomStore.readSessionReset(context));
        android.app.AlarmManager alarms = context.getSystemService(android.app.AlarmManager.class);
        assertNotNull(org.robolectric.Shadows.shadowOf(alarms).peekNextScheduledAlarm());
    }

    @Test
    public void provisioningKeepsAnExplicitOffWhenTheCallbackHasNoResetExtras() {
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_SESSION_RESET, "off")));
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of()));
        assertEquals(SessionReset.UNCONFIGURED, ClassroomStore.readSessionReset(context));
    }

    @Test
    public void theQrCodeSetsTheResetAndABadValueKeepsTheDefault() {
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_SESSION_RESET, "nightly", ClassroomStore.EXTRA_SESSION_RESET_TIME, "01:45")));
        assertEquals(new SessionReset(SessionReset.Mode.NIGHTLY, SessionReset.parseTime("01:45")),
                ClassroomStore.readSessionReset(context));
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_SESSION_RESET_TIME, "25:00")));
        assertEquals("01:45", ClassroomStore.readSessionReset(context).timeText());
        assertTrue(AuditLog.formatted(context).contains(context.getString(
                R.string.audit_classroom_provisioning_invalid, ClassroomStore.EXTRA_SESSION_RESET)));
    }

    @Test
    public void theDocumentChangesOnlyTheResetFieldsItCarries() {
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of()));
        LocalPolicyDocument.Checked checked = check(
                "{\"schemaVersion\":1,\"classroom\":{\"sessionResetTime\":\"04:10\"}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        AdminAuthority authority = localAuthority();
        assertEquals(List.of("session-reset"), ClassroomSection.save(context, checked.plan.classroom, authority));
        assertEquals(new SessionReset(SessionReset.Mode.BOTH, SessionReset.parseTime("04:10")),
                ClassroomStore.readSessionReset(context));
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"sessionReset\":\"weekly\"}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"sessionResetTime\":\"4:10\"}}").getValid());
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"sessionReset\":\"both\",\"sessionResetTime\":\"04:10\""));
    }

    @Test
    public void aRecordedClearMovesTheGenerationAndIsAudited() {
        assertEquals(0L, ClassroomStore.readLastSessionClear(context));
        long before = ClassroomStore.readSessionGeneration(context);
        ClassroomStore.recordSessionCleared(context, 1234L, "button");
        assertEquals(1234L, ClassroomStore.readLastSessionClear(context));
        assertEquals(before + 1, ClassroomStore.readSessionGeneration(context));
        assertTrue(AuditLog.formatted(context).contains("button"));
    }

    @Test
    public void schoolHoursAreOffUntilTurnedOnAndTheOverrideNeedsTheConsolePin() {
        assertEquals(SchoolHours.DEFAULT, ClassroomStore.readSchoolHours(context));
        AdminAuthority authority = localAuthority();
        SchoolHours on = SchoolHours.DEFAULT.withEnabled(true);
        assertTrue(AuthorizedPolicyWriter.setSchoolHours(context, authority, on));
        assertEquals(on, ClassroomStore.readSchoolHours(context));

        assertFalse(AuthorizedPolicyWriter.openOutsideSchoolHours(context, null, 99L));
        assertEquals(0L, ClassroomStore.readOverrideUntil(context));
        assertTrue(AuthorizedPolicyWriter.openOutsideSchoolHours(context, authority, 99L));
        assertEquals(99L, ClassroomStore.readOverrideUntil(context));
        assertTrue(AuthorizedPolicyWriter.openOutsideSchoolHours(context, authority, 0L));
        assertEquals(0L, ClassroomStore.readOverrideUntil(context));
    }

    @Test
    public void theQrCodeTurnsSchoolHoursOnAndABadValueKeepsThemOff() {
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_SCHOOL_HOURS, "zzz 07:30-16:00")));
        assertEquals(SchoolHours.DEFAULT, ClassroomStore.readSchoolHours(context));
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_SCHOOL_HOURS, "sun,mon 08:00-12:00",
                ClassroomStore.EXTRA_SCHOOL_HOURS_ZONE, "Europe/London")));
        SchoolHours stored = ClassroomStore.readSchoolHours(context);
        assertTrue(stored.enabled());
        assertEquals("sun,mon 08:00-12:00", stored.wireText());
        assertEquals("Europe/London", stored.zone().getId());
    }

    @Test
    public void theDocumentMergesSchoolHoursOverTheStoredOnesAndChecksTheResult() {
        LocalPolicyDocument.Checked checked = check(
                "{\"schemaVersion\":1,\"classroom\":{\"schoolHours\":{\"enabled\":true,\"end\":\"13:00\"}}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(new SchoolHours(true, SchoolHours.DEFAULT_DAYS, SchoolHours.DEFAULT_START,
                java.time.LocalTime.of(13, 0), SchoolHours.DEFAULT_ZONE), checked.plan.classroom.schoolHours);
        assertEquals(List.of("classroom:school-hours-end-before-start"), check(
                "{\"schemaVersion\":1,\"classroom\":{\"schoolHours\":{\"end\":\"06:00\"}}}").errors);
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"schoolHours\":{\"days\":[]}}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"schoolHours\":{\"days\":[\"sun\",\"sun\"]}}}")
                .getValid());

        AdminAuthority authority = localAuthority();
        assertEquals(List.of("school-hours"), ClassroomSection.save(context, checked.plan.classroom, authority));
        LocalPolicyDocument.Checked again = check(LocalPolicyDocument.export(context));
        assertTrue(again.errors.toString(), again.getValid());
        assertEquals(List.of(), ClassroomSection.save(context, again.plan.classroom, authority));
    }

    @Test
    public void theUpdateRingDefaultsToGeneralAndIsSetEverywhere() {
        assertEquals(UpdateRollout.DEFAULT, ClassroomStore.readUpdateRollout(context));
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(
                ClassroomStore.EXTRA_UPDATE_RING, "pilot", ClassroomStore.EXTRA_UPDATE_DELAY, "48")));
        assertEquals(new UpdateRollout(UpdateRollout.Ring.PILOT, 48), ClassroomStore.readUpdateRollout(context));
        ClassroomStore.recordFromProvisioning(context, provisioning(Map.of(ClassroomStore.EXTRA_UPDATE_DELAY, "999")));
        assertEquals(48, ClassroomStore.readUpdateRollout(context).delayHours());

        LocalPolicyDocument.Checked checked = check(
                "{\"schemaVersion\":1,\"classroom\":{\"updateRing\":\"general\",\"updateDelayHours\":12}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        AdminAuthority authority = localAuthority();
        assertEquals(List.of("update-ring"), ClassroomSection.save(context, checked.plan.classroom, authority));
        assertEquals(new UpdateRollout(UpdateRollout.Ring.GENERAL, 12), ClassroomStore.readUpdateRollout(context));
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"updateDelayHours\":337}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"classroom\":{\"updateRing\":\"beta\"}}").getValid());
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"updateDelayHours\":12,\"updateRing\":\"general\""));
        assertFalse(AuthorizedPolicyWriter.setUpdateRollout(context, null, UpdateRollout.DEFAULT));
    }

    @Test
    public void theDeviceRemembersTheEarliestSignedPublicationOfAVersion() {
        com.example.lockdowndpc.updates.UpdateStateStore store = com.example.lockdowndpc.updates.UpdateStateStore.INSTANCE;
        assertEquals(1_000L, store.recordRolloutSighting(context, 23L, 1_000L));
        assertEquals(1_000L, store.recordRolloutSighting(context, 23L, 5_000L));
        assertEquals(9_000L, store.recordRolloutSighting(context, 24L, 9_000L));
    }

    /** A device without a kiosk: the classroom section never touches one. */
    abstract static class NoKiosk implements LocalPolicyApplier.Device {
        @Override
        public com.example.lockdowndpc.kiosk.KioskConfigStore.Settings readKiosk() {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskPresentation readPresentation() {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskController.Result configure(
                com.example.lockdowndpc.kiosk.KioskConfig config,
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, boolean keepLocked,
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskController.Result present(
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, AdminAuthority authority,
                java.util.function.Consumer<Boolean> done) {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskController.Result clear(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskController.Result enter(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new AssertionError();
        }

        @Override
        public com.example.lockdowndpc.kiosk.KioskController.Result exit(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new AssertionError();
        }
    }
}
