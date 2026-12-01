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
