package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.classroom.SchoolClock;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.classroom.SchoolHoursScheduler;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowAlarmManager;
import org.robolectric.shadows.ShadowApplication;
import org.robolectric.shadows.ShadowPackageManager;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * #174 through the kiosk pass on a device owner: the school-hours alarm at
 * closing time takes the app tile out of lock task, reads that back and brings
 * the host forward; at opening the tile is permitted again.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public final class KioskSchoolHoursDeviceTest {
    private static final String READER = "org.example.reader";
    private static final SchoolHours ON = SchoolHours.DEFAULT.withEnabled(true);
    private static final KioskConfig SCHOOL = KioskConfig.multiSite(
            List.of(new KioskSite("קידום קריאה", "https://kidumlemida.com/")), List.of(),
            List.of(new KioskApp("ספרייה", READER)));

    private Application context;
    private DevicePolicyManager dpm;
    private ComponentName admin;

    /** 2026-12-01 is a Tuesday. */
    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(ON.zone()).toInstant();
    }

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        dpm = context.getSystemService(DevicePolicyManager.class);
        admin = LockdownAdminReceiver.componentName(context);
        Shadows.shadowOf(dpm).setDeviceOwner(admin);
        install(READER);
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        clock("2026-12-01T15:59");
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        assertTrue(AuthorizedPolicyWriter.setSchoolHours(context, authority, ON));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> true);
        assertTrue(KioskConfigStore.writeConfig(context, SCHOOL, "", KioskState.ACTIVE));
    }

    @After
    public void tearDown() {
        SchoolClock.setForTesting(null);
        AdminSession.lock();
    }

    @Test
    public void closingTimeTakesTheOpenTileOutOfLockTaskAndBringsTheHostForward() {
        List<String> errors = new ArrayList<>();
        KioskController.reconcile(context, dpm, admin, errors);
        assertTrue(dpm.isLockTaskPermitted(READER));
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        ShadowApplication shadow = Shadows.shadowOf(context);
        // Only what the closing starts is looked at below.
        shadow.clearNextStartedActivities();

        // The alarm at closing time.
        clock("2026-12-01T16:00");
        KioskController.reconcileSchoolHours(context);

        assertFalse(dpm.isLockTaskPermitted(READER));
        assertTrue(dpm.isLockTaskPermitted(context.getPackageName()));
        Intent started = shadow.getNextStartedActivity();
        assertNotNull("host not brought forward", started);
        assertEquals(KioskHostActivity.class.getName(), started.getComponent().getClassName());
        assertEquals(List.of(), SchoolHoursScheduler.statusProblems(context));
        assertEquals(at("2026-12-02T07:30").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        for (String problem : KioskController.readBack(context, dpm, admin)) {
            assertFalse(problem, problem.startsWith("kiosk-readback:lock-task-"));
        }

        // The alarm at opening time.
        clock("2026-12-02T07:30");
        KioskController.reconcileSchoolHours(context);
        assertTrue(dpm.isLockTaskPermitted(READER));
        assertEquals(at("2026-12-02T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
    }

    private static void clock(String local) {
        SchoolClock.setForTesting(Clock.fixed(at(local), ON.zone()));
    }

    private void install(String packageName) {
        ShadowPackageManager packages = Shadows.shadowOf(context.getPackageManager());
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.flags = ApplicationInfo.FLAG_INSTALLED;
        info.applicationInfo.enabled = true;
        packages.installPackage(info);
        ComponentName main = new ComponentName(packageName, packageName + ".Main");
        packages.addActivityIfNotPresent(main);
        IntentFilter launcher = new IntentFilter(Intent.ACTION_MAIN);
        launcher.addCategory(Intent.CATEGORY_LAUNCHER);
        packages.addIntentFilterForActivity(main, launcher);
    }
}
