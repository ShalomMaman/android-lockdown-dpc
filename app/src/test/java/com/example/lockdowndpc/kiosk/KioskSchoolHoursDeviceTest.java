package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.ActivityManager;
import android.app.Application;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.os.PowerManager;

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
        KioskHostActivity.resetScreensForTesting();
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
        // Not yet a success: the host has not been seen in front, so the
        // closing is reported and its retry stays armed.
        assertEquals(List.of("kiosk-school-hours:close-host-unconfirmed"),
                SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
        assertEquals(at("2026-12-02T07:30").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());

        // The retry finds lock task LOCKED to Device Guard alone with the screen
        // off: the host is not pulled forward again, but the resting screen is
        // not seen either, so the closing is not yet a success.
        Shadows.shadowOf(context.getSystemService(ActivityManager.class))
                .setLockTaskModeState(ActivityManager.LOCK_TASK_MODE_LOCKED);
        Shadows.shadowOf(context.getSystemService(PowerManager.class)).turnScreenOn(false);
        shadow.clearNextStartedActivities();
        KioskController.reconcileSchoolHours(context);
        assertEquals(List.of("kiosk-school-hours:close-host-unconfirmed"),
                SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
        assertEquals(null, shadow.getNextStartedActivity());

        // The host reports its resting screen shown: now the closing is confirmed.
        KioskHostActivity.setScreensForTesting(true, true, 1);
        KioskController.reconcileSchoolHours(context);
        assertEquals(List.of(), SchoolHoursScheduler.statusProblems(context));
        assertFalse(SchoolHoursScheduler.applyProblemPending(context));
        assertEquals("a confirmed closing does not pull the host forward again",
                null, shadow.getNextStartedActivity());
        for (String problem : KioskController.readBack(context, dpm, admin)) {
            assertFalse(problem, problem.startsWith("kiosk-readback:lock-task-"));
        }

        // The alarm at opening time.
        clock("2026-12-02T07:30");
        KioskController.reconcileSchoolHours(context);
        assertTrue(dpm.isLockTaskPermitted(READER));
        assertEquals(at("2026-12-02T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
    }

    @Test
    public void aHostStillOnTheSitesDoesNotConfirmTheClosing() {
        KioskController.reconcile(context, dpm, admin, new ArrayList<>());
        lockedWithScreenOn();
        // The kiosk host is resumed, but still on the school site, not resting.
        KioskHostActivity.setScreensForTesting(false, true, 1);
        ShadowApplication shadow = Shadows.shadowOf(context);
        clock("2026-12-01T16:00");
        for (int pass = 0; pass < 2; pass++) {
            shadow.clearNextStartedActivities();
            KioskController.reconcileSchoolHours(context);
            assertFalse(dpm.isLockTaskPermitted(READER));
            assertEquals(List.of("kiosk-school-hours:close-host-unconfirmed"),
                    SchoolHoursScheduler.statusProblems(context));
            assertTrue("retry cancelled before the resting screen was shown",
                    SchoolHoursScheduler.applyProblemPending(context));
            Intent started = shadow.getNextStartedActivity();
            assertNotNull("host not sent to its resting screen", started);
            assertEquals(KioskHostActivity.class.getName(), started.getComponent().getClassName());
        }
        KioskHostActivity.setScreensForTesting(true, true, 1);
        KioskController.reconcileSchoolHours(context);
        assertFalse(SchoolHoursScheduler.applyProblemPending(context));
    }

    @Test
    public void anotherDeviceGuardScreenKeepsTheRetryArmedWithoutPullingItAway() {
        KioskController.reconcile(context, dpm, admin, new ArrayList<>());
        lockedWithScreenOn();
        // The administrator console, opened from the resting screen, is in front.
        KioskHostActivity.setScreensForTesting(false, false, 1);
        ShadowApplication shadow = Shadows.shadowOf(context);
        clock("2026-12-01T16:00");
        KioskController.reconcileSchoolHours(context);
        shadow.clearNextStartedActivities();
        KioskController.reconcileSchoolHours(context);
        assertEquals(List.of("kiosk-school-hours:close-host-unconfirmed"),
                SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
        assertEquals("the console is not pulled away", null, shadow.getNextStartedActivity());
    }

    @Test
    public void aTileDroppedBeforeTheOpeningWriteKeepsTheRetryArmed() {
        KioskController.reconcile(context, dpm, admin, new ArrayList<>());
        clock("2026-12-01T16:00");
        KioskController.reconcileSchoolHours(context);
        KioskHostActivity.setScreensForTesting(true, true, 1);
        KioskController.reconcileSchoolHours(context);
        assertFalse(SchoolHoursScheduler.applyProblemPending(context));
        // The tile now looks like a browser: it is refused before the write.
        becomeBrowser(READER);

        clock("2026-12-02T07:30");
        KioskController.reconcileSchoolHours(context);
        assertFalse(dpm.isLockTaskPermitted(READER));
        assertEquals(List.of("kiosk-school-hours:open-withheld"), SchoolHoursScheduler.statusProblems(context));
        assertTrue("opening recorded as applied with a configured tile missing",
                SchoolHoursScheduler.applyProblemPending(context));
        assertTrue(KioskController.readBack(context, dpm, admin)
                .contains("kiosk-readback:lock-task-missing:" + READER));
    }

    @Test
    public void anOpeningHeldBackByAFaultKeepsItsRetryArmedWithBackoff() {
        KioskController.reconcile(context, dpm, admin, new ArrayList<>());
        clock("2026-12-01T16:00");
        KioskHostActivity.setScreensForTesting(true, true, 1);
        KioskController.reconcileSchoolHours(context);
        assertFalse(SchoolHoursScheduler.applyProblemPending(context));
        // An app update overnight: the tile no longer passes the checks, and the
        // host faults the kiosk when it re-validates.
        Shadows.shadowOf(context.getPackageManager()).deletePackage(READER);
        assertTrue(KioskController.reportFault(context, "app:not-installed").allowed());

        Instant opening = at("2026-12-02T07:30");
        clock("2026-12-02T07:30");
        KioskController.reconcileSchoolHours(context);
        assertFalse(dpm.isLockTaskPermitted(READER));
        assertEquals(List.of("kiosk-school-hours:open-fault:app:not-installed"),
                SchoolHoursScheduler.statusProblems(context));
        assertTrue("an opening held back by a fault waits for the next boundary only",
                SchoolHoursScheduler.applyProblemPending(context));
        assertEquals(opening.toEpochMilli() + 60_000L, SchoolHoursScheduler.pendingRetryMillis(context));
        // The next school-hours change is still armed as well.
        assertEquals(at("2026-12-02T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());

        // The retry fires and the kiosk is still faulted: armed again, later.
        clock("2026-12-02T07:31");
        KioskController.reconcileSchoolHours(context);
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
        assertEquals(at("2026-12-02T07:31").toEpochMilli() + 120_000L,
                SchoolHoursScheduler.pendingRetryMillis(context));
        assertEquals(List.of("kiosk-school-hours:open-fault:app:not-installed"),
                SchoolHoursScheduler.statusProblems(context));
    }

    @Test
    public void openFaultProblemIsAStatusSafeToken() {
        assertEquals("open-fault", KioskController.openFaultProblem(""));
        assertEquals("open-fault", KioskController.openFaultProblem(null));
        assertEquals("open-fault:app:not-installed",
                KioskController.openFaultProblem("app:not-installed, site:bad host"));
        assertEquals("open-fault:x", KioskController.openFaultProblem("x \n\u202e"));
    }

    @Test
    public void aTileDroppedBeforeAnOverrideWriteKeepsTheRetryArmed() {
        clock("2026-12-01T20:00");
        KioskController.reconcile(context, dpm, admin, new ArrayList<>());
        assertFalse(dpm.isLockTaskPermitted(READER));
        becomeBrowser(READER);
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        assertTrue(AuthorizedPolicyWriter.openOutsideSchoolHours(context, authority,
                at("2026-12-01T20:30").toEpochMilli()));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> true);
        KioskController.reconcileSchoolHours(context);
        assertFalse(dpm.isLockTaskPermitted(READER));
        assertEquals(List.of("kiosk-school-hours:open-withheld"), SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
    }

    @Test
    public void tilesThatDoNotReturnDuringAnOverrideKeepTheRetryArmed() {
        List<String> errors = new ArrayList<>();
        clock("2026-12-01T20:00");
        KioskController.reconcile(context, dpm, admin, errors);
        assertFalse(dpm.isLockTaskPermitted(READER));
        // Containment can no longer be vouched for, so the tiles are withheld.
        assertTrue(KioskConfigStore.writeTileContainment(context, KioskConfigStore.readTileSuspended(context), false));
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        assertTrue(AuthorizedPolicyWriter.openOutsideSchoolHours(context, authority,
                at("2026-12-01T20:30").toEpochMilli()));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> true);
        KioskController.reconcileSchoolHours(context);
        // The override should bring the tile back; it did not, so that is
        // reported and retried rather than recorded as applied.
        assertFalse(dpm.isLockTaskPermitted(READER));
        assertEquals(List.of("kiosk-school-hours:open-withheld"), SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.applyProblemPending(context));
    }

    @Test
    public void aRevokedExactAlarmIsReArmedAndReportedOnTheNextPass() {
        List<String> errors = new ArrayList<>();
        KioskController.reconcile(context, dpm, admin, errors);
        assertEquals(SchoolHoursScheduler.AlarmMode.EXACT, SchoolHoursScheduler.lastArmed(context).mode());
        // Revoked later: Android cancels the exact alarm and sends nothing.
        ShadowAlarmManager.setCanScheduleExactAlarms(false);
        // The recorded EXACT is not trusted by the readback.
        assertTrue(SchoolHoursScheduler.statusProblems(context).contains("kiosk-school-hours:alarm-inexact"));
        // The next policy pass re-arms the window fallback.
        KioskController.reconcile(context, dpm, admin, errors);
        assertEquals(SchoolHoursScheduler.AlarmMode.INEXACT, SchoolHoursScheduler.lastArmed(context).mode());
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        // Granted again: exact once more on the next restore or pass.
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        assertTrue(SchoolHoursScheduler.recheckExactAlarm(context));
        assertEquals(SchoolHoursScheduler.AlarmMode.EXACT, SchoolHoursScheduler.lastArmed(context).mode());
        assertFalse(SchoolHoursScheduler.recheckExactAlarm(context));
    }

    private static void clock(String local) {
        SchoolClock.setForTesting(Clock.fixed(at(local), ON.zone()));
    }

    private void lockedWithScreenOn() {
        Shadows.shadowOf(context.getSystemService(ActivityManager.class))
                .setLockTaskModeState(ActivityManager.LOCK_TASK_MODE_LOCKED);
        Shadows.shadowOf(context.getSystemService(PowerManager.class)).turnScreenOn(true);
    }

    /** Gives {@code packageName} a browser entry point, so kiosk refuses it as a tile. */
    private void becomeBrowser(String packageName) {
        ShadowPackageManager packages = Shadows.shadowOf(context.getPackageManager());
        ComponentName browser = new ComponentName(packageName, packageName + ".Browser");
        packages.addActivityIfNotPresent(browser);
        IntentFilter filter = new IntentFilter(Intent.ACTION_MAIN);
        filter.addCategory(Intent.CATEGORY_APP_BROWSER);
        filter.addCategory(Intent.CATEGORY_DEFAULT);
        packages.addIntentFilterForActivity(browser, filter);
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
