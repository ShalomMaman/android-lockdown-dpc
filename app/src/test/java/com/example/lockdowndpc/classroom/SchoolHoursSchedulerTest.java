package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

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
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowAlarmManager;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;

/**
 * The school-hours alarm (#174): exact when Android permits it, a reported
 * window otherwise, and a re-arm never skips a closing that was not applied.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SchoolHoursSchedulerTest {
    private static final SchoolHours ON = SchoolHours.DEFAULT.withEnabled(true);

    private final Context context = RuntimeEnvironment.getApplication();

    /** 2026-12-01 is a Tuesday. */
    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(ON.zone()).toInstant();
    }

    @Before
    public void schoolHoursOn() {
        SchoolClock.setForTesting(Clock.fixed(at("2026-12-01T15:59:59"), ON.zone()));
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        assertTrue(AuthorizedPolicyWriter.setSchoolHours(context, authority, ON));
        // The change re-applies the hours on the policy thread; let it finish.
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> true);
    }

    @After
    public void reset() {
        SchoolClock.setForTesting(null);
        AdminSession.lock();
    }

    @Test
    public void theAlarmIsExactWhenAndroidPermitsIt() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        assertEquals(SchoolHoursScheduler.AlarmMode.EXACT,
                SchoolHoursScheduler.armAfterPass(context, at("2026-12-01T15:59:59")));
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        assertEquals(List.of(), SchoolHoursScheduler.statusProblems(context));
    }

    @Test
    public void withoutExactAlarmsTheWindowFallbackIsReported() {
        ShadowAlarmManager.setCanScheduleExactAlarms(false);
        assertEquals(SchoolHoursScheduler.AlarmMode.INEXACT,
                SchoolHoursScheduler.armAfterPass(context, at("2026-12-01T15:59:59")));
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        assertEquals(List.of("kiosk-school-hours:alarm-inexact"), SchoolHoursScheduler.statusProblems(context));
    }

    @Test
    public void aRecordedExactAlarmIsNotTrustedOnceThePermissionIsRevoked() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        assertEquals(SchoolHoursScheduler.AlarmMode.EXACT,
                SchoolHoursScheduler.armAfterPass(context, at("2026-12-01T15:59:59")));
        ShadowAlarmManager.setCanScheduleExactAlarms(false);
        assertEquals(List.of("kiosk-school-hours:alarm-inexact"), SchoolHoursScheduler.statusProblems(context));
        assertTrue(SchoolHoursScheduler.recheckExactAlarm(context));
        assertEquals(SchoolHoursScheduler.AlarmMode.INEXACT, SchoolHoursScheduler.lastArmed(context).mode());
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
    }

    @Test
    public void aReArmAfterClosingTimeDoesNotSkipAClosingThatWasNotApplied() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        // The last pass applied the hours just before closing.
        SchoolHoursScheduler.armAfterPass(context, at("2026-12-01T15:59:59"));
        // A reboot, update or clock broadcast re-arms after closing time, before the alarm ran.
        SchoolClock.setForTesting(Clock.fixed(at("2026-12-01T16:00:30"), ON.zone()));
        SchoolHoursScheduler.schedule(context);
        // Closing time stays armed (already due, so it fires at once), not tomorrow's opening.
        assertEquals(at("2026-12-01T16:00").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        // Once a pass applied it, the next change is the opening.
        SchoolHoursScheduler.armAfterPass(context, at("2026-12-01T16:00:30"));
        assertEquals(at("2026-12-02T07:30").toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
    }

    @Test
    public void aClosingThatDidNotVerifyIsReportedUntilAPassVerifies() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        Instant now = at("2026-12-01T16:00");
        // Arm with exact alarms permitted, so only the closing problem is reported
        // (the alarm armed in @Before may have been the reported window fallback).
        assertEquals(SchoolHoursScheduler.AlarmMode.EXACT, SchoolHoursScheduler.armAfterPass(context, now));
        SchoolHoursScheduler.recordApplied(context, now, "close-failed");
        assertEquals(List.of("kiosk-school-hours:close-failed"), SchoolHoursScheduler.statusProblems(context));
        SchoolHoursScheduler.recordApplied(context, now, null);
        assertEquals(List.of(), SchoolHoursScheduler.statusProblems(context));
    }
}
