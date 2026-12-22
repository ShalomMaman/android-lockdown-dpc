package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.AlarmManager;
import android.app.Application;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;

import com.example.lockdowndpc.health.DeviceHealthCollector;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.annotation.LooperMode;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowAlarmManager;
import org.robolectric.shadows.ShadowJobService;
import org.robolectric.shadows.ShadowLooper;
import org.robolectric.shadows.ShadowSystemClock;
import org.robolectric.util.ReflectionHelpers;

import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.LongSupplier;

/**
 * Issue #177 item 1: the setup.deferHides deferral is capped on the monotonic clock,
 * decided from saved values only (never from when a job ran), ends for good once
 * capped or once anything it cannot count happens (a reboot, an unreadable boot
 * count, a checkpoint that cannot be scheduled), is reported from the stored pass,
 * and is never held by a {@code user_setup_complete} that cannot be read.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SetupDeferralCapTest {
    private static final long CAP = SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS;
    private static final long MINUTE = 60_000L;
    private static final long T0 = 1_800_000_000_000L;
    private static final long BOOT = 7L;

    private final Context context = RuntimeEnvironment.getApplication();

    @Before
    public void knownBootCount() {
        Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, (int) BOOT);
    }

    private void setupValue(String value) {
        Settings.Secure.putString(context.getContentResolver(), "user_setup_complete", value);
    }

    private boolean deferring(long wall, long realtime, long boot) {
        return LockdownPolicyController.deferringHides(context, wall, realtime, boot);
    }

    @Test
    public void theCapIsBoundedAndConservative() {
        assertEquals(30L * MINUTE, CAP);
    }

    @Test
    public void deferralHoldsBeforeTheCapAndStartsOnTheFirstDeferringPass() {
        setupValue("0");
        assertTrue(deferring(T0, 1_000L, BOOT));
        assertEquals(T0, SetupPolicyStore.readDeferral(context).startedAtWall());
        assertTrue(deferring(T0 + CAP, 1_000L + CAP - 1L, BOOT));
        // A later pass never moves the start.
        assertEquals(T0, SetupPolicyStore.readDeferral(context).startedAtWall());
        assertEquals(CAP - 1L, SetupPolicyStore.readDeferral(context).countedMillis());
    }

    @Test
    public void deferralEndsOnceTheCountedTimeReachesTheCap() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(deferring(T0 + CAP, CAP, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
    }

    @Test
    public void aWallClockMovedBackRepeatedlyCannotHoldTheDeferralOpen() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        // Every check reads the same wall time (each step back stays at or after the
        // recorded start), while monotonic time runs on.
        long realtime = 0L;
        for (int minute = 1; minute < 30; minute++) {
            realtime += MINUTE;
            assertTrue("minute " + minute, deferring(T0 + 1L, realtime, BOOT));
        }
        realtime += MINUTE;
        assertFalse(deferring(T0 + 1L, realtime, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
    }

    @Test
    public void aWallClockSetBeforeTheStartEndsTheDeferralForGood() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(deferring(T0 - 1L, 1L, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        // Setting the clock forward again does not reopen it.
        assertFalse(deferring(T0 + 1L, 2L, BOOT));
    }

    @Test
    public void aRebootDuringTheDeferralEndsIt() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertTrue(deferring(T0, 5L * MINUTE, BOOT));
        // New boot: the time between the last saved check and the shutdown is
        // unknown, so it is counted as reaching the cap.
        assertFalse(deferring(T0, 1_000L, BOOT + 1L));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        SetupPolicyStore.Deferral ended = SetupPolicyStore.readDeferral(context);
        assertEquals(SetupPolicyStore.END_REBOOT, ended.endReason());
        assertTrue(ended.countedMillis() >= CAP);
        assertEquals(SetupPolicyStore.END_REBOOT, SetupPolicyStore.readDeferralEndReason(context));
    }

    @Test
    public void aRebootWithAnUnknownGapEndsItEvenRightAfterTheStart() {
        setupValue("0");
        assertTrue(deferring(T0, 30_000L, BOOT));
        // Same boot count but the monotonic clock is below the last check: a reboot
        // whose gap is unknown, however small the times look.
        assertFalse(deferring(T0, 1L, BOOT));
        assertEquals(SetupPolicyStore.END_REBOOT, SetupPolicyStore.readDeferral(context).endReason());
        // And the wall clock does not reopen it.
        assertFalse(deferring(T0 + 1L, 2L, BOOT));
    }

    @Test
    public void anUnreadableBootCountNeverDefers() {
        setupValue("0");
        // Without a boot count a reboot could not be seen, so the deferral never starts.
        assertFalse(deferring(T0, 0L, -1L));
        assertEquals(SetupPolicyStore.END_BOOT_UNKNOWN, SetupPolicyStore.readDeferral(context).endReason());
        assertFalse(deferring(T0, 1L, BOOT));
    }

    @Test
    public void aBootCountLostMidDeferralEndsIt() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(deferring(T0, MINUTE, -1L));
        assertEquals(SetupPolicyStore.END_BOOT_UNKNOWN, SetupPolicyStore.readDeferral(context).endReason());
    }

    @Test
    public void aDelayedCheckpointCountsAllTheTimeSinceTheLastCheck() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        // The checkpoint asked for a minute later ran 10 minutes late: all of it counts.
        assertTrue(deferring(T0 + 11L * MINUTE, 11L * MINUTE, BOOT));
        assertEquals(11L * MINUTE, SetupPolicyStore.readDeferral(context).countedMillis());
        // The next ran 40 minutes later (Doze): the deferral ends at that check, with
        // the full time counted, not one checkpoint's worth.
        assertFalse(deferring(T0 + 51L * MINUTE, 51L * MINUTE, BOOT));
        SetupPolicyStore.Deferral ended = SetupPolicyStore.readDeferral(context);
        assertEquals(51L * MINUTE, ended.countedMillis());
        assertEquals(SetupPolicyStore.END_CAP, ended.endReason());
    }

    @Test
    public void neitherACheckpointNorTheCapAlarmEndsTheDeferral() {
        setupValue("0");
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        assertFalse(SetupCompleteJobService.scheduleCap(context, MINUTE, true));
        Context noAlarms = new NoAlarmContext(context);
        assertFalse(SetupCompleteJobService.scheduleCapAlarm(noAlarms, CAP));

        // Nothing would count it on an idle device: fail closed, for good.
        assertFalse(LockdownPolicyController.deferringHides(noAlarms, T0, 0L, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertEquals(SetupPolicyStore.END_NOT_SCHEDULED, SetupPolicyStore.readDeferralEndReason(context));
        assertFalse(deferring(T0, 1_000L, BOOT));
    }

    @Test
    public void neitherACheckpointNorTheCapAlarmEndsADeferralAlreadyHolding() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        scheduler.cancel(SetupCompleteJobService.CAP_JOB_ID);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        assertFalse(LockdownPolicyController.deferringHides(new NoAlarmContext(context), T0, MINUTE, BOOT));
        assertEquals(SetupPolicyStore.END_NOT_SCHEDULED, SetupPolicyStore.readDeferralEndReason(context));
    }

    /** Issue #177: the checkpoint job and the cap alarm are independent; either one keeps it bounded. */
    @Test
    public void aCheckpointThatCannotBeScheduledStillDefersWhileTheCapAlarmIsSet() {
        setupValue("0");
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(SetupPolicyStore.deferralCapReached(context));
        ShadowAlarmManager.ScheduledAlarm alarm = capAlarm();
        assertNotNull(alarm);
        assertEquals(CAP, alarm.getTriggerAtMs());
    }

    @Test
    public void anAlarmThatCannotBeSetStillDefersWhileTheCheckpointIsArmed() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(new NoAlarmContext(context), T0, 0L, BOOT));
        assertNotNull(context.getSystemService(JobScheduler.class)
                .getPendingJob(SetupCompleteJobService.CAP_JOB_ID));
    }

    /**
     * Issue #177: a deferring pass sets an alarm, independent of the checkpoint job,
     * for the monotonic time at which the cap falls due, allowed while idle.
     */
    @Test
    public void aDeferringPassSetsTheCapAlarmForWhenTheCapFallsDue() {
        setupValue("0");
        assertTrue(deferring(T0, 1_000L, BOOT));
        ShadowAlarmManager.ScheduledAlarm alarm = capAlarm();
        assertNotNull(alarm);
        assertEquals(AlarmManager.ELAPSED_REALTIME_WAKEUP, alarm.getType());
        assertEquals(1_000L + CAP, alarm.getTriggerAtMs());
        assertTrue(alarm.isAllowWhileIdle());

        // A later check re-sets it for the same moment (what is left of the cap).
        assertTrue(deferring(T0, 1_000L + 5L * MINUTE, BOOT));
        assertEquals(1, capAlarms());
        assertEquals(1_000L + CAP, capAlarm().getTriggerAtMs());
    }

    @Test
    public void theCapAlarmIsExactWhenExactAlarmsArePermitted() {
        setupValue("0");
        ShadowAlarmManager.setCanScheduleExactAlarms(true);
        try {
            assertTrue(deferring(T0, 0L, BOOT));
            assertEquals(CAP, capAlarm().getTriggerAtMs());
            assertTrue(capAlarm().isAllowWhileIdle());
        } finally {
            ShadowAlarmManager.setCanScheduleExactAlarms(false);
        }
    }

    @Test
    public void theCapAlarmIsCancelledOnceTheDeferralEnds() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertNotNull(capAlarm());
        assertFalse(deferring(T0 + CAP, CAP, BOOT));
        assertNull(capAlarm());
    }

    @Test
    public void theCapAlarmIsCancelledWhenSetupCompletes() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        setupValue("1");
        assertFalse(deferring(T0, MINUTE, BOOT));
        assertNull(capAlarm());
    }

    @Test
    public void theCapAlarmReachesTheUnexportedReceiver() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        Intent sent = Shadows.shadowOf(capAlarm().operation).getSavedIntent();
        assertEquals(SetupCompleteJobService.ACTION_CAP_ALARM, sent.getAction());
        assertEquals(SetupDeferralAlarmReceiver.class.getName(), sent.getComponent().getClassName());
    }

    @Test
    public void theAlarmReceiverIgnoresOtherIntentsAndEndsNothingWhileTheDeferralHolds() {
        setupValue("0");
        // The device clocks, as the receiver reads them.
        assertTrue(LockdownPolicyController.deferringHides(context));
        new SetupDeferralAlarmReceiver().onReceive(context, new Intent("other"));
        assertFalse(SetupPolicyStore.deferralCapReached(context));
        assertNotNull(capAlarm());
        // The alarm itself, while the deferral still holds: it counts and re-arms only.
        new SetupDeferralAlarmReceiver().onReceive(context,
                new Intent(SetupCompleteJobService.ACTION_CAP_ALARM));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        assertFalse(SetupPolicyStore.deferralCapReached(context));
        assertNotNull(capAlarm());
    }

    @Test
    public void theAlarmReceiverAfterTheCapCancelsTheAlarmAndRunsAPass() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        SetupPolicyStore.markCapReached(context, SetupPolicyStore.END_CAP);
        new SetupDeferralAlarmReceiver().onReceive(context,
                new Intent(SetupCompleteJobService.ACTION_CAP_ALARM));
        // The pass it queued runs on the policy thread; let it finish.
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        assertNull(capAlarm());
        assertTrue(SetupPolicyStore.deferralCapReached(context));
    }

    @Test
    public void aCheckpointCountsOnThePolicyThreadAndKeepsTheOriginalCapTime() {
        setupValue("0");
        long started = SystemClock.elapsedRealtime();
        assertTrue(LockdownPolicyController.deferringHides(context));
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);

        LongSupplier clock = LockdownPolicyController.elapsedRealtime;
        LockdownPolicyController.elapsedRealtime = () -> {
            long sampled = SystemClock.elapsedRealtime();
            ShadowSystemClock.advanceBy(Duration.ofSeconds(1));
            return sampled;
        };
        try {
            synchronized (LockdownPolicyController.class) {
                assertTrue(service.onStartJob(checkpointParams()));
                ShadowSystemClock.advanceBy(Duration.ofMillis(MINUTE));
                assertFalse(job.getIsJobFinished());
                assertEquals(0L, SetupPolicyStore.readDeferral(context).countedMillis());
            }
            PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
            ShadowLooper.idleMainLooper();
        } finally {
            LockdownPolicyController.elapsedRealtime = clock;
        }

        assertEquals(MINUTE, SetupPolicyStore.readDeferral(context).countedMillis());
        assertEquals(started + CAP, capAlarm().getTriggerAtMs());
        assertTrue(job.getIsJobFinished());
        assertFalse(job.getIsRescheduleNeeded());
    }

    @Test
    public void aHoldingCheckpointReplacesThePendingJobWithTheRemainingDelay() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        JobInfo previous = scheduler.getPendingJob(SetupCompleteJobService.CAP_JOB_ID);
        assertNotNull(previous);
        assertEquals(SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS, previous.getMinLatencyMillis());

        long remaining = SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS / 2;
        ShadowSystemClock.advanceBy(Duration.ofMillis(CAP - remaining));
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        assertTrue(service.onStartJob(checkpointParams()));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        ShadowLooper.idleMainLooper();

        JobInfo next = scheduler.getPendingJob(SetupCompleteJobService.CAP_JOB_ID);
        assertNotNull(next);
        assertNotSame(previous, next);
        assertEquals(remaining, next.getMinLatencyMillis());
        assertTrue(SetupPolicyStore.readDeferral(context).holds());
    }

    @Test
    public void rearmingPersistsTheEndReasonOfADamagedRecord() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        SharedPreferences prefs = context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE);
        assertTrue(prefs.edit().remove("deferral_counted_millis").commit());

        boolean rearmed = ReflectionHelpers.callStaticMethod(SetupCompleteJobService.class, "rearmCheckpoint",
                ReflectionHelpers.ClassParameter.from(Context.class, context));

        assertFalse(rearmed);
        assertTrue(prefs.getBoolean("deferral_cap_reached", false));
        assertEquals(SetupPolicyStore.END_STATE_LOST, SetupPolicyStore.readDeferralEndReason(context));
    }

    @Test
    public void aCheckpointThatRunsAtTheCapEndsTheDeferral() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);

        synchronized (LockdownPolicyController.class) {
            assertTrue(service.onStartJob(checkpointParams()));
            ShadowSystemClock.advanceBy(Duration.ofMillis(CAP));
        }
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        ShadowLooper.idleMainLooper();

        assertEquals(SetupPolicyStore.END_CAP, SetupPolicyStore.readDeferralEndReason(context));
        assertNull(capAlarm());
        assertTrue(job.getIsJobFinished());
        assertFalse(job.getIsRescheduleNeeded());
    }

    @Test
    public void aFailedCheckpointRequestsRetryAndLeavesTheAlarmArmed() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        long capAt = capAlarm().getTriggerAtMs();
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);
        LongSupplier clock = LockdownPolicyController.elapsedRealtime;
        LockdownPolicyController.elapsedRealtime = () -> { throw new IllegalStateException("clock unavailable"); };
        try {
            assertTrue(service.onStartJob(checkpointParams()));
            PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
            ShadowLooper.idleMainLooper();
            assertTrue(job.getIsJobFinished());
            assertTrue(job.getIsRescheduleNeeded());
            assertEquals(capAt, capAlarm().getTriggerAtMs());
        } finally {
            LockdownPolicyController.elapsedRealtime = clock;
        }
    }

    @Test
    @Config(application = UnavailablePolicyService.class)
    public void aFailedFollowUpPassRequestsRetry() {
        assertTrue(ManagementModeStore.selectLocal(context));
        setupValue("1");
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);

        ((UnavailablePolicyService) context).unavailable = true;
        assertTrue(service.onStartJob(checkpointParams()));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        ShadowLooper.idleMainLooper();

        assertTrue(job.getIsJobFinished());
        assertTrue(job.getIsRescheduleNeeded());
    }

    public static class UnavailablePolicyService extends Application {
        boolean unavailable;

        @Override
        public Object getSystemService(String name) {
            if (unavailable && Context.DEVICE_POLICY_SERVICE.equals(name)) {
                throw new IllegalStateException("policy service unavailable");
            }
            return super.getSystemService(name);
        }
    }

    @Test
    @Config(application = Application.class, shadows = RejectPolicySubmission.class)
    public void aRejectedCheckpointRequestsRetry() {
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);

        assertTrue(service.onStartJob(checkpointParams()));
        ShadowLooper.idleMainLooper();

        assertTrue(job.getIsJobFinished());
        assertTrue(job.getIsRescheduleNeeded());
    }

    @Implements(PolicyReconciliationCoordinator.class)
    public static class RejectPolicySubmission {
        @Implementation
        protected static void runOnPolicyThread(Runnable work) {
            throw new RejectedExecutionException();
        }
    }

    @Test
    @LooperMode(LooperMode.Mode.PAUSED)
    public void stoppingACheckpointRequestsRetryWithoutFinishingTheStoppedJob() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        SetupCompleteJobService service = Robolectric.buildService(SetupCompleteJobService.class).create().get();
        ShadowJobService job = Shadow.extract(service);

        assertTrue(service.onStartJob(checkpointParams()));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> null);
        assertTrue(service.onStopJob(checkpointParams()));
        ShadowLooper.idleMainLooper();

        assertFalse(job.getIsJobFinished());
    }

    private static JobParameters checkpointParams() {
        JobParameters params = Shadow.newInstanceOf(JobParameters.class);
        ReflectionHelpers.setField(params, "jobId", SetupCompleteJobService.CAP_JOB_ID);
        return params;
    }

    /**
     * Issue #177: the cap marker is saved with a checked commit. When the write
     * fails the deferral is still over for this process, and a later read that
     * fails counts as the cap reached.
     */
    @Test
    public void aCapMarkerThatCannotBeSavedStillEndsTheDeferralInThisProcess() {
        setupValue("0");
        FailingCommitContext failing = new FailingCommitContext(context);
        assertFalse(SetupPolicyStore.markCapReached(failing, SetupPolicyStore.END_NOT_SCHEDULED));
        assertFalse(context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE)
                .getBoolean("deferral_cap_reached", false));

        assertTrue(SetupPolicyStore.deferralCapReached(failing));
        assertTrue(SetupPolicyStore.readDeferral(failing).capReached());
        assertEquals(SetupPolicyStore.END_NOT_SCHEDULED, SetupPolicyStore.readDeferralEndReason(failing));
        assertFalse(LockdownPolicyController.deferringHides(failing, T0, MINUTE, BOOT));
        assertFalse(LockdownPolicyController.deferringHides(failing, T0, 2L * MINUTE, BOOT));
    }

    @Test
    public void aCountThatCannotBeSavedEndsTheDeferralForThisProcess() {
        setupValue("0");
        FailingCommitContext failing = new FailingCommitContext(context);
        SetupPolicyStore.Deferral counted = SetupPolicyStore.countDeferral(failing, T0, 0L, BOOT);
        assertTrue(counted.capReached());
        assertEquals(SetupPolicyStore.END_STORAGE, counted.endReason());
        assertFalse(LockdownPolicyController.deferringHides(failing, T0, MINUTE, BOOT));
    }

    @Test
    public void anUnreadableMarkerCountsAsTheCapReached() {
        setupValue("0");
        UnreadableContext unreadable = new UnreadableContext(context);
        assertTrue(SetupPolicyStore.deferralCapReached(unreadable));
        assertFalse(LockdownPolicyController.deferringHides(unreadable, T0, 0L, BOOT));
    }

    /**
     * Issue #177: preferences that come back empty after a deferral started must not
     * look like a first run and restart the window. The no-backup sentinel written
     * when the deferral started tells the two apart.
     */
    @Test
    public void aLostRecordAfterTheDeferralStartedCountsAsTheCapReached() {
        setupValue("0");
        assertFalse(SetupPolicyStore.deferralStartedBefore(context));
        assertTrue(deferring(T0, 0L, BOOT));
        assertTrue(new java.io.File(context.getNoBackupFilesDir(),
                SetupPolicyStore.DEFERRAL_STARTED_SENTINEL).exists());
        // The preferences are damaged and load empty.
        assertTrue(context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE).edit().clear().commit());
        assertNull(SetupPolicyStore.readDeferral(context));

        assertFalse(deferring(T0, MINUTE, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertEquals(SetupPolicyStore.END_STATE_LOST, SetupPolicyStore.readDeferralEndReason(context));
        assertFalse(deferring(T0, 2L * MINUTE, BOOT));
    }

    /**
     * Issue #177: an incomplete record (a field missing, or one that cannot be read
     * as a number, such as the counted time) is damaged and counts as the cap
     * reached; a missing count never defaults to zero, with or without the sentinel.
     * One case per test: the in-process end is kept per application.
     */
    @Test
    public void aMissingCountedTimeCountsAsTheCapReachedNeverAsZero() {
        assertDamagedRecordEndsTheDeferral("deferral_counted_millis", false, true);
    }

    @Test
    public void anUnparsableCountedTimeCountsAsTheCapReached() {
        assertDamagedRecordEndsTheDeferral("deferral_counted_millis", true, true);
    }

    @Test
    public void aMissingCountedTimeWithoutTheSentinelStillCountsAsTheCapReached() {
        assertDamagedRecordEndsTheDeferral("deferral_counted_millis", false, false);
    }

    @Test
    public void aMissingStartCountsAsTheCapReached() {
        assertDamagedRecordEndsTheDeferral("deferral_started_at", false, true);
    }

    @Test
    public void aPartialRecordWithOnlyAnEndReasonIsEndedNotAFirstRun() {
        setupValue("0");
        // Ended on its first check: no sentinel, no timing fields, no cap flag.
        assertFalse(SetupPolicyStore.deferralStartedBefore(context));
        assertTrue(context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE).edit()
                .putString("deferral_end_reason", SetupPolicyStore.END_BOOT_UNKNOWN).commit());

        SetupPolicyStore.Deferral read = SetupPolicyStore.readDeferral(context);
        assertNotNull(read);
        assertTrue(read.capReached());
        assertEquals(SetupPolicyStore.END_BOOT_UNKNOWN, read.endReason());
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertFalse(deferring(T0, 0L, BOOT));
    }

    @Test
    public void anUnparsableMarkCountsAsTheCapReached() {
        assertDamagedRecordEndsTheDeferral("deferral_mark_realtime", true, false);
    }

    @Test
    public void aMissingBootMarkCountsAsTheCapReached() {
        assertDamagedRecordEndsTheDeferral("deferral_mark_boot", false, true);
    }

    private void assertDamagedRecordEndsTheDeferral(String field, boolean unparsable, boolean sentinel) {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertTrue(deferring(T0, 5L * MINUTE, BOOT));
        android.content.SharedPreferences prefs = context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE);
        assertTrue(prefs.contains(field));
        android.content.SharedPreferences.Editor damage = prefs.edit();
        if (unparsable) {
            damage.putString(field, "x");
        } else {
            damage.remove(field);
        }
        assertTrue(damage.commit());
        if (!sentinel) {
            assertTrue(new java.io.File(context.getNoBackupFilesDir(),
                    SetupPolicyStore.DEFERRAL_STARTED_SENTINEL).delete());
        }

        assertTrue(SetupPolicyStore.readDeferral(context).capReached());
        assertFalse(deferring(T0, 6L * MINUTE, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertEquals(SetupPolicyStore.END_STATE_LOST, SetupPolicyStore.readDeferralEndReason(context));
        assertTrue(prefs.getBoolean("deferral_cap_reached", false));
        assertFalse(deferring(T0, 7L * MINUTE, BOOT));
    }

    /**
     * Issue #204: the completion fields (cap flag, end reason) are checked together
     * with the timing fields. A record that disagrees with itself counts as the cap
     * reached, so a lost cap flag never revives an ended deferral.
     */
    @Test
    public void anEndReasonWithoutTheCapFlagCountsAsTheCapReached() {
        assertInconsistentCompletionEndsTheDeferral(
                prefs -> prefs.edit().putString("deferral_end_reason", SetupPolicyStore.END_REBOOT));
    }

    @Test
    public void aCountAtTheCapWithoutTheCapFlagCountsAsTheCapReached() {
        assertInconsistentCompletionEndsTheDeferral(
                prefs -> prefs.edit().putLong("deferral_counted_millis", CAP));
    }

    @Test
    public void anUnparsableCapFlagCountsAsTheCapReached() {
        assertInconsistentCompletionEndsTheDeferral(
                prefs -> prefs.edit().putString("deferral_cap_reached", "maybe"));
    }

    private void assertInconsistentCompletionEndsTheDeferral(
            java.util.function.Function<SharedPreferences, SharedPreferences.Editor> damage) {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertTrue(deferring(T0, 5L * MINUTE, BOOT));
        SharedPreferences prefs = context.getSharedPreferences("setup_policy", Context.MODE_PRIVATE);
        assertTrue(damage.apply(prefs).commit());

        assertTrue(SetupPolicyStore.readDeferral(context).capReached());
        assertFalse(deferring(T0, 6L * MINUTE, BOOT));
        // The next check saves the end marker.
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertFalse(deferring(T0, 7L * MINUTE, BOOT));
    }

    /** Issue #177: a true first run has neither record nor sentinel and defers as before. */
    @Test
    public void aFirstRunWithoutTheSentinelStillStartsTheDeferral() {
        setupValue("0");
        assertNull(SetupPolicyStore.readDeferral(context));
        assertFalse(SetupPolicyStore.deferralStartedBefore(context));
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(SetupPolicyStore.deferralCapReached(context));
        assertTrue(SetupPolicyStore.deferralStartedBefore(context));
    }

    /** Issue #177: a sentinel that cannot be written never lets the deferral start. */
    @Test
    public void aSentinelThatCannotBeWrittenNeverDefers() throws Exception {
        setupValue("0");
        java.io.File notADirectory = new java.io.File(context.getCacheDir(), "not-a-directory");
        assertTrue(notADirectory.createNewFile());
        NoBackupUnwritableContext unwritable = new NoBackupUnwritableContext(context, notADirectory);
        assertFalse(LockdownPolicyController.deferringHides(unwritable, T0, 0L, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(unwritable));
        assertEquals(SetupPolicyStore.END_STORAGE, SetupPolicyStore.readDeferralEndReason(unwritable));
    }

    /** Its own application context, whose no-backup directory cannot hold files. */
    private static final class NoBackupUnwritableContext extends ContextWrapper {
        private final java.io.File noBackup;

        NoBackupUnwritableContext(Context base, java.io.File noBackup) {
            super(base);
            this.noBackup = noBackup;
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }

        @Override
        public java.io.File getNoBackupFilesDir() {
            return noBackup;
        }
    }

    private ShadowAlarmManager.ScheduledAlarm capAlarm() {
        for (ShadowAlarmManager.ScheduledAlarm alarm : Shadows.shadowOf(
                context.getSystemService(AlarmManager.class)).getScheduledAlarms()) {
            if (alarm.operation != null && SetupCompleteJobService.ACTION_CAP_ALARM.equals(
                    Shadows.shadowOf(alarm.operation).getSavedIntent().getAction())) {
                return alarm;
            }
        }
        return null;
    }

    private int capAlarms() {
        int count = 0;
        for (ShadowAlarmManager.ScheduledAlarm alarm : Shadows.shadowOf(
                context.getSystemService(AlarmManager.class)).getScheduledAlarms()) {
            if (alarm.operation != null && SetupCompleteJobService.ACTION_CAP_ALARM.equals(
                    Shadows.shadowOf(alarm.operation).getSavedIntent().getAction())) {
                count++;
            }
        }
        return count;
    }

    /** A context without an alarm service. */
    private static final class NoAlarmContext extends ContextWrapper {
        NoAlarmContext(Context base) {
            super(base);
        }

        @Override
        public Object getSystemService(String name) {
            return Context.ALARM_SERVICE.equals(name) ? null : super.getSystemService(name);
        }
    }

    /** Its own application context, whose setup preferences never commit a write. */
    private static final class FailingCommitContext extends ContextWrapper {
        FailingCommitContext(Context base) {
            super(base);
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            SharedPreferences real = super.getSharedPreferences(name, mode);
            return "setup_policy".equals(name) ? new FailingCommitPreferences(real) : real;
        }
    }

    /** Its own application context, whose setup preferences cannot be read. */
    private static final class UnreadableContext extends ContextWrapper {
        UnreadableContext(Context base) {
            super(base);
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            if ("setup_policy".equals(name)) {
                throw new IllegalStateException("unreadable");
            }
            return super.getSharedPreferences(name, mode);
        }
    }

    /** Reads from the real file; every write is dropped and commit() reports failure. */
    private static final class FailingCommitPreferences implements SharedPreferences {
        private final SharedPreferences real;

        FailingCommitPreferences(SharedPreferences real) {
            this.real = real;
        }

        @Override public Map<String, ?> getAll() { return real.getAll(); }
        @Override public String getString(String key, String fallback) { return real.getString(key, fallback); }
        @Override public Set<String> getStringSet(String key, Set<String> fallback) { return real.getStringSet(key, fallback); }
        @Override public int getInt(String key, int fallback) { return real.getInt(key, fallback); }
        @Override public long getLong(String key, long fallback) { return real.getLong(key, fallback); }
        @Override public float getFloat(String key, float fallback) { return real.getFloat(key, fallback); }
        @Override public boolean getBoolean(String key, boolean fallback) { return real.getBoolean(key, fallback); }
        @Override public boolean contains(String key) { return real.contains(key); }
        @Override public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) { }
        @Override public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) { }

        @Override
        public Editor edit() {
            return new Editor() {
                @Override public Editor putString(String key, String value) { return this; }
                @Override public Editor putStringSet(String key, Set<String> values) { return this; }
                @Override public Editor putInt(String key, int value) { return this; }
                @Override public Editor putLong(String key, long value) { return this; }
                @Override public Editor putFloat(String key, float value) { return this; }
                @Override public Editor putBoolean(String key, boolean value) { return this; }
                @Override public Editor remove(String key) { return this; }
                @Override public Editor clear() { return this; }
                @Override public boolean commit() { return false; }
                @Override public void apply() { }
            };
        }
    }

    @Test
    public void theCapMarkerIsPermanent() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertFalse(deferring(T0, CAP, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));

        // Nothing reopens it: the owner switch toggled, setup reported running again,
        // a new boot, a clock set anywhere.
        assertTrue(SetupPolicyStore.setDefersHides(context, false));
        assertTrue(SetupPolicyStore.setDefersHides(context, true));
        setupValue("1");
        assertFalse(deferring(T0, 0L, BOOT));
        setupValue("0");
        assertFalse(deferring(T0, 0L, BOOT + 1L));
        assertFalse(deferring(T0 - CAP, 0L, BOOT + 2L));
        assertFalse(deferring(T0 + CAP, 0L, -1L));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertTrue(SetupPolicyStore.readDeferral(context).capReached());
    }

    @Test
    public void theCountIsPureAndNeverGoesDown() {
        SetupPolicyStore.Deferral first = SetupPolicyStore.advance(null, T0, 5_000L, BOOT);
        assertEquals(0L, first.countedMillis());
        SetupPolicyStore.Deferral later = SetupPolicyStore.advance(first, T0, 65_000L, BOOT);
        assertEquals(60_000L, later.countedMillis());
        SetupPolicyStore.Deferral capped = SetupPolicyStore.advance(later, T0, 5_000L + CAP, BOOT);
        assertTrue(capped.capReached());
        assertEquals(SetupPolicyStore.END_CAP, capped.endReason());
        assertEquals(capped, SetupPolicyStore.advance(capped, T0 - 1L, 0L, BOOT));
        // A reboot never lowers the count: it ends with at least the cap counted.
        SetupPolicyStore.Deferral rebooted = SetupPolicyStore.advance(later, T0, 0L, BOOT + 1L);
        assertTrue(rebooted.capReached());
        assertTrue(rebooted.countedMillis() >= Math.max(later.countedMillis(), CAP));
        // An unreadable boot count at the first check never starts a deferral.
        assertTrue(SetupPolicyStore.advance(null, T0, 0L, -1L).capReached());
    }

    @Test
    public void anUnreadableValueCountsAsCompleteForTheDeferral() {
        setupValue("not-a-number");
        assertFalse(LockdownPolicyController.setupReportedIncomplete(context));
        assertFalse(deferring(T0, 0L, BOOT));
        assertNull(SetupPolicyStore.readDeferral(context));
        // The setup wizard keeps its own, opposite default: it is still left alone.
        assertFalse(LockdownPolicyController.isUserSetupComplete(context));
    }

    @Test
    public void anAbsentValueStillMeansSetupIsRunning() {
        // Android writes user_setup_complete only when setup ends.
        assertTrue(LockdownPolicyController.setupReportedIncomplete(context));
        setupValue("1");
        assertFalse(LockdownPolicyController.setupReportedIncomplete(context));
    }

    @Test
    public void aDeferringPassArmsTheNextCheckpoint() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context));
        JobInfo cap = context.getSystemService(JobScheduler.class)
                .getPendingJob(SetupCompleteJobService.CAP_JOB_ID);
        assertNotNull(cap);
        assertTrue(cap.getMinLatencyMillis() <= SetupPolicyStore.DEFERRAL_CHECKPOINT_MILLIS);
    }

    @Test
    public void healthFollowsTheStoredPassNotALiveReading() {
        setupValue("0");
        SetupPolicyStore.recordPassDeferredHides(context, true);
        assertTrue(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
        // Setup completing does not by itself apply the hides; the flag stays until a
        // pass applies them.
        setupValue("1");
        assertTrue(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
        SetupPolicyStore.recordPassDeferredHides(context, false);
        assertFalse(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
    }

    @Test
    public void withDeferHidesOffNothingIsDeferred() {
        setupValue("0");
        assertTrue(SetupPolicyStore.setDefersHides(context, false));
        assertFalse(deferring(T0, 0L, BOOT));
        assertNull(SetupPolicyStore.readDeferral(context));
    }
}
