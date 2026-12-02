package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.Context;
import android.provider.Settings;

import com.example.lockdowndpc.health.DeviceHealthCollector;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;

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
    public void aCheckpointThatCannotBeScheduledEndsTheDeferral() {
        setupValue("0");
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        assertFalse(SetupCompleteJobService.scheduleCap(context, MINUTE, true));

        // No checkpoint would count it on an idle device: fail closed, for good.
        assertFalse(deferring(T0, 0L, BOOT));
        assertTrue(SetupPolicyStore.deferralCapReached(context));
        assertEquals(SetupPolicyStore.END_NOT_SCHEDULED, SetupPolicyStore.readDeferralEndReason(context));
        assertFalse(deferring(T0, 1_000L, BOOT));
    }

    @Test
    public void aCheckpointThatCannotBeScheduledEndsADeferralAlreadyHolding() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        scheduler.cancel(SetupCompleteJobService.CAP_JOB_ID);
        Shadows.shadowOf(scheduler).failOnJob(SetupCompleteJobService.CAP_JOB_ID);
        assertFalse(deferring(T0, MINUTE, BOOT));
        assertEquals(SetupPolicyStore.END_NOT_SCHEDULED, SetupPolicyStore.readDeferralEndReason(context));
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
