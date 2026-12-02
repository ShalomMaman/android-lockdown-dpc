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

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/**
 * Issue #177 item 1: the setup.deferHides deferral is capped on the monotonic clock,
 * ends for good once capped, is reported from the stored pass, and is never held by
 * a {@code user_setup_complete} that cannot be read.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SetupDeferralCapTest {
    private static final long CAP = SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS;
    private static final long MINUTE = 60_000L;
    private static final long T0 = 1_800_000_000_000L;
    private static final long BOOT = 7L;

    private final Context context = RuntimeEnvironment.getApplication();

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
    public void aRebootDoesNotResetTheCountedTime() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, BOOT));
        assertTrue(deferring(T0, 20L * MINUTE, BOOT));
        // New boot: the monotonic clock starts over, the count does not.
        assertTrue(deferring(T0, 1_000L, BOOT + 1L));
        long counted = SetupPolicyStore.readDeferral(context).countedMillis();
        assertTrue("counted " + counted, counted >= 20L * MINUTE + 1_000L);
        // A reboot also adds the unknown time before the shutdown.
        assertEquals(20L * MINUTE + 1_000L + SetupPolicyStore.DEFERRAL_REBOOT_CREDIT_MILLIS, counted);
        // The rest of the cap still applies on the new boot.
        long left = CAP - counted;
        assertFalse(deferring(T0, 1_000L + left, BOOT + 1L));
    }

    @Test
    public void aRebootWithoutABootCountIsSeenFromTheMonotonicClock() {
        setupValue("0");
        assertTrue(deferring(T0, 25L * MINUTE, -1L));
        assertTrue(deferring(T0, 50L * MINUTE, -1L));
        assertEquals(25L * MINUTE, SetupPolicyStore.readDeferral(context).countedMillis());
        // The monotonic clock went back: a reboot. The count keeps growing.
        assertFalse(deferring(T0, 3L * MINUTE, -1L));
    }

    @Test
    public void repeatedRebootsAlwaysAddTime() {
        setupValue("0");
        assertTrue(deferring(T0, 0L, 0L));
        long previous = 0L;
        int boots = 0;
        while (deferring(T0, 0L, ++boots)) {
            long counted = SetupPolicyStore.readDeferral(context).countedMillis();
            assertTrue(counted > previous);
            previous = counted;
        }
        assertTrue(boots <= CAP / SetupPolicyStore.DEFERRAL_REBOOT_CREDIT_MILLIS + 1);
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
        SetupPolicyStore.Deferral rebooted = SetupPolicyStore.advance(later, T0, 0L, BOOT + 1L);
        assertTrue(rebooted.countedMillis() >= later.countedMillis());
        SetupPolicyStore.Deferral capped = SetupPolicyStore.advance(rebooted, T0, CAP, BOOT + 1L);
        assertTrue(capped.capReached());
        assertEquals(capped, SetupPolicyStore.advance(capped, T0 - 1L, 0L, BOOT));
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
