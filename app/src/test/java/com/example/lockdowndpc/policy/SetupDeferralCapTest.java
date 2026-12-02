package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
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
 * Issue #177 item 1: the setup.deferHides deferral is capped, reported in health,
 * and never held by a {@code user_setup_complete} that cannot be read.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SetupDeferralCapTest {
    private static final long CAP = SetupPolicyStore.SETUP_DEFERRAL_CAP_MILLIS;
    private static final long T0 = 1_800_000_000_000L;

    private final Context context = RuntimeEnvironment.getApplication();

    private void setupValue(String value) {
        Settings.Secure.putString(context.getContentResolver(), "user_setup_complete", value);
    }

    @Test
    public void theCapIsBoundedAndConservative() {
        assertEquals(30L * 60L * 1000L, CAP);
    }

    @Test
    public void deferralHoldsBeforeTheCapAndStartsOnTheFirstDeferringPass() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context, T0));
        assertEquals(T0, SetupPolicyStore.readDeferralStartedAt(context));
        assertTrue(LockdownPolicyController.deferringHides(context, T0 + CAP - 1L));
        // A later pass never moves the start.
        assertEquals(T0, SetupPolicyStore.readDeferralStartedAt(context));
    }

    @Test
    public void deferralEndsAtTheCapWhileSetupIsStillIncomplete() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context, T0));
        assertFalse(LockdownPolicyController.deferringHides(context, T0 + CAP));
        assertFalse(LockdownPolicyController.hidesDeferredForSetup(context, T0 + CAP));
    }

    @Test
    public void aClockSetBeforeTheStartEndsTheDeferral() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context, T0));
        assertFalse(LockdownPolicyController.deferringHides(context, T0 - 1L));
    }

    @Test
    public void anUnreadableValueCountsAsCompleteForTheDeferral() {
        setupValue("not-a-number");
        assertFalse(LockdownPolicyController.setupReportedIncomplete(context));
        assertFalse(LockdownPolicyController.deferringHides(context, T0));
        assertFalse(LockdownPolicyController.hidesDeferredForSetup(context, T0));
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
    public void aDeferringPassArmsTheCapPass() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context, System.currentTimeMillis()));
        JobInfo cap = context.getSystemService(JobScheduler.class)
                .getPendingJob(SetupCompleteJobService.CAP_JOB_ID);
        assertNotNull(cap);
        assertTrue(cap.getMinLatencyMillis() <= CAP);
        assertTrue(cap.getMinLatencyMillis() > CAP - 60_000L);
    }

    @Test
    public void healthCarriesTheFlagOnlyWhileHidesAreDeferred() {
        setupValue("0");
        assertTrue(LockdownPolicyController.deferringHides(context, System.currentTimeMillis()));
        assertTrue(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));

        setupValue("1");
        assertFalse(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
    }

    @Test
    public void healthDropsTheFlagOnceTheCapHasPassed() {
        setupValue("0");
        long started = System.currentTimeMillis() - CAP - 1_000L;
        assertEquals(started, SetupPolicyStore.startDeferralIfAbsent(context, started));
        assertFalse(DeviceHealthCollector.read(context).policy().verificationErrors()
                .contains(SetupPolicyStore.HIDES_DEFERRED_FLAG));
    }

    @Test
    public void withDeferHidesOffNothingIsDeferredOrFlagged() {
        setupValue("0");
        assertTrue(SetupPolicyStore.setDefersHides(context, false));
        assertFalse(LockdownPolicyController.deferringHides(context, T0));
        assertFalse(LockdownPolicyController.hidesDeferredForSetup(context, T0));
    }
}
