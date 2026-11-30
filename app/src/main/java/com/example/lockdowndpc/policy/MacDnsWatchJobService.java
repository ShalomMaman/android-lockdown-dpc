package com.example.lockdowndpc.policy;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.content.Context;

/**
 * Runs {@link MacDnsWatch} off the policy thread (the probe waits on the network)
 * and queues a policy pass when the Mac's resolver goes up or down, so the
 * fallback Private DNS host is applied or removed.
 */
public final class MacDnsWatchJobService extends JobService {

    @Override
    public boolean onStartJob(JobParameters params) {
        Context context = getApplicationContext();
        Thread worker = new Thread(() -> {
            boolean queued = false;
            try {
                String macDns = FamilyFilterStore.read(context).macDns();
                MacDnsWatch.State state = MacDnsWatch.check(macDns, MacDnsWatch.UDP);
                boolean changed = MacDnsWatch.record(context, state, System.currentTimeMillis());
                // The tunnel decides lockdown and the public pin: a sign-in, a logout or
                // an expired node key needs a pass too.
                changed |= MacDnsWatch.recordPath(context, MacDnsWatch.vpnConnected(context),
                        MacDnsWatch.systemPathFiltered());
                if (changed) {
                    queued = true;
                    PolicyReconciliationCoordinator.reconcileAsync(context, "mac-dns-watch",
                            () -> jobFinished(params, false));
                }
            } finally {
                if (!queued) {
                    jobFinished(params, false);
                }
            }
        }, "mac-dns-watch");
        worker.start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        // The next period checks again.
        return false;
    }
}
