package com.example.lockdowndpc.policy;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * The cap alarm of the setup deferral ({@link SetupCompleteJobService#scheduleCapAlarm}),
 * a trigger independent of the checkpoint job, which Android may run late. Counts the
 * deferral from saved values like a checkpoint; while it still holds, that check has
 * armed the next checkpoint and alarm and nothing else happens. Once it has ended, a
 * policy pass applies the deferred hides. The work runs on the policy thread, never
 * on the broadcast thread. Not exported: only the alarm reaches it.
 */
public final class SetupDeferralAlarmReceiver extends BroadcastReceiver {
    static final String TRIGGER = "setup-deferral-cap-alarm";
    private static final String TAG = "SetupDeferralAlarm";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !SetupCompleteJobService.ACTION_CAP_ALARM.equals(intent.getAction())) {
            return;
        }
        Context app = context.getApplicationContext();
        PendingResult pending = goAsync();
        Runnable done = pending == null ? () -> { } : pending::finish;
        try {
            PolicyReconciliationCoordinator.runOnPolicyThread(() -> {
                try {
                    if (LockdownPolicyController.checkpointSetupDeferral(app)) {
                        done.run();
                        return;
                    }
                    // Queued behind this check on the same thread.
                    SetupCompleteJobService.runPass(app, TRIGGER, done);
                } catch (RuntimeException failed) {
                    // The checkpoint job and the next pass still apply the hides.
                    Log.w(TAG, "setup-cap-alarm-check-failed:" + failed.getClass().getSimpleName());
                    done.run();
                }
            });
        } catch (RuntimeException notQueued) {
            Log.w(TAG, "setup-cap-alarm-not-queued:" + notQueued.getClass().getSimpleName());
            done.run();
        }
    }
}
