package com.example.lockdowndpc.policy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Before the first unlock the journal, in credential-encrypted storage, cannot be
 * read. When an offline administrator window still owes the restore of the
 * committed policy (the device-protected marker in [AdminRelockFloor]), the strict
 * local floor is applied with Device Owner calls alone. The full restore runs after
 * unlock (the application start and [com.example.lockdowndpc.receivers.PolicyRefreshReceiver])
 * and clears the marker only once a pass has verified the committed policy.
 */
class AdminRelockBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_LOCKED_BOOT_COMPLETED || !owesRestore(context)) return
        val pending: BroadcastReceiver.PendingResult? = goAsync()
        PolicyReconciliationCoordinator.runOnPolicyThread {
            try {
                applyFloor(context)
            } finally {
                pending?.finish()
            }
        }
    }

    internal companion object {
        fun owesRestore(context: Context): Boolean =
            AdminRelockFloor.pending(context) && ManagementModeStore.hasCommittedRemoteIntent(context)

        fun applyFloor(context: Context) {
            try {
                LockdownPolicyController.applyStrictLocalFloor(context)
            } catch (refused: RuntimeException) {
                android.util.Log.w("AdminRelockBoot", "Strict local floor unavailable", refused)
            }
        }
    }
}
