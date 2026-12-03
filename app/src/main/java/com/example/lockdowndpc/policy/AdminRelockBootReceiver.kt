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
        if (intent.action != Intent.ACTION_LOCKED_BOOT_COMPLETED) return
        if (!owesRestore(context)) {
            lastOutcome = NOT_OWED
            return
        }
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
        const val NOT_OWED = "not-owed"

        /** The last locked-boot outcome: [NOT_OWED], `applied:<what failed>` or `failed:<exception>`. */
        @Volatile var lastOutcome: String? = null

        /**
         * A pending restore with a remote intent that is present, or unreadable: an
         * unreadable mode marker never skips the floor, only a proven absent one does.
         */
        fun owesRestore(context: Context): Boolean =
            AdminRelockFloor.pending(context) && (ManagementModeStore.hasCommittedRemoteIntent(context) ||
                ManagementModeStore.hasUnreadableRemoteIntent(context))

        fun applyFloor(context: Context) {
            lastOutcome = try {
                "applied:" + LockdownPolicyController.applyStrictLocalFloor(context)
            } catch (refused: RuntimeException) {
                android.util.Log.w("AdminRelockBoot", "Strict local floor unavailable", refused)
                "failed:$refused"
            }
        }
    }
}
