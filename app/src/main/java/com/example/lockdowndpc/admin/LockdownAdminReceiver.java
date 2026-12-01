package com.example.lockdowndpc.admin;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.kiosk.KioskProvisioningSeed;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.FactoryResetProtectionStore;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.policy.SystemUpdateWindowStore;
import com.example.lockdowndpc.policy.RemoteEnrolmentGate;
import com.example.lockdowndpc.policy.RemoteTransport;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;

public final class LockdownAdminReceiver extends DeviceAdminReceiver {
    public static ComponentName componentName(Context context) {
        return new ComponentName(context, LockdownAdminReceiver.class);
    }

    @Override
    public void onEnabled(Context context, Intent intent) {
        super.onEnabled(context, intent);
    }

    @Override
    public void onProfileProvisioningComplete(Context context, Intent intent) {
        super.onProfileProvisioningComplete(context, intent);
        // Normally PolicyComplianceActivity already saved the QR code's network and
        // this is skipped; it covers platforms that never run the compliance step.
        KioskProvisioningSeed.Result wifi =
                com.example.lockdowndpc.wifi.WifiNetworks.seedFromProvisioning(context, intent);
        if (wifi.refused()) {
            Log.w("LockdownAdminReceiver", wifi.code());
        }
        if (!RemoteEnrolmentGate.permitsLocalProvisioning(intent)) {
            if (!RemoteEnrolmentGate.permits()) {
                Log.w("LockdownAdminReceiver", "remote-enrolment-disabled");
                return;
            }
            // The tablet's name is a label for the people looking after it, so a
            // remotely enrolled tablet keeps the one its QR code gave it too.
            ClassroomStore.recordNameFromProvisioning(context, intent);
            if (RemoteTransport.store(context, intent)) {
                if (PolicyComplianceActivity.isComplianceDone(context)) {
                    RemoteTransport.schedule(context);
                    return;
                }
                Log.w("LockdownAdminReceiver", "compliance-gate-skipped");
                PendingResult pending = goAsync();
                PolicyReconciliationCoordinator.reconcileForProvisioning(context, verified -> {
                    try {
                        if (Boolean.TRUE.equals(verified)) RemoteTransport.schedule(context);
                    } finally {
                        if (pending != null) pending.finish();
                    }
                });
            }
            return;
        }
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        if (dpm != null && dpm.isDeviceOwnerApp(context.getPackageName())
                && ManagementModeStore.selectLocal(context)) {
            dpm.setProfileName(componentName(context), context.getString(R.string.admin_profile_name));
            // The owner's FRP accounts, if the QR payload named them. The first
            // policy pass applies them.
            FactoryResetProtectionStore.recordFromProvisioning(context, intent);
            SystemUpdateWindowStore.recordFromProvisioning(context, intent);
            com.example.lockdowndpc.policy.FamilyFilterStore.recordFromProvisioning(context, intent);
            com.example.lockdowndpc.policy.LightProfileStore.recordFromProvisioning(context, intent);
            // The classroom switches (dg.class.*): the tablet's name and, where
            // given, the values that replace their defaults.
            ClassroomStore.recordFromProvisioning(context, intent);
            SessionResetScheduler.schedule(context);
            // Normally PolicyComplianceActivity has already seeded the QR code's
            // kiosk profile and this is SKIPPED. Where the platform never ran the
            // compliance step, seed here and let a policy pass enforce it.
            KioskProvisioningSeed.Result policySeed =
                    com.example.lockdowndpc.policy.LocalPolicySeed.seedFrom(context, intent);
            if (policySeed.refused()) {
                Log.w("LockdownAdminReceiver", policySeed.code());
            }
            KioskProvisioningSeed.Result seed = KioskProvisioningSeed.seedFrom(context, intent);
            if (seed.refused()) {
                Log.w("LockdownAdminReceiver", seed.code());
            } else if (seed.outcome() == KioskProvisioningSeed.Outcome.SEEDED
                    || policySeed.outcome() == KioskProvisioningSeed.Outcome.SEEDED) {
                // The ungated provisioning pass: on a fresh device protection has
                // never been recorded, so the ordinary gated pass would skip it and
                // leave the seeded kiosk unenforced.
                PendingResult pending = goAsync();
                PolicyReconciliationCoordinator.reconcileForProvisioning(context, verified -> {
                    try {
                        if (!Boolean.TRUE.equals(verified)) {
                            Log.w("LockdownAdminReceiver", "kiosk-provisioning-unverified");
                        }
                    } finally {
                        if (pending != null) pending.finish();
                    }
                });
            }
        }
    }
}
