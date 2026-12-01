package com.example.lockdowndpc.classroom;

import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.policy.ClassroomStore;

import java.time.Instant;

/**
 * Outside school hours a site kiosk rests: it shows a calm screen instead of
 * its sites and the screen turns off after {@link #RESTING_TIMEOUT_MILLIS}.
 * The timeout it replaced is remembered once and put back when the kiosk
 * opens again (Android 9 and later, where a Device Owner may set it).
 */
public final class RestingScreen {
    public static final int RESTING_TIMEOUT_MILLIS = 30_000;
    private static final String TAG = "RestingScreen";

    private RestingScreen() {}

    /** Whether a site kiosk rests right now. */
    public static boolean resting(Context context) {
        return ClassroomStore.readSchoolHours(context)
                .resting(Instant.now(), ClassroomStore.readOverrideUntil(context));
    }

    /** Shortens the screen timeout, remembering the one it replaces. */
    public static void shortenTimeout(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return;
        }
        DevicePolicyManager dpm = owner(context);
        if (dpm == null) {
            return;
        }
        try {
            int current = Settings.System.getInt(context.getContentResolver(),
                    Settings.System.SCREEN_OFF_TIMEOUT, -1);
            if (current == RESTING_TIMEOUT_MILLIS) {
                return;
            }
            if (ClassroomStore.readSavedScreenTimeout(context) < 0 && current > 0) {
                ClassroomStore.recordSavedScreenTimeout(context, current);
            }
            dpm.setSystemSetting(LockdownAdminReceiver.componentName(context),
                    Settings.System.SCREEN_OFF_TIMEOUT, String.valueOf(RESTING_TIMEOUT_MILLIS));
        } catch (RuntimeException refused) {
            Log.w(TAG, "Screen timeout not shortened: " + refused.getClass().getSimpleName());
        }
    }

    /** Puts back the timeout the resting screen replaced, if it replaced one. */
    public static void restoreTimeout(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return;
        }
        int saved = ClassroomStore.readSavedScreenTimeout(context);
        DevicePolicyManager dpm = saved < 0 ? null : owner(context);
        if (dpm == null) {
            return;
        }
        try {
            dpm.setSystemSetting(LockdownAdminReceiver.componentName(context),
                    Settings.System.SCREEN_OFF_TIMEOUT, String.valueOf(saved));
            ClassroomStore.recordSavedScreenTimeout(context, -1);
        } catch (RuntimeException refused) {
            Log.w(TAG, "Screen timeout not restored: " + refused.getClass().getSimpleName());
        }
    }

    private static DevicePolicyManager owner(Context context) {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        return dpm != null && dpm.isDeviceOwnerApp(context.getPackageName()) ? dpm : null;
    }
}
