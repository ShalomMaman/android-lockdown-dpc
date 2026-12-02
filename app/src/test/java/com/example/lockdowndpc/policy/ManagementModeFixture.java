package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertTrue;

import android.content.Context;

/** Seeds the persisted state of a device already in remote management mode. */
public final class ManagementModeFixture {
    private ManagementModeFixture() {}

    public static void seedRemoteMode(Context context) {
        assertTrue(context.createDeviceProtectedStorageContext()
                .getSharedPreferences(ManagementModeStore.MARKER_PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(ManagementModeStore.MARKER_KEY, true).commit());
        assertTrue(context.getSharedPreferences(ManagementModeStore.MODE_PREFS, Context.MODE_PRIVATE)
                .edit().putString(ManagementModeStore.MODE_KEY, ManagementMode.REMOTE.name()).commit());
    }
}
