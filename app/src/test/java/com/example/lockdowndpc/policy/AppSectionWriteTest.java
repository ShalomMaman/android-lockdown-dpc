package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.Map;
import java.util.Set;

/** The app section of a local policy document is written all or nothing. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class AppSectionWriteTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Test
    public void aSnapshotPutsEveryValueBackExactly() {
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.BLOCK_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(context, Set.of("org.example.game"),
                Set.of("org.example.game"), Set.of()));
        Map<String, ?> before = AllowedAppsStore.snapshot(context);

        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.ALLOW_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(context, Set.of("org.example.reader"),
                Set.of("org.example.reader"), Set.of()));
        assertTrue(AllowedAppsStore.restore(context, before));

        assertEquals(before, AllowedAppsStore.snapshot(context));
        assertEquals(AllowedAppsStore.ProtectionMode.BLOCK_SELECTED, AllowedAppsStore.getProtectionMode(context));
    }

    @Test
    public void withoutAuthorityNothingIsWritten() {
        Map<String, ?> before = AllowedAppsStore.snapshot(context);
        boolean play = PlayStoreCompatibilityStore.isEnabled(context);
        assertFalse(AuthorizedPolicyWriter.setAppSection(context, null,
                AllowedAppsStore.ProtectionMode.ALLOW_SELECTED, Set.of("org.example.reader"), !play));
        assertEquals(before, AllowedAppsStore.snapshot(context));
        assertEquals(play, PlayStoreCompatibilityStore.isEnabled(context));
    }
}
