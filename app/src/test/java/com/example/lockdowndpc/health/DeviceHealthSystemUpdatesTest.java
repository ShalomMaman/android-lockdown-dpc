package com.example.lockdowndpc.health;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.app.admin.SystemUpdateInfo;
import android.content.Context;
import android.content.res.Configuration;

import java.util.List;
import java.util.Locale;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** Pending OTA and the install window in the health snapshot, report and export. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class DeviceHealthSystemUpdatesTest {

    private static String render(String tag, DeviceHealthSnapshot.SystemUpdates system) {
        Context base = RuntimeEnvironment.getApplication();
        Configuration configuration = new Configuration(base.getResources().getConfiguration());
        configuration.setLocale(Locale.forLanguageTag(tag));
        Context context = base.createConfigurationContext(configuration);
        StringBuilder out = new StringBuilder();
        DeviceHealthReport.appendSystemUpdates(out, system, context::getString, millis -> "T" + millis);
        return out.toString();
    }

    @Test
    public void noPendingUpdateIsNone() {
        DeviceHealthSnapshot.SystemUpdates system =
                DeviceHealthCollector.systemUpdatesFrom("02:00-04:00", true, -1L, -1);
        assertEquals(DeviceHealthSnapshot.PendingUpdate.NONE, system.pending());
        assertEquals(0L, system.pendingReceivedAtMillis());
    }

    @Test
    public void pendingSecurityPatchIsReported() {
        DeviceHealthSnapshot.SystemUpdates system = DeviceHealthCollector.systemUpdatesFrom(
                "02:00-04:00", true, 1_700_000_000_000L, SystemUpdateInfo.SECURITY_PATCH_STATE_TRUE);
        assertEquals(DeviceHealthSnapshot.PendingUpdate.PENDING, system.pending());
        assertEquals(DeviceHealthSnapshot.PatchState.SECURITY_PATCH, system.patch());
        assertEquals(DeviceHealthSnapshot.PatchState.NOT_SECURITY_PATCH, DeviceHealthCollector.systemUpdatesFrom(
                "", false, 1L, SystemUpdateInfo.SECURITY_PATCH_STATE_FALSE).patch());
        assertEquals(DeviceHealthSnapshot.PatchState.UNKNOWN, DeviceHealthCollector.systemUpdatesFrom(
                "", false, 1L, SystemUpdateInfo.SECURITY_PATCH_STATE_UNKNOWN).patch());
    }

    @Test
    public void reportIsInEnglishAndHebrewWithTheWindowIsolated() {
        DeviceHealthSnapshot.SystemUpdates system = new DeviceHealthSnapshot.SystemUpdates(
                "02:00-04:00", true, DeviceHealthSnapshot.PendingUpdate.PENDING, 42L,
                DeviceHealthSnapshot.PatchState.SECURITY_PATCH);
        String english = render("en", system);
        String hebrew = render("iw", system);
        assertTrue(english, english.startsWith("System updates"));
        assertTrue(english, english.contains("Install window: ⁦02:00-04:00⁩"));
        assertTrue(english, english.contains("received T42. Security patch: yes"));
        assertTrue(hebrew, hebrew.startsWith("עדכוני מערכת"));
        assertTrue(hebrew, hebrew.contains("⁦02:00-04:00⁩"));
        assertTrue(hebrew, hebrew.contains("תיקון אבטחה: כן"));
    }

    @Test
    public void unverifiedWindowAndUnknownPendingSaySo() {
        String english = render("en", new DeviceHealthSnapshot.SystemUpdates(
                "02:00-04:00", false, DeviceHealthSnapshot.PendingUpdate.UNKNOWN, 0L,
                DeviceHealthSnapshot.PatchState.UNKNOWN));
        assertTrue(english, english.contains("(not verified)"));
        assertTrue(english, english.contains("Pending system update: unknown"));
    }

    @Test
    public void exportCarriesLocaleNeutralKeysAndRedactionKeepsThem() {
        DeviceHealthSnapshot raw = new DeviceHealthSnapshot(null, null, null, List.of(), null, null, List.of(), null,
                new DeviceHealthSnapshot.SystemUpdates("02:00-04:00", true,
                        DeviceHealthSnapshot.PendingUpdate.PENDING, 42L, DeviceHealthSnapshot.PatchState.SECURITY_PATCH));
        String export = DeviceHealthReport.export(DeviceHealthRedaction.redact(raw), 0L);
        assertTrue(export, export.contains("system-update.window=02:00-04:00\n"));
        assertTrue(export, export.contains("system-update.window-verified=true\n"));
        assertTrue(export, export.contains("system-update.pending=PENDING\n"));
        assertTrue(export, export.contains("system-update.pending-received-at=42\n"));
        assertTrue(export, export.contains("system-update.security-patch=SECURITY_PATCH\n"));
    }

    @Test
    public void olderConstructorReadsAsUnknown() {
        DeviceHealthSnapshot snapshot = DeviceHealthSnapshot.unreadable();
        assertEquals(DeviceHealthSnapshot.PendingUpdate.UNKNOWN, snapshot.systemUpdates().pending());
    }
}
