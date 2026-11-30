package com.example.lockdowndpc.kiosk;

import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_GLOBAL_ACTIONS;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_HOME;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_KEYGUARD;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_NONE;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_NOTIFICATIONS;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_OVERVIEW;
import static android.app.admin.DevicePolicyManager.LOCK_TASK_FEATURE_SYSTEM_INFO;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class KioskPresentationTest {
    private static final List<KioskOrigin> SCHOOL = KioskSites.normalize(List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com")
    ), List.of("https://kvofzfquirmrvuvmyceu.supabase.co")).value().allowedOrigins();

    @Test
    public void siteKiosksKeepTheStatusBarAndPowerMenuByDefault() {
        int features = KioskPresentation.DEFAULT.lockTaskFeatures(KioskMode.MULTI_SITE, false);
        assertEquals(LOCK_TASK_FEATURE_SYSTEM_INFO | LOCK_TASK_FEATURE_GLOBAL_ACTIONS, features);
        assertEquals(features, KioskPresentation.DEFAULT.lockTaskFeatures(KioskMode.SINGLE_SITE, false));
        // Never notifications, Overview or the keyguard.
        assertEquals(0, features & (LOCK_TASK_FEATURE_NOTIFICATIONS | LOCK_TASK_FEATURE_OVERVIEW
                | LOCK_TASK_FEATURE_KEYGUARD | LOCK_TASK_FEATURE_HOME));
    }

    @Test
    public void aSingleAppKioskKeepsItsPreviousFeatureSet() {
        assertEquals(LOCK_TASK_FEATURE_HOME, KioskPresentation.DEFAULT.lockTaskFeatures(KioskMode.SINGLE_APP, true));
        assertEquals(LOCK_TASK_FEATURE_NONE, KioskPresentation.DEFAULT.lockTaskFeatures(KioskMode.SINGLE_APP, false));
    }

    @Test
    public void thePolicyCanTurnEitherOff() {
        KioskPresentation quiet = new KioskPresentation(false, false, null, null, "", false, List.of());
        assertEquals(LOCK_TASK_FEATURE_NONE, quiet.lockTaskFeatures(KioskMode.MULTI_SITE, false));
        KioskPresentation clockOnly = new KioskPresentation(true, false, null, null, "", false, List.of());
        assertEquals(LOCK_TASK_FEATURE_SYSTEM_INFO, clockOnly.lockTaskFeatures(KioskMode.MULTI_SITE, false));
    }

    @Test
    public void validationCoversTitleColoursIconsAndTheAdminCorner() {
        KioskPresentation good = new KioskPresentation(null, null, KioskPresentation.SiteHeader.HIDDEN,
                KioskPresentation.Corner.BOTTOM_END, "בית הספר", true, List.of(
                new KioskPresentation.Tile("https://maakav-lemida.com/logo.png", "#174ea6"),
                new KioskPresentation.Tile("📚", "")));
        assertEquals(List.of(), good.validate(2, SCHOOL));
        assertEquals("#174EA6", good.tile(0).color());

        KioskPresentation bad = new KioskPresentation(null, null, null, KioskPresentation.Corner.TOP_START,
                "a‮b", false, List.of(
                new KioskPresentation.Tile("https://elsewhere.example/i.png", "red"),
                new KioskPresentation.Tile("too long for a glyph", ""),
                new KioskPresentation.Tile("", "")));
        assertEquals(List.of(
                "presentation:title-invalid",
                "presentation:home-button-on-admin-corner",
                "presentation:too-many-tiles",
                "presentation:color-invalid",
                "presentation:icon-origin-not-allowed",
                "presentation:icon-invalid"), bad.validate(2, SCHOOL));
    }

    @Test
    public void thePresentationRoundTripsThroughTheStore() {
        Context context = RuntimeEnvironment.getApplication();
        assertEquals(KioskPresentation.DEFAULT, KioskConfigStore.readPresentation(context));
        KioskPresentation stored = new KioskPresentation(true, false, KioskPresentation.SiteHeader.COMPACT,
                KioskPresentation.Corner.BOTTOM_START, "בית הספר", true, List.of(
                new KioskPresentation.Tile("", "#0B6E4F"), new KioskPresentation.Tile("📚", "")));
        assertTrue(KioskConfigStore.writePresentation(context, stored));
        assertEquals(stored, KioskConfigStore.readPresentation(context));

        KioskConfigStore.writeLastSite(context, 1);
        assertEquals(1, KioskConfigStore.readLastSite(context));
        KioskPresentation forget = new KioskPresentation(null, null, null, null, "", false, List.of());
        assertTrue(KioskConfigStore.writePresentation(context, forget));
        assertEquals(-1, KioskConfigStore.readLastSite(context));
        assertEquals(KioskPresentation.DEFAULT, KioskConfigStore.readPresentation(context));
    }

    @Test
    public void translatedLabelsAndTheLocaleRoundTripThroughTheStore() {
        Context context = RuntimeEnvironment.getApplication();
        KioskPresentation stored = new KioskPresentation(null, null, null, null, "", false, List.of(
                new KioskPresentation.Tile("", "", java.util.Map.of("he", "מעקב: למידה", "en", "Learning Tracker")),
                new KioskPresentation.Tile("📚", "")), "en");
        assertTrue(KioskConfigStore.writePresentation(context, stored));
        assertEquals(stored, KioskConfigStore.readPresentation(context));
        assertEquals(List.of(), stored.validate(2, SCHOOL));
        assertEquals(List.of("presentation:locale-unsupported"), new KioskPresentation(
                null, null, null, null, "", false, List.of(), "fr").validate(0, SCHOOL));
    }

    @Test
    public void iconDecodingIsBoundedBeforeAnyPixelIsAllocated() {
        assertEquals("a decompression bomb is never decoded", 0, KioskIconLoader.sampleSize(8000, 8000));
        assertEquals(0, KioskIconLoader.sampleSize(10, 10));
        assertEquals(1, KioskIconLoader.sampleSize(180, 180));
        assertEquals(4, KioskIconLoader.sampleSize(1024, 1024));
        assertEquals(16, KioskIconLoader.sampleSize(4096, 4096));
    }

    @Test
    public void readbackChecksTheFeatureBitmaskButToleratesARefusedHome() {
        KioskConfig school = KioskConfig.multiSite(List.of(new KioskSite("a", "https://maakav-lemida.com/")),
                List.of());
        int wanted = LOCK_TASK_FEATURE_SYSTEM_INFO | LOCK_TASK_FEATURE_GLOBAL_ACTIONS;
        String own = "com.example.lockdowndpc";
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, school, true, own,
                new KioskReadback.Observed(new String[]{own}, true, true, wanted, wanted)));
        assertEquals(List.of("kiosk-readback:lock-task-features:0!=" + wanted),
                KioskReadback.check(KioskState.ACTIVE, school, true, own,
                        new KioskReadback.Observed(new String[]{own}, true, true, 0, wanted)));
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, school, true, own,
                new KioskReadback.Observed(new String[]{own}, true, true, wanted,
                        wanted | LOCK_TASK_FEATURE_HOME)));
    }
}
