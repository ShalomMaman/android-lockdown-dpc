package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskConfigStoreAccess;
import com.example.lockdowndpc.kiosk.KioskNavigation;
import com.example.lockdowndpc.kiosk.KioskStateMachine;
import com.example.lockdowndpc.kiosk.KioskPresentation;
import com.example.lockdowndpc.kiosk.KioskSite;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** The local policy document: schema, console rules, and export/import round trip. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class LocalPolicyDocumentTest {
    private final Context context = RuntimeEnvironment.getApplication();

    private LocalPolicyDocument.Checked check(String json) {
        return LocalPolicyDocument.check(context, json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void theSchoolDocumentValidatesAndNormalizes() {
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":\"מעקב למידה\",\"url\":\"https://maakav-lemida.com\"},"
                + "{\"label\":\"קידום קריאה\",\"url\":\"https://kidumlemida.com\",\"color\":\"#0b6e4f\"}],"
                + "\"allowedOrigins\":[\"https://kvofzfquirmrvuvmyceu.supabase.co\"],"
                + "\"statusBar\":true,\"powerMenu\":true,\"siteHeader\":\"autoHide\",\"locked\":true}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(KioskConfig.multiSite(List.of(
                new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
                new KioskSite("קידום קריאה", "https://kidumlemida.com/")),
                List.of("https://kvofzfquirmrvuvmyceu.supabase.co")), checked.plan.kiosk.config);
        assertEquals("#0B6E4F", checked.plan.kiosk.presentation.tile(1).color());
        assertEquals(Boolean.TRUE, checked.plan.kiosk.locked);
        assertNull(checked.plan.apps);
    }

    @Test
    public void appTilesAreCheckedAgainstTheDeviceAndRoundTrip() {
        String sites = "\"sites\":[{\"label\":\"מעקב למידה\",\"url\":\"https://maakav-lemida.com\"}]";
        // Not installed on this device: refused before anything is written.
        assertEquals(List.of("kiosk:app:not-installed", "kiosk:app:not-enabled", "kiosk:app:not-launchable"),
                check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\"," + sites
                        + ",\"apps\":[{\"package\":\"org.example.reader\"}]}}").errors);
        // A browser is refused even when it is installed.
        installLaunchable("com.android.chrome");
        assertEquals(List.of("kiosk:app:essential-system-component"),
                check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\"," + sites
                        + ",\"apps\":[{\"package\":\"com.android.chrome\"}]}}").errors);
        // App tiles belong to a multi-site kiosk only.
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_SITE\","
                + "\"siteUrl\":\"https://maakav-lemida.com\",\"apps\":[{\"package\":\"org.example.reader\"}]}}")
                .getValid());

        installLaunchable("org.example.reader");
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + sites + ",\"apps\":[{\"label\":\"ספרייה\",\"package\":\"org.example.reader\"}]}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(List.of(new com.example.lockdowndpc.kiosk.KioskApp("ספרייה", "org.example.reader")),
                checked.plan.kiosk.config.apps());

        java.util.Map<String, Object> exported = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        checked.plan.kiosk.config, ""), checked.plan.kiosk.presentation);
        assertEquals(List.of(java.util.Map.of("label", "ספרייה", "package", "org.example.reader")),
                exported.get("apps"));
    }

    private void installLaunchable(String packageName) {
        org.robolectric.shadows.ShadowPackageManager packages =
                org.robolectric.Shadows.shadowOf(context.getPackageManager());
        android.content.pm.PackageInfo info = new android.content.pm.PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new android.content.pm.ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.flags = android.content.pm.ApplicationInfo.FLAG_INSTALLED;
        info.applicationInfo.enabled = true;
        packages.installPackage(info);
        android.content.ComponentName main = new android.content.ComponentName(packageName, packageName + ".Main");
        packages.addActivityIfNotPresent(main);
        android.content.IntentFilter launcher = new android.content.IntentFilter(android.content.Intent.ACTION_MAIN);
        launcher.addCategory(android.content.Intent.CATEGORY_LAUNCHER);
        packages.addIntentFilterForActivity(main, launcher);
    }

    @Test
    public void labelsMayBeTranslatedAndTheKioskLanguageSet() {
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":{\"he\":\"מעקב למידה\",\"en\":\"Learning Tracker\"},"
                + "\"url\":\"https://maakav-lemida.com\"},"
                + "{\"label\":{\"en\":\"Reading\"},\"url\":\"https://kidumlemida.com\"}],"
                + "\"locale\":\"en\"}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        // The stored label (console, fallback) is the Hebrew one, else the English one.
        assertEquals("מעקב למידה", checked.plan.kiosk.config.sites().get(0).label());
        assertEquals("Reading", checked.plan.kiosk.config.sites().get(1).label());
        KioskPresentation look = checked.plan.kiosk.presentation;
        assertEquals("en", look.locale());
        assertEquals("Learning Tracker", look.label(0, checked.plan.kiosk.config.sites().get(0), "en"));
        assertEquals("מעקב למידה", look.label(0, checked.plan.kiosk.config.sites().get(0), "he"));
        assertEquals("Reading", look.label(1, checked.plan.kiosk.config.sites().get(1), "he"));
    }

    @Test
    public void unsupportedLanguagesAndEmptyLabelMapsAreRefused() {
        String site = ",\"url\":\"https://maakav-lemida.com\"}]";
        assertEquals(List.of("doc-field-invalid:/kiosk/locale"),
                check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\",\"sites\":[{\"label\":\"a\""
                        + site + ",\"locale\":\"fr\"}}").errors);
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\",\"sites\":[{\"label\":"
                + "{\"fr\":\"x\"}" + site + "}}").getValid());
        assertEquals(List.of("kiosk:sites:label-missing:0"),
                check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\",\"sites\":[{\"label\":{}"
                        + site + "}}").errors);
    }

    @Test
    public void translatedLabelsRoundTripThroughTheStoreAndTheExport() {
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":{\"he\":\"מעקב למידה\",\"en\":\"Learning Tracker\"},"
                + "\"url\":\"https://maakav-lemida.com\"}],\"locale\":\"he\"}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        java.util.Map<String, ?> kiosk = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        checked.plan.kiosk.config, ""),
                checked.plan.kiosk.presentation);
        assertEquals("he", kiosk.get("locale"));
        Object label = ((java.util.Map<?, ?>) ((List<?>) kiosk.get("sites")).get(0)).get("label");
        assertEquals(java.util.Map.of("he", "מעקב למידה", "en", "Learning Tracker"), label);
    }

    @Test
    public void kioskAdminControlsBrightnessAndVolumeValidateAndRoundTrip() {
        String sites = "\"sites\":[{\"label\":\"a\",\"url\":\"https://maakav-lemida.com\"}]";
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + sites + ",\"adminControls\":false,\"brightness\":180,\"volume\":35}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        KioskPresentation.Controls controls = checked.plan.kiosk.presentation.controls();
        assertEquals(Boolean.FALSE, controls.adminControls());
        assertEquals(Integer.valueOf(180), controls.brightness());
        assertEquals(Integer.valueOf(35), controls.volume());

        LocalPolicyDocument.Checked auto = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_SITE\","
                + "\"siteUrl\":\"https://maakav-lemida.com\",\"brightness\":\"auto\"}}");
        assertTrue(auto.errors.toString(), auto.getValid());
        assertEquals(Integer.valueOf(KioskPresentation.Controls.BRIGHTNESS_AUTO),
                auto.plan.kiosk.presentation.controls().brightness());
        // Absent: the device's own levels are left alone and the icon is on.
        LocalPolicyDocument.Checked absent = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_SITE\","
                + "\"siteUrl\":\"https://maakav-lemida.com\",\"volume\":0}}");
        assertTrue(absent.errors.toString(), absent.getValid());
        assertEquals(KioskPresentation.Controls.DEFAULT.withVolume(0), absent.plan.kiosk.presentation.controls());
        assertTrue(absent.plan.kiosk.presentation.controls().adminControlsEnabled());

        for (String bad : List.of("\"brightness\":256", "\"brightness\":-1", "\"brightness\":\"dim\"",
                "\"volume\":101", "\"volume\":-5", "\"volume\":\"50\"", "\"adminControls\":\"yes\"")) {
            LocalPolicyDocument.Checked refused = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                    + sites + "," + bad + "}}");
            assertFalse(bad, refused.getValid());
            assertTrue(bad + " " + refused.errors, refused.errors.get(0).startsWith("doc-field-invalid:/kiosk"));
            assertFalse(refused.errors.toString(), refused.errors.toString().contains("dim"));
        }
        // OFF carries nothing else.
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"OFF\",\"volume\":10}}").getValid());

        java.util.Map<String, ?> exported = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        checked.plan.kiosk.config, ""),
                checked.plan.kiosk.presentation);
        assertEquals(Boolean.FALSE, exported.get("adminControls"));
        assertEquals(180L, exported.get("brightness"));
        assertEquals(35L, exported.get("volume"));
        java.util.Map<String, ?> autoExport = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        auto.plan.kiosk.config, ""),
                auto.plan.kiosk.presentation);
        assertEquals("auto", autoExport.get("brightness"));
        assertFalse(autoExport.containsKey("volume"));
        assertFalse(autoExport.containsKey("adminControls"));
    }

    @Test
    public void kioskWifiAccessValidatesRoundTripsAndSurvivesTheStore() {
        String sites = "\"sites\":[{\"label\":\"a\",\"url\":\"https://maakav-lemida.com\"}]";
        LocalPolicyDocument.Checked open = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + sites + ",\"wifiAccess\":\"open\"}}");
        assertTrue(open.errors.toString(), open.getValid());
        assertEquals(KioskPresentation.WifiAccess.OPEN, open.plan.kiosk.presentation.wifiAccess());
        assertTrue(open.plan.kiosk.presentation.openWifi());

        // "approved" and absent are the same default, so an export re-imports unchanged.
        LocalPolicyDocument.Checked approved = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + sites + ",\"wifiAccess\":\"approved\"}}");
        LocalPolicyDocument.Checked absent = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + sites + "}}");
        assertTrue(approved.errors.toString(), approved.getValid());
        assertEquals(KioskPresentation.WifiAccess.APPROVED, approved.plan.kiosk.presentation.wifiAccess());
        assertEquals(absent.plan.kiosk.presentation, approved.plan.kiosk.presentation);
        assertFalse(absent.plan.kiosk.presentation.openWifi());

        for (String bad : List.of("\"wifiAccess\":\"any\"", "\"wifiAccess\":true", "\"wifiAccess\":\"OPEN\"")) {
            LocalPolicyDocument.Checked refused = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                    + sites + "," + bad + "}}");
            assertFalse(bad, refused.getValid());
            assertTrue(bad + " " + refused.errors, refused.errors.get(0).startsWith("doc-field-invalid:/kiosk"));
        }
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"OFF\",\"wifiAccess\":\"open\"}}")
                .getValid());

        java.util.Map<String, ?> exported = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        open.plan.kiosk.config, ""),
                open.plan.kiosk.presentation);
        assertEquals("open", exported.get("wifiAccess"));
        java.util.Map<String, ?> exportedDefault = LocalPolicyDocument.exportKiosk(
                new KioskConfigStore.Settings(com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState.ARMED,
                        approved.plan.kiosk.config, ""),
                approved.plan.kiosk.presentation);
        assertFalse(exportedDefault.containsKey("wifiAccess"));

        // The store keeps it apart from the local controls, and never reads a damaged value as open.
        KioskPresentation look = KioskPresentation.DEFAULT
                .withControls(new KioskPresentation.Controls(false, 30, 20))
                .withWifiAccess(KioskPresentation.WifiAccess.OPEN);
        assertTrue(com.example.lockdowndpc.kiosk.KioskConfigStoreAccess.write(context, look));
        assertEquals(look, KioskConfigStore.readPresentation(context));
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_wifi_access", "OPEN").commit());
        assertFalse(KioskConfigStore.readPresentation(context).openWifi());
    }

    @Test
    public void kioskControlsSurviveTheStore() {
        KioskPresentation look = KioskPresentation.DEFAULT.withControls(
                new KioskPresentation.Controls(true, KioskPresentation.Controls.BRIGHTNESS_AUTO, 70));
        assertTrue(com.example.lockdowndpc.kiosk.KioskConfigStoreAccess.write(context, look));
        assertEquals(look, KioskConfigStore.readPresentation(context));
        KioskPresentation fixed = KioskPresentation.DEFAULT.withControls(
                new KioskPresentation.Controls(null, 0, null));
        assertTrue(com.example.lockdowndpc.kiosk.KioskConfigStoreAccess.write(context, fixed));
        assertEquals(fixed, KioskConfigStore.readPresentation(context));
    }

    /** kiosk.navigation: "open" lets the kiosk WebView reach any HTTPS address. */
    @Test
    public void kioskNavigationValidatesStoresAndRoundTrips() {
        String multi = "{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":\"מעקב למידה\",\"url\":\"https://maakav-lemida.com\"},"
                + "{\"label\":\"קידום קריאה\",\"url\":\"https://kidumlemida.com\"}],"
                + "\"allowedOrigins\":[\"https://kvofzfquirmrvuvmyceu.supabase.co\"]%s,\"locked\":true}}";
        // Absent is "sites", the 0.7.5 behaviour.
        LocalPolicyDocument.Checked absent = check(String.format(multi, ""));
        assertTrue(absent.errors.toString(), absent.getValid());
        assertEquals(KioskNavigation.SITES, absent.plan.kiosk.config.navigation());

        LocalPolicyDocument.Checked open = check(String.format(multi, ",\"navigation\":\"open\""));
        assertTrue(open.errors.toString(), open.getValid());
        KioskConfig config = open.plan.kiosk.config;
        assertEquals(KioskNavigation.OPEN, config.navigation());
        // The sites are still normalized as before; only the navigation differs.
        assertEquals(absent.plan.kiosk.config.withNavigation(KioskNavigation.OPEN), config);

        LocalPolicyDocument.Checked sites = check(String.format(multi, ",\"navigation\":\"sites\""));
        assertEquals(absent.plan.kiosk.config, sites.plan.kiosk.config);

        LocalPolicyDocument.Checked single = check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_SITE\","
                + "\"siteUrl\":\"https://kidumlemida.com\",\"navigation\":\"open\"}}");
        assertTrue(single.errors.toString(), single.getValid());
        assertEquals(KioskConfig.singleSite("https://kidumlemida.com/").withNavigation(KioskNavigation.OPEN),
                single.plan.kiosk.config);

        // Only "sites" and "open", and only on a WebView kiosk.
        assertEquals(List.of("doc-field-invalid:/kiosk/navigation"),
                check(String.format(multi, ",\"navigation\":\"anywhere\"")).errors);
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_APP\","
                + "\"targetPackage\":\"org.example.reader\",\"navigation\":\"open\"}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"OFF\",\"navigation\":\"open\"}}").getValid());

        // The store keeps it, and the export carries it back as the same plan.
        assertTrue(KioskConfigStoreAccess.write(context, config, "", KioskStateMachine.KioskState.ACTIVE));
        assertEquals(config, KioskConfigStore.readConfig(context));
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"navigation\":\"open\""));
        LocalPolicyDocument.Checked again = check(exported);
        assertTrue(exported + " " + again.errors, again.getValid());
        assertEquals(config, again.plan.kiosk.config);

        // A store written before 0.7.6, or a damaged value, reads as "sites", never as open.
        context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .remove("kiosk_navigation").commit();
        assertEquals(KioskNavigation.SITES, KioskConfigStore.readConfig(context).navigation());
        context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_navigation", "OPEN").commit();
        assertEquals(KioskNavigation.SITES, KioskConfigStore.readConfig(context).navigation());
        assertTrue(KioskConfigStoreAccess.clear(context));
        assertEquals(KioskConfig.OFF, KioskConfigStore.readConfig(context));
        assertFalse(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).contains("kiosk_navigation"));
    }

    @Test
    public void schemaErrorsCarryAPointerAndNeverTheValue() {
        assertEquals(List.of("doc-field-invalid:/schemaVersion"), check("{\"schemaVersion\":2}").errors);
        assertEquals(List.of("doc-field-invalid:"), check("{not json").errors);
        LocalPolicyDocument.Checked singleApp = check("{\"schemaVersion\":1,\"kiosk\":"
                + "{\"mode\":\"SINGLE_APP\",\"targetPackage\":\"org.example.reader\",\"siteHeader\":\"hidden\"}}");
        assertFalse(singleApp.getValid());
        assertEquals(List.of("doc-too-large"),
                LocalPolicyDocument.check(context, new byte[LocalPolicyDocument.MAX_BYTES + 1]).errors);
    }

    @Test
    public void aSystemPackageInTheAppListIsRefusedBeforeAnythingIsWritten() {
        android.content.pm.PackageInfo oem = new android.content.pm.PackageInfo();
        oem.packageName = "com.oem.settingsprovider";
        oem.applicationInfo = new android.content.pm.ApplicationInfo();
        oem.applicationInfo.packageName = oem.packageName;
        oem.applicationInfo.flags = android.content.pm.ApplicationInfo.FLAG_SYSTEM
                | android.content.pm.ApplicationInfo.FLAG_INSTALLED;
        org.robolectric.Shadows.shadowOf(context.getPackageManager()).installPackage(oem);

        assertTrue(LocalPolicyDocument.isSystemPackage(context, "com.oem.settingsprovider"));
        assertFalse(LocalPolicyDocument.isSystemPackage(context, "org.example.notinstalled"));
        assertEquals(List.of("apps:system-package-needs-systemSelection"), check("{\"schemaVersion\":1,"
                + "\"apps\":{\"mode\":\"BLOCK_SELECTED\",\"allowed\":[\"com.oem.settingsprovider\"]}}").errors);
        assertTrue(check("{\"schemaVersion\":1,"
                + "\"apps\":{\"mode\":\"BLOCK_SELECTED\",\"allowed\":[\"org.example.game\"]}}").getValid());
    }

    @Test
    public void aConsoleAuthorizedSystemAppSurvivesTheExportImportRoundTrip() {
        android.content.pm.PackageInfo oem = new android.content.pm.PackageInfo();
        oem.packageName = "com.oem.notes";
        oem.applicationInfo = new android.content.pm.ApplicationInfo();
        oem.applicationInfo.packageName = oem.packageName;
        oem.applicationInfo.flags = android.content.pm.ApplicationInfo.FLAG_SYSTEM
                | android.content.pm.ApplicationInfo.FLAG_INSTALLED;
        org.robolectric.Shadows.shadowOf(context.getPackageManager()).installPackage(oem);
        // What the console stores after the signer-pinned opt-in.
        assertTrue(AllowedAppsStore.setProtectionMode(context, AllowedAppsStore.ProtectionMode.ALLOW_SELECTED));
        assertTrue(AllowedAppsStore.setAllowedPackages(context, java.util.Set.of("com.oem.notes", "org.example.reader"),
                java.util.Set.of("org.example.reader"), java.util.Set.of("com.oem.notes")));
        assertTrue(AllowedAppsStore.getAdminSelectedSystemPackages(context).contains("com.oem.notes"));

        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("com.oem.notes"));
        LocalPolicyDocument.Checked checked = check(exported);
        assertTrue(checked.errors.toString(), checked.getValid());
        // Re-applying would write the same selection: a no-op for the app section.
        java.util.Set<String> stored = new java.util.TreeSet<>(AllowedAppsStore.getAllowedPackages(context));
        stored.remove(context.getPackageName());
        stored.removeAll(LockdownPackages.managementPackageNames());
        assertEquals(stored, checked.plan.apps.selection);
        assertEquals(AllowedAppsStore.ProtectionMode.ALLOW_SELECTED, checked.plan.apps.mode);
        // An unauthorized system package is still refused:
        // aSystemPackageInTheAppListIsRefusedBeforeAnythingIsWritten.
    }

    @Test
    public void aSystemSelectionNeedsAnAdminSelectableInstalledPackage() {
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"apps\":{\"mode\":\"ALLOW_SELECTED\","
                + "\"allowed\":[],\"systemSelection\":[{\"package\":\"com.android.chrome\","
                + "\"signerSha256\":\"" + "a".repeat(64) + "\",\"versionCode\":1}]}}");
        // Chrome is never admin-selectable, and nothing about it is installed here.
        assertEquals(List.of("apps:systemSelection:not-selectable:0"), checked.errors);
    }

    @Test
    public void theExportedPolicyImportsAsTheSamePlan() {
        KioskConfig school = KioskConfig.multiSite(List.of(
                new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
                new KioskSite("קידום קריאה", "https://kidumlemida.com/")),
                List.of("https://kvofzfquirmrvuvmyceu.supabase.co"));
        SharedPreferences kiosk = context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE);
        assertTrue(kiosk.edit()
                .putString("kiosk_mode", "MULTI_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_sites", com.example.lockdowndpc.kiosk.KioskSites.encodeSites(school.sites()))
                .putString("kiosk_extra_origins",
                        com.example.lockdowndpc.kiosk.KioskSites.encodeValues(school.extraOrigins()))
                .commit());
        KioskPresentation look = new KioskPresentation(true, true, KioskPresentation.SiteHeader.HIDDEN,
                KioskPresentation.Corner.BOTTOM_END, "בית הספר", true,
                List.of(new KioskPresentation.Tile("📚", "#174EA6")));
        // Written directly: the authorized path needs a device owner.
        assertTrue(kiosk.edit()
                .putString("kiosk_status_bar", "true").putString("kiosk_power_menu", "true")
                .putString("kiosk_site_header", "hidden").putString("kiosk_home_button_corner", "bottomEnd")
                .putString("kiosk_title", "בית הספר").putBoolean("kiosk_remember_last_site", true)
                .putString("kiosk_tiles", com.example.lockdowndpc.kiosk.KioskSites.encodeSites(
                        List.of(new KioskSite("📚", "#174EA6"))))
                .commit());
        assertEquals(look, KioskConfigStore.readPresentation(context));

        String exported = LocalPolicyDocument.export(context);
        LocalPolicyDocument.Checked checked = check(exported);
        assertTrue(exported + " " + checked.errors, checked.getValid());
        assertEquals(school, checked.plan.kiosk.config);
        assertEquals(look, checked.plan.kiosk.presentation);
        assertEquals(Boolean.TRUE, checked.plan.kiosk.locked);
        assertTrue(exported, exported.contains("\"title\":\"בית הספר\""));
        assertTrue(checked.plan.apps != null);
    }

    @Test
    public void theFamilyFilterSectionValidatesAndRoundTrips() {
        LocalPolicyDocument.Checked checked = check(
                "{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true,\"host\":\"family\"}}}");
        // "family" is not a hostname: the schema refuses it, so documents name the host itself.
        assertFalse(checked.getValid());

        checked = check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true,"
                + "\"host\":\"family-filter-dns.cleanbrowsing.org\"}}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertTrue(checked.plan.filter.familyDns.enabled());
        assertEquals(FamilyFilter.FAMILY_FILTER_HOST, checked.plan.filter.familyDns.host());

        checked = check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true}}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(FamilyFilter.DEFAULT_HOST, checked.plan.filter.familyDns.host());

        assertFalse(check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true,"
                + "\"host\":\"https://dns.example.org\"}}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"host\":\"a.org\"}}}")
                .getValid());

        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"filter\":{\"familyDns\":{\"enabled\":false,"
                + "\"host\":\"adult-filter-dns.cleanbrowsing.org\"}}"));
        assertTrue(check(exported).getValid());
    }

    @Test
    public void theLightPhoneDocumentCarriesProfileMacAndTailscaleRoute() {
        LocalPolicyDocument.Checked checked = check("{\"schemaVersion\":1,\"profile\":\"light\","
                + "\"filter\":{\"familyDns\":{\"enabled\":true,\"macDns\":\"100.101.102.103\","
                + "\"onMacDown\":\"fallback\",\"tailscale\":{\"tailnet\":\"T123456CNTRL\","
                + "\"loginUrl\":\"https://login.tailscale.com\",\"organization\":\"Family\"}}}}");
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(Boolean.TRUE, checked.plan.light);
        assertTrue(checked.plan.filter.familyDns.throughMac());
        assertEquals(FamilyFilter.OnMacDown.FALLBACK, checked.plan.filter.familyDns.onMacDown());
        assertTrue(checked.plan.filter.tailscale.dnsOnly());
        assertEquals("always", checked.plan.filter.tailscale.routing().restrictions().get("UseTailscaleDNSSettings"));

        // Only a Tailscale address names the Mac; only fallback or closed are outage choices.
        assertFalse(check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true,"
                + "\"macDns\":\"192.168.1.177\"}}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true,"
                + "\"onMacDown\":\"open\"}}}").getValid());
        assertFalse(check("{\"schemaVersion\":1,\"profile\":\"lite\"}").getValid());
        // LIGHT needs the family filter on afterwards.
        LocalPolicyDocument.Checked alone = check("{\"schemaVersion\":1,\"profile\":\"light\"}");
        assertFalse(alone.getValid());
        assertTrue(alone.errors.toString(), alone.errors.contains("profile:light-needs-family-filter"));

        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"profile\":\"standard\""));
        assertTrue(check(exported).getValid());
    }
}
