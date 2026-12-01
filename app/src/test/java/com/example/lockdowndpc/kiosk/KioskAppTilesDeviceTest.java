package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDevicePolicyManager;
import org.robolectric.shadows.ShadowPackageManager;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * App tiles on a device: the refusal rule is the single-app one (browsers,
 * stores, Settings and social apps never become a tile), lock task permits the
 * tiles and nothing else, so an app tile that fires a link at a browser cannot
 * start it, and HOME is handed back so a student can always return.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public final class KioskAppTilesDeviceTest {
    private static final String READER = "org.example.reader";
    private static final String CHROME = "com.android.chrome";
    private static final String STORE = "com.android.vending";
    private static final String SETTINGS = "com.android.settings";
    private static final String FACEBOOK = "com.facebook.katana";
    private static final String LINK_HANDLER = "org.example.linkhandler";
    private static final List<KioskSite> SITES = List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com/"));

    private Context context;
    private ShadowPackageManager packages;
    private DevicePolicyManager dpm;
    private ComponentName admin;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        packages = Shadows.shadowOf(context.getPackageManager());
        dpm = context.getSystemService(DevicePolicyManager.class);
        admin = LockdownAdminReceiver.componentName(context);
        ShadowDevicePolicyManager shadow = Shadows.shadowOf(dpm);
        shadow.setDeviceOwner(admin);
        for (String packageName : List.of(READER, CHROME, STORE, SETTINGS, FACEBOOK, LINK_HANDLER)) {
            install(packageName);
        }
        IntentFilter view = new IntentFilter(Intent.ACTION_VIEW);
        view.addCategory(Intent.CATEGORY_DEFAULT);
        view.addCategory(Intent.CATEGORY_BROWSABLE);
        view.addDataScheme("https");
        packages.addIntentFilterForActivity(main(LINK_HANDLER), view);
    }

    @Test
    public void anOrdinaryInstalledAppIsAValidTile() {
        KioskConfigValidator.Validation validation = KioskController.validate(context, school(READER));
        assertTrue(validation.errors().toString(), validation.valid());
    }

    @Test
    public void browsersStoresSettingsAndSocialAppsAreRefusedAsTiles() {
        for (String refused : List.of(CHROME, STORE, SETTINGS, FACEBOOK, LINK_HANDLER)) {
            assertTrue(refused, KioskAppCatalog.isProtectedFromKiosk(refused)
                    || KioskController.hasBrowserEvidence(context, refused));
            KioskConfigValidator.Validation validation = KioskController.validate(context, school(refused));
            assertFalse(refused, validation.valid());
            assertEquals(refused, List.of("app:essential-system-component"), validation.errors());
        }
    }

    @Test
    public void anUninstalledAppIsRefused() {
        KioskConfigValidator.Validation validation =
                KioskController.validate(context, school("org.example.gone"));
        assertEquals(List.of("app:not-installed", "app:not-enabled", "app:not-launchable"),
                validation.errors());
    }

    @Test
    public void anActiveKioskPermitsItsAppTilesAndNoBrowserInLockTask() {
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ACTIVE));

        List<String> errors = reconcile();

        assertEquals(Set.of(context.getPackageName(), READER), Set.copyOf(Arrays.asList(dpm.getLockTaskPackages(admin))));
        assertTrue(dpm.isLockTaskPermitted(READER));
        // The platform refuses to start an activity of any package outside the
        // allowlist while lock task holds: a link from the tile to a browser,
        // the store or Settings goes nowhere.
        for (String escape : List.of(CHROME, STORE, SETTINGS, FACEBOOK, LINK_HANDLER)) {
            assertFalse(escape, dpm.isLockTaskPermitted(escape));
        }
        assertTrue(errors.toString(), errors.stream().noneMatch(e -> e.startsWith("kiosk-lock-task-packages")));
    }

    @Test
    public void aStoredBrowserTileIsNeverPermittedEvenIfItBypassedValidation() {
        // A damaged or hand-edited store: the allowlist is built from the refusal
        // rule again, not from what was stored.
        KioskConfig tampered = KioskConfig.multiSite(SITES, List.of(),
                List.of(new KioskApp("", READER), new KioskApp("", CHROME), new KioskApp("", STORE)));
        assertTrue(KioskConfigStore.writeConfig(context, tampered, "", KioskState.ACTIVE));

        reconcile();

        assertEquals(Set.of(context.getPackageName(), READER), Set.copyOf(Arrays.asList(dpm.getLockTaskPackages(admin))));
        assertEquals(List.of(READER), KioskController.allowedLockTaskApps(context, KioskConfigStore.read(context)));
    }

    @Test
    public void anArmedKioskPermitsNoAppTile() {
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ACTIVE));
        reconcile();
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ARMED));
        reconcile();
        assertEquals(List.of(), KioskController.allowedLockTaskApps(context, KioskConfigStore.read(context)));
        assertFalse(dpm.isLockTaskPermitted(READER));
    }

    @Test
    public void homeIsHandedBackSoAStudentCanLeaveAnApp() {
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ACTIVE));
        reconcile();
        assertTrue(KioskConfigStore.isHomeRegistered(context));
        assertTrue((dpm.getLockTaskFeatures(admin) & DevicePolicyManager.LOCK_TASK_FEATURE_HOME) != 0);
        // Never the overview or notifications: those are ways out.
        assertEquals(0, dpm.getLockTaskFeatures(admin) & (DevicePolicyManager.LOCK_TASK_FEATURE_OVERVIEW
                | DevicePolicyManager.LOCK_TASK_FEATURE_NOTIFICATIONS));

        assertTrue(KioskConfigStore.writeConfig(
                context, KioskConfig.multiSite(SITES, List.of()), "", KioskState.ACTIVE));
        reconcile();
        assertEquals(0, dpm.getLockTaskFeatures(admin) & DevicePolicyManager.LOCK_TASK_FEATURE_HOME);
    }

    @Test
    public void browsersStoresAndSocialAppsAreSuspendedSoAnAppCannotOpenThemInItsOwnTask() throws Exception {
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ACTIVE));
        reconcile();

        for (String escape : List.of(CHROME, STORE, FACEBOOK, LINK_HANDLER)) {
            assertTrue(escape, dpm.isPackageSuspended(admin, escape));
        }
        assertFalse(dpm.isPackageSuspended(admin, READER));
        assertFalse(dpm.isPackageSuspended(admin, SETTINGS));
        assertTrue(KioskConfigStore.isTileContainmentVerified(context));
        assertEquals(Set.of(CHROME, STORE, FACEBOOK, LINK_HANDLER), KioskConfigStore.readTileSuspended(context));
    }

    @Test
    public void suspensionsAreReleasedWhenTheKioskNoLongerHasAppTilesButNotOthers() throws Exception {
        // Suspended by another policy before the kiosk: never the kiosk's to release.
        dpm.setPackagesSuspended(admin, new String[]{FACEBOOK}, true);
        assertTrue(KioskConfigStore.writeConfig(context, school(READER), "", KioskState.ACTIVE));
        reconcile();
        assertFalse(KioskConfigStore.readTileSuspended(context).contains(FACEBOOK));

        assertTrue(KioskConfigStore.writeConfig(
                context, KioskConfig.multiSite(SITES, List.of()), "", KioskState.ACTIVE));
        reconcile();
        assertFalse(dpm.isPackageSuspended(admin, CHROME));
        assertFalse(dpm.isPackageSuspended(admin, STORE));
        assertTrue(dpm.isPackageSuspended(admin, FACEBOOK));
        assertEquals(Set.of(), KioskConfigStore.readTileSuspended(context));
        assertFalse(KioskConfigStore.isTileContainmentVerified(context));
    }

    @Test
    public void appTilesRoundTripThroughTheStore() {
        KioskConfig config = KioskConfig.multiSite(SITES, List.of("https://kvofzfquirmrvuvmyceu.supabase.co"),
                List.of(new KioskApp("ספרייה", READER), new KioskApp("", "org.example.math")));
        assertTrue(KioskConfigStore.writeConfig(context, config, "", KioskState.ARMED));
        assertEquals(config, KioskConfigStore.read(context).config());
    }

    @Test
    public void aDamagedAppTileValueFailsClosedInsteadOfDroppingTheTiles() {
        assertEquals(List.of(new KioskApp("", "")), KioskConfigStore.decodeApps("broken value with spaces"));
        assertFalse(KioskConfigValidator.validate(KioskConfig.multiSite(SITES, List.of(),
                KioskConfigStore.decodeApps("x y z")), null).valid());
        assertEquals(List.of(), KioskConfigStore.decodeApps(""));
    }

    private static KioskConfig school(String app) {
        return KioskConfig.multiSite(SITES, List.of(), List.of(new KioskApp("", app)));
    }

    private List<String> reconcile() {
        List<String> errors = new ArrayList<>();
        KioskController.reconcile(context, dpm, admin, errors);
        return errors;
    }

    private void install(String packageName) {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.flags = ApplicationInfo.FLAG_INSTALLED;
        info.applicationInfo.enabled = true;
        packages.installPackage(info);
        IntentFilter launcher = new IntentFilter(Intent.ACTION_MAIN);
        launcher.addCategory(Intent.CATEGORY_LAUNCHER);
        packages.addIntentFilterForActivity(main(packageName), launcher);
    }

    private ComponentName main(String packageName) {
        ComponentName component = new ComponentName(packageName, packageName + ".Main");
        packages.addActivityIfNotPresent(component);
        return component;
    }
}
