package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * App tiles next to the site tiles of a multi-site kiosk, decided purely: the
 * shape rules, the device rule (shared with a single-app target), what lock
 * task pins, the HOME route back to the launcher and the readback.
 */
public class KioskAppTilesTest {
    private static final String OWN = "com.example.lockdowndpc";
    private static final String READER = "org.example.reader";
    private static final String MATH = "org.example.math";
    private static final List<KioskSite> SITES = List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com/"));
    private static final KioskConfig SCHOOL = KioskConfig.multiSite(
            SITES, List.of(), List.of(new KioskApp("ספרייה", READER), new KioskApp("", MATH)));

    private static KioskAppTarget installed(String packageName) {
        return new KioskAppTarget(packageName, true, true, true, false, false);
    }

    private static KioskAppTarget refused(String packageName) {
        // What KioskController.resolveTarget reports for a browser, a store,
        // Settings or a social app: KioskAppCatalog.isProtectedFromKiosk or
        // browser evidence on the device.
        return new KioskAppTarget(packageName, true, true, true, true, false);
    }

    // ------------------------------------------------------------------ shape

    @Test
    public void appTilesAreNormalizedInOrderAfterTheSites() {
        KioskSites.Result result = KioskSites.normalize(SITES, List.of(), SCHOOL.apps());
        assertTrue(result.errors().toString(), result.ok());
        assertEquals(SCHOOL.apps(), result.value().apps());
        assertEquals(4, result.value().tileCount());
        assertEquals(SCHOOL, result.value().toConfig());
    }

    @Test
    public void aMultiSiteKioskWithoutAppsIsUnchanged() {
        KioskSites.Result result = KioskSites.normalize(SITES, List.of());
        assertTrue(result.ok());
        assertEquals(List.of(), result.value().apps());
        assertEquals(KioskConfig.multiSite(SITES, List.of()), result.value().toConfig());
    }

    @Test
    public void appTileShapeRules() {
        assertEquals(List.of("app:invalid-package-name"), errors(new KioskApp("A", "not a package")));
        assertEquals(List.of("app:invalid-package-name"), errors(new KioskApp("A", "")));
        assertEquals(List.of("app:invalid-package-name"), errors(new KioskApp("A", "single")));
        assertEquals(List.of("app:invalid-package-name"), errors(new KioskApp("A", "org.1example")));
        assertEquals(List.of("apps:duplicate-package"),
                errors(new KioskApp("A", READER), new KioskApp("B", READER)));
        assertEquals(List.of("apps:label-too-long"), errors(new KioskApp("x".repeat(41), READER)));
        assertEquals(List.of("apps:label-invalid"), errors(new KioskApp("a‮b", READER)));
        // An empty label is allowed: the launcher shows the app's own name.
        assertEquals(List.of(), errors(new KioskApp("", READER)));
    }

    @Test
    public void atMostFourAppsAndSixTilesInTotal() {
        List<KioskApp> five = new ArrayList<>();
        for (int index = 0; index < 5; index++) {
            five.add(new KioskApp("", "org.example.app" + (char) ('a' + index)));
        }
        assertEquals(List.of("apps:too-many"), errors(five.toArray(new KioskApp[0])));

        List<KioskSite> threeSites = new ArrayList<>(SITES);
        threeSites.add(new KioskSite("שלישי", "https://third.example.org/"));
        KioskSites.Result seven = KioskSites.normalize(threeSites, List.of(), five.subList(0, 4));
        assertEquals(List.of("tiles:too-many"), seven.errors());
        KioskSites.Result six = KioskSites.normalize(threeSites, List.of(), five.subList(0, 3));
        assertTrue(six.ok());
    }

    @Test
    public void appTilesNeedAtLeastOneSite() {
        KioskSites.Result result = KioskSites.normalize(List.of(), List.of(), List.of(new KioskApp("", READER)));
        assertEquals(List.of("sites:none"), result.errors());
    }

    private static List<String> errors(KioskApp... apps) {
        return KioskSites.normalize(SITES, List.of(), List.of(apps)).errors();
    }

    // ----------------------------------------------------------------- device

    @Test
    public void eachAppTileIsCheckedAgainstTheDeviceLikeAPinnedApp() {
        KioskConfigValidator.Validation ok = KioskConfigValidator.validate(SCHOOL, null, KioskAppTilesTest::installed);
        assertTrue(ok.errors().toString(), ok.valid());

        Map<String, KioskAppTarget> device = Map.of(
                READER, refused(READER),
                MATH, KioskAppTarget.missing(MATH));
        KioskConfigValidator.Validation bad = KioskConfigValidator.validate(SCHOOL, null, device::get);
        assertFalse(bad.valid());
        assertEquals(List.of("app:essential-system-component", "app:not-installed", "app:not-enabled",
                "app:not-launchable"), bad.errors());
    }

    @Test
    public void anUnresolvableOrSubstitutedAppIsRefused() {
        assertEquals(List.of("app:unresolved"),
                KioskConfigValidator.validate(SCHOOL, null, name -> null).errors());
        assertEquals(List.of("app:selection-mismatch"),
                KioskConfigValidator.validate(SCHOOL, null, name -> installed("org.example.other")).errors());
        assertEquals(List.of("app:is-device-guard"), KioskConfigValidator.validate(
                KioskConfig.multiSite(SITES, List.of(), List.of(new KioskApp("", OWN))), null,
                name -> new KioskAppTarget(name, true, true, true, false, true)).errors());
    }

    @Test
    public void shapeOnlyValidationNeverTouchesTheDevice() {
        assertTrue(KioskConfigValidator.validate(SCHOOL, null).valid());
    }

    // -------------------------------------------------------------- lock task

    @Test
    public void onlyAMultiSiteKioskPinsItsAppTiles() {
        assertEquals(List.of(READER, MATH), SCHOOL.pinnedPackages());
        assertEquals(List.of(READER), KioskConfig.singleApp(READER).pinnedPackages());
        assertEquals(List.of(), KioskConfig.multiSite(SITES, List.of()).pinnedPackages());
        assertEquals(List.of(), KioskConfig.singleSite("https://a.example.org/").pinnedPackages());
        KioskConfig siteWithStrayApps = new KioskConfig(KioskMode.SINGLE_SITE, "", "https://a.example.org/",
                List.of(), List.of(), List.of(new KioskApp("", READER)));
        assertEquals(List.of(), siteWithStrayApps.pinnedPackages());
    }

    @Test
    public void homeComesBackOnlyForAnActiveKioskWithAppTilesAndARegisteredHost() {
        KioskConfig sitesOnly = KioskConfig.multiSite(SITES, List.of());
        assertTrue(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.ACTIVE, SCHOOL, true));
        assertFalse(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.ACTIVE, SCHOOL, false));
        assertFalse(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.FAULT, SCHOOL, true));
        assertFalse(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.ACTIVE, sitesOnly, true));
        assertTrue(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.ACTIVE, KioskConfig.singleApp(READER), true));
        assertFalse(KioskRecoveryPolicy.allowHomeKeyFor(KioskState.ACTIVE, null, true));
    }

    @Test
    public void theLauncherShowsFirstWhenThereAreAppTiles() {
        assertEquals(0, KioskRecoveryPolicy.initialSiteIndex(1, 0));
        assertEquals(-1, KioskRecoveryPolicy.initialSiteIndex(1, 1));
        assertEquals(-1, KioskRecoveryPolicy.initialSiteIndex(2, 0));
        assertEquals(0, KioskRecoveryPolicy.initialSiteIndex(1));
    }

    // --------------------------------------------------------------- readback

    @Test
    public void anActiveKioskWithAppTilesExpectsExactlyThoseInLockTask() {
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[]{OWN, READER, MATH}, true, true)));
        assertEquals(List.of("kiosk-readback:lock-task-missing:" + MATH),
                KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                        new KioskReadback.Observed(new String[]{OWN, READER}, true, true)));
        assertEquals(List.of("kiosk-readback:lock-task-extra:com.android.chrome"),
                KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN, new KioskReadback.Observed(
                        new String[]{OWN, READER, MATH, "com.android.chrome"}, true, true)));
    }

    @Test
    public void aFaultedKioskToleratesAStaleAppTileButNothingElse() {
        assertEquals(List.of(), KioskReadback.check(KioskState.FAULT, SCHOOL, false, OWN,
                new KioskReadback.Observed(new String[]{OWN, READER}, true, true)));
        assertEquals(List.of("kiosk-readback:lock-task-extra:com.android.vending"),
                KioskReadback.check(KioskState.FAULT, SCHOOL, false, OWN,
                        new KioskReadback.Observed(new String[]{OWN, "com.android.vending"}, true, true)));
    }

    @Test
    public void anArmedKioskPinsNoAppTile() {
        assertEquals(List.of("kiosk-readback:lock-task-not-released"),
                KioskReadback.check(KioskState.ARMED, SCHOOL, true, OWN,
                        new KioskReadback.Observed(new String[]{OWN, READER}, false, false)));
    }
}
