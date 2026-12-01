package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Test;

import java.util.List;

/**
 * Regression for 0.6.0 on a Galaxy Tab A11: a saved and locked multi-site kiosk
 * was reported as "recorded, but the policy match could not be verified" even
 * though lock task was in place. The readback has to accept a correct
 * multi-site device and still catch a wrong one.
 */
public class KioskReadbackTest {
    private static final String OWN = "com.example.lockdowndpc";
    private static final KioskConfig SCHOOL = KioskConfig.multiSite(List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com/")
    ), List.of("https://kvofzfquirmrvuvmyceu.supabase.co"));

    private static boolean valid(KioskConfig config) {
        return KioskConfigValidator.validate(config, null).valid();
    }

    @Test
    public void anActiveMultiSiteKioskThatPinsOnlyDeviceGuardMatches() {
        assertTrue(valid(SCHOOL));
        List<String> errors = KioskReadback.check(KioskState.ACTIVE, SCHOOL, valid(SCHOOL), OWN,
                new KioskReadback.Observed(new String[]{OWN}, true, true));
        assertEquals(List.of(), errors);
    }

    @Test
    public void anArmedMultiSiteKioskWithLockTaskReleasedMatches() {
        assertEquals(List.of(), KioskReadback.check(KioskState.ARMED, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[0], false, false)));
    }

    @Test
    public void aMultiSiteKioskNeverPinsABrowserOrAnyOtherPackage() {
        List<String> errors = KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[]{OWN, "com.android.chrome"}, true, true));
        assertEquals(List.of("kiosk-readback:lock-task-extra:com.android.chrome"), errors);
    }

    @Test
    public void storedTilesOrOriginsThatNoLongerValidateAreReported() {
        KioskConfig broken = KioskConfig.multiSite(List.of(new KioskSite("x", "http://insecure.example")),
                List.of("https://kvofzfquirmrvuvmyceu.supabase.co/path"));
        List<String> errors = KioskReadback.check(KioskState.ACTIVE, broken, valid(broken), OWN,
                new KioskReadback.Observed(new String[]{OWN}, true, true));
        assertEquals(List.of("kiosk-readback:config-invalid"), errors);
    }

    @Test
    public void containmentNeedsTheHostAndHome() {
        List<String> errors = KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[0], false, false));
        assertEquals(List.of(
                "kiosk-readback:lock-task-missing:" + OWN,
                "kiosk-readback:host-disabled",
                "kiosk-readback:home-not-host"), errors);
    }

    @Test
    public void aSingleAppKioskPinsItsTarget() {
        KioskConfig app = KioskConfig.singleApp("org.example.reader");
        assertEquals(List.of("kiosk-readback:lock-task-missing:org.example.reader"),
                KioskReadback.check(KioskState.ACTIVE, app, true, OWN,
                        new KioskReadback.Observed(new String[]{OWN}, true, true)));
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, app, true, OWN,
                new KioskReadback.Observed(new String[]{OWN, "org.example.reader"}, true, true)));
    }

    @Test
    public void offMustReleaseEverything() {
        assertEquals(List.of("kiosk-readback:lock-task-not-released", "kiosk-readback:host-still-enabled"),
                KioskReadback.check(KioskState.OFF, KioskConfig.OFF, true, OWN,
                        new KioskReadback.Observed(new String[]{OWN}, true, false)));
    }

    @Test
    public void anUnreadableAllowlistIsNeverAMatch() {
        assertEquals(List.of("kiosk-readback:lock-task-unreadable"),
                KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                        new KioskReadback.Observed(null, true, true)));
    }
}
