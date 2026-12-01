package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Test;

import java.util.List;
import java.util.Set;

/** Lock task does not stop same-task launches; app-tile kiosks suspend the escape packages. */
public class KioskTileContainmentTest {
    private static final List<KioskSite> SITES = List.of(new KioskSite("A", "https://a.example.org/"));
    private static final KioskConfig TILES = KioskConfig.multiSite(
            SITES, List.of(), List.of(new KioskApp("", "org.example.reader")));

    @Test
    public void requiredOnlyWhileAKioskWithAppTilesContainsTheDevice() {
        assertTrue(KioskTileContainment.required(KioskState.ACTIVE, TILES));
        assertTrue(KioskTileContainment.required(KioskState.FAULT, TILES));
        assertFalse(KioskTileContainment.required(KioskState.ARMED, TILES));
        assertFalse(KioskTileContainment.required(KioskState.OFF, TILES));
        assertFalse(KioskTileContainment.required(KioskState.ACTIVE, KioskConfig.multiSite(SITES, List.of())));
        assertFalse(KioskTileContainment.required(KioskState.ACTIVE, null));
    }

    @Test
    public void targetsNeverIncludeDeviceGuardTheTilesOrEssentialAndManagementPackages() {
        Set<String> targets = KioskTileContainment.targets(List.of(
                "com.android.chrome", "com.android.vending", "org.example.reader", "own.pkg",
                "com.android.settings", "com.android.systemui", "com.tailscale.ipn"),
                "own.pkg", List.of("org.example.reader"));
        assertEquals(Set.of("com.android.chrome", "com.android.vending"), targets);
    }

    @Test
    public void planSuspendsTargetsAndReleasesOnlyWhatItOwnsAndNoLongerNeeds() {
        KioskTileContainment.Plan on = KioskTileContainment.plan(true,
                Set.of("com.android.chrome", "com.android.vending"), Set.of("org.mozilla.firefox"));
        assertEquals(Set.of("com.android.chrome", "com.android.vending"), on.suspend());
        assertEquals(Set.of("org.mozilla.firefox"), on.release());

        KioskTileContainment.Plan off = KioskTileContainment.plan(false,
                Set.of("com.android.chrome"), Set.of("com.android.chrome", "com.android.vending"));
        assertEquals(Set.of(), off.suspend());
        assertEquals(Set.of("com.android.chrome", "com.android.vending"), off.release());
    }
}
