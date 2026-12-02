package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * School hours and the app tiles of a multi-site kiosk (#174): a tile open at
 * closing time is closed, no tile opens while closed, and the tiles return
 * when the hours open.
 */
public class KioskSchoolHoursTest {
    private static final ZoneId JERUSALEM = ZoneId.of("Asia/Jerusalem");
    private static final SchoolHours ON = SchoolHours.DEFAULT.withEnabled(true);
    private static final String OWN = "com.example.lockdowndpc";
    private static final String READER = "org.example.reader";
    private static final String MATH = "org.example.math";
    private static final KioskConfig SCHOOL = KioskConfig.multiSite(
            List.of(new KioskSite("קידום קריאה", "https://kidumlemida.com/")), List.of(),
            List.of(new KioskApp("ספרייה", READER), new KioskApp("", MATH)));

    /** 2026-12-01 is a Tuesday. */
    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(JERUSALEM).toInstant();
    }

    /** The lock task allowlist the kiosk pass writes, as KioskController builds it. */
    private static Set<String> allowlist(Instant now, long overrideUntil) {
        Set<String> packages = new LinkedHashSet<>();
        packages.add(OWN);
        packages.addAll(KioskSchoolHours.permittedTiles(SCHOOL.pinnedPackages(),
                KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, ON, now, overrideUntil)));
        return packages;
    }

    @Test
    public void aTileOpenAtClosingTimeIsClosed() {
        Instant before = at("2026-12-01T15:59");
        Set<String> open = allowlist(before, 0L);
        assertEquals(Set.of(OWN, READER, MATH), open);
        // The alarm is armed for closing time itself, not for when the host next resumes.
        assertEquals(at("2026-12-01T16:00"), ON.nextChange(before, 0L).toInstant());

        Instant closing = at("2026-12-01T16:00");
        assertTrue(KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, ON, closing, 0L));
        Set<String> closed = allowlist(closing, 0L);
        assertEquals(Set.of(OWN), closed);
        // The tile packages leave lock task, which ends an open tile, and the host is brought forward.
        assertTrue(KioskSchoolHours.withdrawsTile(open.toArray(new String[0]), closed, OWN));
        // The readback agrees: only Device Guard in lock task after closing.
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[]{OWN}, true, true), true));
    }

    @Test
    public void aTileCannotBeReopenedWhileClosed() {
        Instant night = at("2026-12-01T20:00");
        assertTrue(KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, ON, night, 0L));
        assertEquals(List.of(), KioskSchoolHours.permittedTiles(SCHOOL.pinnedPackages(), true));
        assertEquals(Set.of(OWN), allowlist(night, 0L));
        // A tile still in lock task while closed is a mismatch the pass repairs.
        assertEquals(List.of("kiosk-readback:lock-task-extra:" + READER),
                KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                        new KioskReadback.Observed(new String[]{OWN, READER}, true, true), true));
        // Later passes while closed change nothing and do not pull the host forward again.
        assertFalse(KioskSchoolHours.withdrawsTile(new String[]{OWN}, allowlist(night, 0L), OWN));
        // An override that has already ended does not reopen them.
        assertTrue(KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, ON, night, night.toEpochMilli() - 1L));
    }

    @Test
    public void tilesReturnWhenTheWindowOpens() {
        Instant night = at("2026-12-01T20:00");
        Instant opening = at("2026-12-02T07:30");
        assertEquals(opening, ON.nextChange(night, 0L).toInstant());
        assertFalse(KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, ON, opening, 0L));
        assertEquals(Set.of(OWN, READER, MATH), allowlist(opening, 0L));
        assertEquals(List.of(), KioskReadback.check(KioskState.ACTIVE, SCHOOL, true, OWN,
                new KioskReadback.Observed(new String[]{OWN, READER, MATH}, true, true), false));
        // An administrator override opens them early, and its end is the next change.
        long until = at("2026-12-01T20:30").toEpochMilli();
        assertEquals(Set.of(OWN, READER, MATH), allowlist(night, until));
        assertEquals(Instant.ofEpochMilli(until), ON.nextChange(night, until).toInstant());
        assertEquals(Set.of(OWN), allowlist(Instant.ofEpochMilli(until), until));
    }

    @Test
    public void onlyMultiSiteTilesFollowTheHours() {
        Instant night = at("2026-12-01T20:00");
        assertFalse(KioskSchoolHours.tilesClosed(KioskMode.SINGLE_APP, ON, night, 0L));
        assertFalse(KioskSchoolHours.tilesClosed(KioskMode.SINGLE_SITE, ON, night, 0L));
        assertFalse(KioskSchoolHours.tilesClosed(KioskMode.MULTI_SITE, SchoolHours.DEFAULT, night, 0L));
        assertFalse(KioskSchoolHours.withdrawsTile(null, new ArrayList<>(List.of(OWN)), OWN));
    }

    @Test
    public void aPassStraddlingClosingTimeArmsTheClosingItDidNotApply() {
        // The allowlist and the next alarm come from one instant: a pass just
        // before closing keeps the tiles open and arms closing time itself.
        Instant justBefore = at("2026-12-01T16:00").minusMillis(1);
        assertEquals(Set.of(OWN, READER, MATH), allowlist(justBefore, 0L));
        assertEquals(at("2026-12-01T16:00"), ON.nextChange(justBefore, 0L).toInstant());
        // Arming from a later instant than the allowlist would skip it.
        assertEquals(at("2026-12-02T07:30"), ON.nextChange(at("2026-12-01T16:00"), 0L).toInstant());
    }

    @Test
    public void aClosingReadsBackEveryTileAndEveryPreviouslyPermittedPackage() {
        Set<String> closed = allowlist(at("2026-12-01T20:00"), 0L);
        assertEquals(Set.of(READER, MATH),
                KioskSchoolHours.withdrawn(new String[]{OWN, READER}, SCHOOL.pinnedPackages(), closed, OWN));
        // An unreadable previous list still checks every configured tile.
        assertEquals(Set.of(READER, MATH),
                KioskSchoolHours.withdrawn(null, SCHOOL.pinnedPackages(), closed, OWN));
        // A package left over from an earlier profile is checked too.
        assertEquals(Set.of(READER, MATH, "org.example.old"),
                KioskSchoolHours.withdrawn(new String[]{OWN, "org.example.old"}, SCHOOL.pinnedPackages(), closed, OWN));
        // Nothing to check while open.
        assertEquals(Set.of(), KioskSchoolHours.withdrawn(new String[]{OWN, READER, MATH}, SCHOOL.pinnedPackages(),
                allowlist(at("2026-12-01T10:00"), 0L), OWN));
    }

    @Test
    public void anOpeningIsCheckedAgainstTheConfiguredTilesNotTheFilteredOnes() {
        List<String> configured = List.of("org.example.reader", "org.example.maths");
        // Validation dropped the maths tile before the write.
        Set<String> written = Set.of("com.example.lockdowndpc", "org.example.reader");
        assertEquals(List.of("org.example.maths"), KioskSchoolHours.notOpened(configured, written, false));
        assertEquals(List.of(), KioskSchoolHours.notOpened(configured,
                Set.of("com.example.lockdowndpc", "org.example.reader", "org.example.maths"), false));
        // Closed: nothing is expected to open.
        assertEquals(List.of(), KioskSchoolHours.notOpened(configured, written, true));
        assertEquals(configured, KioskSchoolHours.notOpened(configured, null, false));
    }

    @Test
    public void onlyAScreenOffOrAnotherDeviceGuardScreenHoldsBackTheHost() {
        // Lock task not confined to Device Guard: always bring the host forward.
        assertFalse(KioskSchoolHours.hostStartDeferred(false, false, true, false));
        // Screen off.
        assertTrue(KioskSchoolHours.hostStartDeferred(true, false, false, false));
        // The administrator console in front.
        assertTrue(KioskSchoolHours.hostStartDeferred(true, true, true, false));
        // The kiosk host still on the sites: sent to its resting screen.
        assertFalse(KioskSchoolHours.hostStartDeferred(true, true, true, true));
        // Nothing of Device Guard in front with the screen on.
        assertFalse(KioskSchoolHours.hostStartDeferred(true, true, false, false));
    }
}
