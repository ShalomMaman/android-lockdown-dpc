package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public class SchoolHoursTest {
    private static final ZoneId JERUSALEM = ZoneId.of("Asia/Jerusalem");
    private static final SchoolHours ON = SchoolHours.DEFAULT.withEnabled(true);

    /** 2026-12-01 is a Tuesday; 2026-12-05 a Saturday. */
    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(JERUSALEM).toInstant();
    }

    @Test
    public void offByDefaultWithSundayToFridayHalfPastSevenToFour() {
        assertFalse(SchoolHours.DEFAULT.enabled());
        assertEquals(EnumSet.range(DayOfWeek.MONDAY, DayOfWeek.FRIDAY).size() + 1, SchoolHours.DEFAULT.days().size());
        assertFalse(SchoolHours.DEFAULT.days().contains(DayOfWeek.SATURDAY));
        assertEquals(LocalTime.of(7, 30), SchoolHours.DEFAULT.start());
        assertEquals(LocalTime.of(16, 0), SchoolHours.DEFAULT.end());
        assertEquals(JERUSALEM, SchoolHours.DEFAULT.zone());
        // Off: always open, never resting.
        assertTrue(SchoolHours.DEFAULT.open(at("2026-12-05T23:00")));
        assertFalse(SchoolHours.DEFAULT.resting(at("2026-12-05T23:00"), 0L));
        assertNull(SchoolHours.DEFAULT.nextOpening(at("2026-12-05T23:00")));
    }

    @Test
    public void openFromStartUntilJustBeforeEndOnSchoolDays() {
        assertFalse(ON.open(at("2026-12-01T07:29")));
        assertTrue(ON.open(at("2026-12-01T07:30")));
        assertTrue(ON.open(at("2026-12-01T15:59")));
        assertFalse(ON.open(at("2026-12-01T16:00")));
        assertFalse(ON.open(at("2026-12-05T10:00")));
    }

    @Test
    public void anOverrideOpensTheKioskUntilItEnds() {
        Instant saturday = at("2026-12-05T10:00");
        assertTrue(ON.resting(saturday, 0L));
        assertFalse(ON.resting(saturday, saturday.toEpochMilli() + 1));
        assertTrue(ON.resting(saturday, saturday.toEpochMilli()));
    }

    @Test
    public void theNextOpeningSkipsTheWeekend() {
        // Friday afternoon -> Sunday morning.
        assertEquals(at("2026-12-06T07:30"), ON.nextOpening(at("2026-12-04T17:00")).toInstant());
        // Before school on a school day -> this morning.
        assertEquals(at("2026-12-01T07:30"), ON.nextOpening(at("2026-12-01T06:00")).toInstant());
    }

    @Test
    public void invalidHoursAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> new SchoolHours(true, Set.of(),
                SchoolHours.DEFAULT_START, SchoolHours.DEFAULT_END, JERUSALEM));
        assertThrows(IllegalArgumentException.class, () -> new SchoolHours(true, SchoolHours.DEFAULT_DAYS,
                LocalTime.of(16, 0), LocalTime.of(7, 30), JERUSALEM));
        assertThrows(IllegalArgumentException.class, () -> SchoolHours.parseZone("Jerusalem"));
        assertThrows(IllegalArgumentException.class, () -> SchoolHours.parseZone("Mars/Olympus"));
        assertEquals(JERUSALEM, SchoolHours.parseZone("Asia/Jerusalem"));
        assertThrows(IllegalArgumentException.class, () -> SchoolHours.parseDays(List.of("sun", "sun")));
    }

    @Test
    public void theQrFormRoundTripsAndOffKeepsTheHours() {
        assertEquals("sun,mon,tue,wed,thu,fri 07:30-16:00", ON.wireText());
        SchoolHours parsed = SchoolHours.parseWire("sun,tue 08:00-13:00", null, SchoolHours.DEFAULT);
        assertTrue(parsed.enabled());
        assertEquals(EnumSet.of(DayOfWeek.SUNDAY, DayOfWeek.TUESDAY), parsed.days());
        assertEquals(LocalTime.of(13, 0), parsed.end());
        SchoolHours off = SchoolHours.parseWire("off", ZoneId.of("Europe/London"), parsed);
        assertFalse(off.enabled());
        assertEquals(parsed.days(), off.days());
        assertEquals(ZoneId.of("Europe/London"), off.zone());
        assertThrows(IllegalArgumentException.class, () -> SchoolHours.parseWire("sun-fri 07:30-16:00", null, ON));
    }

    @Test
    public void nextChangeIsTheNextOpeningClosingOrOverrideEnd() {
        assertNull(SchoolHours.DEFAULT.nextChange(at("2026-12-01T12:00"), 0L));
        assertEquals(at("2026-12-01T16:00"), ON.nextChange(at("2026-12-01T12:00"), 0L).toInstant());
        assertEquals(at("2026-12-01T07:30"), ON.nextChange(at("2026-12-01T06:00"), 0L).toInstant());
        // Friday after closing: Saturday is not a school day, so Sunday's opening.
        assertEquals(at("2026-12-06T07:30"), ON.nextChange(at("2026-12-04T16:00"), 0L).toInstant());
        long until = at("2026-12-01T17:00").toEpochMilli();
        assertEquals(at("2026-12-01T17:00"), ON.nextChange(at("2026-12-01T16:30"), until).toInstant());
        // A spent override is ignored.
        assertEquals(at("2026-12-02T07:30"), ON.nextChange(at("2026-12-01T18:00"), until).toInstant());
    }

    @Test
    public void anOverrideIsCappedAtOneOverrideFromNow() {
        long now = 1_800_000_000_000L;
        long longest = SchoolHours.OVERRIDE_MINUTES * 60_000L;
        assertEquals(now + 60_000L, SchoolHours.capOverrideUntil(now + 60_000L, now));
        assertEquals(now + longest, SchoolHours.capOverrideUntil(now + longest, now));
        assertEquals(now + longest, SchoolHours.capOverrideUntil(Long.MAX_VALUE, now));
        assertEquals(0L, SchoolHours.capOverrideUntil(0L, now));
        assertEquals(0L, SchoolHours.capOverrideUntil(-5L, now));
    }
}
