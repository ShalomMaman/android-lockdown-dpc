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

    /** Asia/Jerusalem 2027: clocks go 02:00 -> 03:00 on Friday 26 March. */
    @Test
    public void springForwardGapOpensAtTheJumpLikeTheOpenRule() {
        SchoolHours hours = new SchoolHours(true, EnumSet.of(DayOfWeek.FRIDAY),
                LocalTime.of(2, 30), LocalTime.of(16, 0), JERUSALEM);
        Instant jump = Instant.parse("2027-03-26T00:00:00Z");
        assertTrue(JERUSALEM.getRules().isDaylightSavings(jump));
        assertFalse(JERUSALEM.getRules().isDaylightSavings(jump.minusMillis(1)));
        // 02:30 never happens that night: the hours open when the clock jumps to 03:00,
        // not an hour later at 03:30 (what plain atZone would give).
        Instant night = Instant.parse("2027-03-25T23:00:00Z");
        assertFalse(hours.open(jump.minusMillis(1)));
        assertTrue(hours.open(jump));
        assertEquals(jump, hours.nextChange(night, 0L).toInstant());
        assertEquals(jump, hours.nextOpening(night).toInstant());
        assertEquals(Instant.parse("2027-03-26T13:00:00Z"), hours.nextChange(jump, 0L).toInstant());
        assertChangesMatchTheOpenRule(hours, night.minusSeconds(86_400L), 3);
    }

    /** Asia/Jerusalem 2027: clocks go 02:00 -> 01:00 on Sunday 31 October. */
    @Test
    public void fallBackOverlapFollowsTheOpenRuleThroughBothOccurrences() {
        SchoolHours hours = new SchoolHours(true, EnumSet.of(DayOfWeek.SUNDAY),
                LocalTime.of(1, 30), LocalTime.of(16, 0), JERUSALEM);
        Instant first = Instant.parse("2027-10-30T22:30:00Z");   // 01:30+03:00
        Instant back = Instant.parse("2027-10-30T23:00:00Z");    // 02:00+03:00 = 01:00+02:00
        Instant second = Instant.parse("2027-10-30T23:30:00Z");  // 01:30+02:00
        Instant closing = Instant.parse("2027-10-31T14:00:00Z"); // 16:00+02:00
        // The wall clock reads 01:30 twice. The rule opens at the first, is
        // closed again while the clock reads 01:00-01:29 the second time, and
        // reopens at the second 01:30; every flip is a change.
        Instant night = Instant.parse("2027-10-30T22:00:00Z");
        assertFalse(hours.open(night));
        assertEquals(first, hours.nextChange(night, 0L).toInstant());
        assertTrue(hours.open(first));
        assertEquals(back, hours.nextChange(first, 0L).toInstant());
        assertFalse(hours.open(back));
        assertEquals(second, hours.nextChange(back, 0L).toInstant());
        assertTrue(hours.open(second));
        assertEquals(closing, hours.nextChange(second, 0L).toInstant());
        assertEquals(first, hours.nextOpening(night).toInstant());
        assertChangesMatchTheOpenRule(hours, night.minusSeconds(86_400L), 3);
    }

    @Test
    public void closingInsideAGapOrOverlapFollowsTheOpenRule() {
        // Closing at 02:30 on the spring-forward night: closes at the jump.
        SchoolHours gap = new SchoolHours(true, EnumSet.of(DayOfWeek.FRIDAY),
                LocalTime.of(0, 30), LocalTime.of(2, 30), JERUSALEM);
        Instant jump = Instant.parse("2027-03-26T00:00:00Z");
        assertEquals(jump, gap.nextChange(jump.minusSeconds(600L), 0L).toInstant());
        assertFalse(gap.open(jump));
        assertChangesMatchTheOpenRule(gap, jump.minusSeconds(2 * 86_400L), 4);
        // Closing at 01:30 on the fall-back night: closes, reopens at 01:00 the
        // second time round, and closes again at the second 01:30.
        SchoolHours overlap = new SchoolHours(true, EnumSet.of(DayOfWeek.SUNDAY),
                LocalTime.of(0, 30), LocalTime.of(1, 30), JERUSALEM);
        Instant first = Instant.parse("2027-10-30T22:30:00Z");
        assertEquals(first, overlap.nextChange(first.minusSeconds(600L), 0L).toInstant());
        assertEquals(Instant.parse("2027-10-30T23:00:00Z"), overlap.nextChange(first, 0L).toInstant());
        assertEquals(Instant.parse("2027-10-30T23:30:00Z"),
                overlap.nextChange(Instant.parse("2027-10-30T23:00:00Z"), 0L).toInstant());
        assertChangesMatchTheOpenRule(overlap, first.minusSeconds(2 * 86_400L), 4);
    }

    @Test
    public void nextOpeningSkipsAWindowThatLiesEntirelyInsideTheSpringForwardGap() {
        // 02:10-02:50 on Friday 26 March 2027 never happens: the clock jumps 02:00 -> 03:00.
        SchoolHours hours = new SchoolHours(true, EnumSet.of(DayOfWeek.FRIDAY),
                LocalTime.of(2, 10), LocalTime.of(2, 50), JERUSALEM);
        Instant jump = Instant.parse("2027-03-26T00:00:00Z");
        Instant night = Instant.parse("2027-03-25T23:00:00Z");
        assertFalse(hours.open(jump));
        // The next real opening is the following Friday, 02:10 local (+03:00).
        assertEquals(Instant.parse("2027-04-01T23:10:00Z"), hours.nextOpening(night).toInstant());
    }

    @Test
    public void nextOpeningReachesTheFollowingWeekWhenStartedSeveralDaysBeforeTheGap() {
        SchoolHours hours = new SchoolHours(true, EnumSet.of(DayOfWeek.FRIDAY),
                LocalTime.of(2, 10), LocalTime.of(2, 50), JERUSALEM);
        Instant expected = Instant.parse("2027-04-01T23:10:00Z");
        for (String from : new String[] {"2027-03-23T10:00:00Z", "2027-03-24T10:00:00Z",
                "2027-03-26T10:00:00Z", "2027-03-28T10:00:00Z"}) {
            assertEquals(from, expected, hours.nextOpening(Instant.parse(from)).toInstant());
        }
    }

    @Test
    public void nextOpeningFindsTheReopeningWhenTheClockGoesBack() {
        // 00:30-01:30 on Sunday 31 October 2027: closes at the first 01:30,
        // reopens when the clock goes back to 01:00, closes again at the second 01:30.
        SchoolHours hours = new SchoolHours(true, EnumSet.of(DayOfWeek.SUNDAY),
                LocalTime.of(0, 30), LocalTime.of(1, 30), JERUSALEM);
        Instant first = Instant.parse("2027-10-30T22:30:00Z");
        Instant back = Instant.parse("2027-10-30T23:00:00Z");
        assertFalse(hours.open(first));
        assertTrue(hours.open(back));
        assertEquals(back, hours.nextOpening(first).toInstant());
        // Not a week later.
        assertEquals(back, hours.nextOpening(first.plusSeconds(60L)).toInstant());
    }

    /**
     * Walks {@code days} days minute by minute from {@code from}: the rule never
     * flips before the reported next change and always flips at it.
     */
    private static void assertChangesMatchTheOpenRule(SchoolHours hours, Instant from, int days) {
        Instant end = from.plusSeconds(days * 86_400L);
        Instant at = from;
        while (at.isBefore(end)) {
            Instant change = hours.nextChange(at, 0L).toInstant();
            assertTrue(change.isAfter(at));
            boolean state = hours.open(at);
            for (Instant probe = at.plusSeconds(60L); probe.isBefore(change) && probe.isBefore(end);
                 probe = probe.plusSeconds(60L)) {
                assertEquals("flip before the reported change at " + probe, state, hours.open(probe));
            }
            assertEquals("no flip at " + change, !state, hours.open(change));
            at = change;
        }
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
