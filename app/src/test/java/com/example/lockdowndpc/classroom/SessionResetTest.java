package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;

public class SessionResetTest {
    private static final ZoneId JERUSALEM = ZoneId.of("Asia/Jerusalem");

    private static ZonedDateTime at(String local) {
        return LocalDateTime.parse(local).atZone(JERUSALEM);
    }

    @Test
    public void theProvisioningDefaultIsBothAtHalfPastTwo() {
        assertEquals(SessionReset.Mode.BOTH, SessionReset.PROVISIONING_DEFAULT.mode());
        assertEquals("02:30", SessionReset.PROVISIONING_DEFAULT.timeText());
        assertTrue(SessionReset.PROVISIONING_DEFAULT.button());
        assertTrue(SessionReset.PROVISIONING_DEFAULT.nightly());
    }

    @Test
    public void modesSayWhichTriggersAreOn() {
        assertTrue(new SessionReset(SessionReset.Mode.BUTTON, SessionReset.DEFAULT_TIME).button());
        assertFalse(new SessionReset(SessionReset.Mode.BUTTON, SessionReset.DEFAULT_TIME).nightly());
        assertFalse(new SessionReset(SessionReset.Mode.NIGHTLY, SessionReset.DEFAULT_TIME).button());
        assertFalse(new SessionReset(SessionReset.Mode.OFF, SessionReset.DEFAULT_TIME).button());
        assertFalse(new SessionReset(SessionReset.Mode.OFF, SessionReset.DEFAULT_TIME).nightly());
        for (SessionReset.Mode mode : SessionReset.Mode.values()) {
            assertEquals(mode, SessionReset.Mode.fromWire(mode.wire));
        }
        assertThrows(IllegalArgumentException.class, () -> SessionReset.Mode.fromWire("BOTH"));
    }

    @Test
    public void timesAreStrictlyTwentyFourHourClock() {
        assertEquals(LocalTime.of(2, 30), SessionReset.parseTime("02:30"));
        assertEquals(LocalTime.of(23, 59), SessionReset.parseTime("23:59"));
        for (String bad : new String[] {"2:30", "24:00", "02:60", "02:30:00", " 02:30", null}) {
            assertThrows(String.valueOf(bad), IllegalArgumentException.class, () -> SessionReset.parseTime(bad));
        }
    }

    @Test
    public void theNextClearIsTonightOrTomorrowNight() {
        SessionReset reset = SessionReset.PROVISIONING_DEFAULT;
        assertEquals(at("2026-12-02T02:30"), reset.nextAfter(at("2026-12-01T15:00")));
        assertEquals(at("2026-12-01T02:30"), reset.nextAfter(at("2026-12-01T01:00")));
        // Exactly at the time: the clear that is running now is not "next".
        assertEquals(at("2026-12-02T02:30"), reset.nextAfter(at("2026-12-01T02:30")));
    }

    @Test
    public void summerTimeMovesTheClearForwardRatherThanSkippingANight() {
        // Israel moves from 02:00 to 03:00 on Friday 27 March 2026: 02:30 does not exist that night.
        ZonedDateTime next = SessionReset.PROVISIONING_DEFAULT.nextAfter(at("2026-03-26T20:00"));
        assertEquals(LocalDateTime.parse("2026-03-27T03:30"), next.toLocalDateTime());
    }

    @Test
    public void aClearTheTabletSleptThroughIsOwedUntilOneRuns() {
        SessionReset reset = SessionReset.PROVISIONING_DEFAULT;
        long lastNight = at("2026-11-30T02:31").toInstant().toEpochMilli();
        // Switched off before last night's 02:30, booted in the morning: owed.
        assertTrue(reset.missed(at("2026-12-01T07:45"), lastNight));
        long thisMorning = at("2026-12-01T07:46").toInstant().toEpochMilli();
        assertFalse(reset.missed(at("2026-12-01T12:00"), thisMorning));
        // A button clear after 02:30 also counts.
        assertFalse(reset.missed(at("2026-12-01T12:00"), at("2026-12-01T10:00").toInstant().toEpochMilli()));
        // No nightly clear configured: nothing is ever owed.
        assertFalse(new SessionReset(SessionReset.Mode.BUTTON, SessionReset.DEFAULT_TIME)
                .missed(at("2026-12-01T07:45"), 0L));
    }
}
