package com.example.lockdowndpc.classroom;

import java.time.Clock;
import java.time.Instant;

/**
 * The wall clock school hours are judged by. Production reads the system
 * clock; the device-matrix test moves it across an opening or closing time
 * instead of waiting for real time to pass.
 */
public final class SchoolClock {
    private static volatile Clock clock = Clock.systemUTC();

    private SchoolClock() {}

    public static Instant now() {
        return clock.instant();
    }

    /** Tests only: the clock school hours are judged by, or null for the system clock. */
    public static void setForTesting(Clock testClock) {
        clock = testClock == null ? Clock.systemUTC() : testClock;
    }
}
