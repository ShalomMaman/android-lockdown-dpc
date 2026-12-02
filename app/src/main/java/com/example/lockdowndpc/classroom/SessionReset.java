package com.example.lockdowndpc.classroom;

import java.time.LocalTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * When the kiosk forgets the last student: the site sign-ins, cookies, web
 * storage and cache of the kiosk WebView.
 *
 * <ul>
 *   <li>{@link Mode#BUTTON}: the "End lesson" button on the kiosk (a long press,
 *       then a confirmation);</li>
 *   <li>{@link Mode#NIGHTLY}: every night at {@link #nightlyAt()}, device local time;</li>
 *   <li>{@link Mode#BOTH}: both triggers; {@link Mode#OFF}: neither.</li>
 * </ul>
 *
 * <p>Plain JVM code so the console, the local policy document and the QR extra
 * share one rule, and the scheduling arithmetic is an ordinary unit test.
 */
public record SessionReset(Mode mode, LocalTime nightlyAt) {

    public enum Mode {
        OFF("off"), BUTTON("button"), NIGHTLY("nightly"), BOTH("both");

        public final String wire;

        Mode(String wire) {
            this.wire = wire;
        }

        /** @throws IllegalArgumentException {@code session-reset-mode-invalid} */
        public static Mode fromWire(String value) {
            for (Mode mode : values()) {
                if (mode.wire.equals(value)) {
                    return mode;
                }
            }
            throw new IllegalArgumentException("session-reset-mode-invalid");
        }
    }

    /** 02:30: inside the default OS update window (02:00-04:00), when nobody is in class. */
    public static final LocalTime DEFAULT_TIME = LocalTime.of(2, 30);
    public static final SessionReset PROVISIONING_DEFAULT = new SessionReset(Mode.BOTH, DEFAULT_TIME);
    public static final SessionReset UNCONFIGURED = new SessionReset(Mode.OFF, DEFAULT_TIME);

    private static final Pattern CLOCK = Pattern.compile("([01][0-9]|2[0-3]):[0-5][0-9]");
    private static final DateTimeFormatter TEXT = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT);

    public SessionReset {
        if (mode == null || nightlyAt == null) {
            throw new IllegalArgumentException("session-reset-invalid");
        }
        nightlyAt = nightlyAt.withSecond(0).withNano(0);
    }

    /** Whether the kiosk shows the "End lesson" button. */
    public boolean button() {
        return mode == Mode.BUTTON || mode == Mode.BOTH;
    }

    /** Whether the clear runs every night. */
    public boolean nightly() {
        return mode == Mode.NIGHTLY || mode == Mode.BOTH;
    }

    /** {@code HH:MM}, 24-hour. */
    public String timeText() {
        return formatTime(nightlyAt);
    }

    /** {@code HH:MM}, 24-hour: the wire form of every classroom clock time. */
    public static String formatTime(LocalTime time) {
        return TEXT.format(time);
    }

    /** @throws IllegalArgumentException {@code session-reset-time-invalid} unless strictly {@code HH:MM} */
    public static LocalTime parseTime(String value) {
        if (value == null || !CLOCK.matcher(value).matches()) {
            throw new IllegalArgumentException("session-reset-time-invalid");
        }
        return LocalTime.parse(value, TEXT);
    }

    /**
     * The next nightly clear strictly after {@code now}, in {@code now}'s zone.
     * On a night the clock skips {@link #nightlyAt()} (summer time starts),
     * the clear moves forward by the gap rather than to the next night.
     */
    public ZonedDateTime nextAfter(ZonedDateTime now) {
        ZonedDateTime today = now.with(nightlyAt);
        return today.isAfter(now) ? today : now.plusDays(1).with(nightlyAt);
    }

    /** The latest scheduled clear at or before {@code now}. */
    public ZonedDateTime lastAtOrBefore(ZonedDateTime now) {
        ZonedDateTime today = now.with(nightlyAt);
        return today.isAfter(now) ? now.minusDays(1).with(nightlyAt) : today;
    }

    /**
     * Whether a nightly clear is owed: the tablet was off, or asleep through the
     * alarm, when the last one was due. {@code lastClearedMillis} is the last
     * clear of any kind; 0 for never.
     */
    public boolean missed(ZonedDateTime now, long lastClearedMillis) {
        return nightly() && lastAtOrBefore(now).toInstant().toEpochMilli() > lastClearedMillis;
    }
}
