package com.example.lockdowndpc.classroom;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.zone.ZoneOffsetTransition;
import java.time.zone.ZoneRules;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * When the kiosk is open to students. Outside these hours a site kiosk shows a
 * calm "the tablet is resting" screen instead of its sites, and the screen
 * turns off sooner. An administrator PIN opens a temporary override.
 *
 * <p>Off by default. When on: the configured days, from {@link #start()} to
 * {@link #end()} (same day; no overnight hours), in {@link #zone()}; defaults
 * Sunday-Friday 07:30-16:00, Asia/Jerusalem.
 *
 * <p>Plain JVM code so the console, the local policy document and the QR extra
 * share one rule, and the time arithmetic is an ordinary unit test.
 */
public record SchoolHours(boolean enabled, Set<DayOfWeek> days, LocalTime start, LocalTime end, ZoneId zone) {

    /** Far enough to reach the occurrence after one lost to a daylight-saving gap. */
    private static final int LOOKAHEAD_DAYS = 15;

    public static final Set<DayOfWeek> DEFAULT_DAYS = Collections.unmodifiableSet(EnumSet.of(
            DayOfWeek.SUNDAY, DayOfWeek.MONDAY, DayOfWeek.TUESDAY, DayOfWeek.WEDNESDAY,
            DayOfWeek.THURSDAY, DayOfWeek.FRIDAY));
    public static final LocalTime DEFAULT_START = LocalTime.of(7, 30);
    public static final LocalTime DEFAULT_END = LocalTime.of(16, 0);
    public static final ZoneId DEFAULT_ZONE = ZoneId.of("Asia/Jerusalem");
    public static final SchoolHours DEFAULT =
            new SchoolHours(false, DEFAULT_DAYS, DEFAULT_START, DEFAULT_END, DEFAULT_ZONE);

    /** How long one administrator override keeps the kiosk open outside school hours. */
    public static final long OVERRIDE_MINUTES = 60L;

    /** The week in the order a school in Israel reads it. */
    public static final List<DayOfWeek> WEEK = List.of(DayOfWeek.SUNDAY, DayOfWeek.MONDAY, DayOfWeek.TUESDAY,
            DayOfWeek.WEDNESDAY, DayOfWeek.THURSDAY, DayOfWeek.FRIDAY, DayOfWeek.SATURDAY);

    private static final Pattern WIRE = Pattern.compile(
            "([a-z]{3}(?:,[a-z]{3}){0,6}) (([01][0-9]|2[0-3]):[0-5][0-9])-(([01][0-9]|2[0-3]):[0-5][0-9])");

    public SchoolHours {
        if (days == null || start == null || end == null || zone == null) {
            throw new IllegalArgumentException("school-hours-invalid");
        }
        if (days.isEmpty()) {
            throw new IllegalArgumentException("school-hours-no-days");
        }
        if (!start.isBefore(end)) {
            throw new IllegalArgumentException("school-hours-end-before-start");
        }
        days = Collections.unmodifiableSet(EnumSet.copyOf(days));
        start = start.withSecond(0).withNano(0);
        end = end.withSecond(0).withNano(0);
    }

    public SchoolHours withEnabled(boolean on) {
        return new SchoolHours(on, days, start, end, zone);
    }

    /** Whether {@code now} is inside the hours. Always true while the switch is off. */
    public boolean open(Instant now) {
        if (!enabled) {
            return true;
        }
        ZonedDateTime local = now.atZone(zone);
        LocalTime time = local.toLocalTime();
        return days.contains(local.getDayOfWeek()) && !time.isBefore(start) && time.isBefore(end);
    }

    /** Whether the kiosk rests now: outside the hours and not under an override that lasts past now. */
    public boolean resting(Instant now, long overrideUntilMillis) {
        return !open(now) && now.toEpochMilli() >= overrideUntilMillis;
    }

    /**
     * The next opening at or after {@code now}, or null while the switch is off.
     * An opening is an instant where {@link #open} turns from false to true, so
     * the answer always agrees with the open/closed rule: on a daylight-saving
     * gap it is the jump (or nothing, when the whole window lies inside the
     * skipped hour), and on an overlap it can be the moment the clock goes back.
     */
    public ZonedDateTime nextOpening(Instant now) {
        if (!enabled) {
            return null;
        }
        TreeSet<Instant> candidates = new TreeSet<>();
        LocalDate date = now.atZone(zone).toLocalDate();
        for (int offset = 0; offset <= LOOKAHEAD_DAYS; offset++) {
            LocalDate day = date.plusDays(offset);
            if (days.contains(day.getDayOfWeek())) {
                candidates.addAll(edgeInstants(day.atTime(start)));
                candidates.addAll(edgeInstants(day.atTime(end)));
            }
        }
        ZoneRules rules = zone.getRules();
        Instant horizon = date.plusDays(LOOKAHEAD_DAYS + 1L).atStartOfDay(zone).toInstant();
        for (ZoneOffsetTransition transition = rules.nextTransition(now.minusMillis(1));
             transition != null && transition.getInstant().isBefore(horizon);
             transition = rules.nextTransition(transition.getInstant())) {
            candidates.add(transition.getInstant());
        }
        for (Instant candidate : candidates.tailSet(now, true)) {
            if (open(candidate) && !open(candidate.minusMillis(1))) {
                return candidate.atZone(zone);
            }
        }
        return null;
    }

    /**
     * The next moment after {@code now} at which {@link #resting} changes: an
     * opening, a closing or the end of an administrator override. Null while
     * the switch is off. The kiosk arms its closing alarm here, so an app tile
     * that is open at closing time is closed then, not when the host next
     * comes to the front.
     *
     * <p>Derived from {@link #resting} itself, so the alarm never disagrees
     * with the open/closed rule across daylight saving: every instant where a
     * configured local time is reached (both occurrences on an overlap, the
     * jump on a gap) and every offset transition is a candidate, and the first
     * candidate where the rule actually flips is the answer. On a fall-back
     * overlap that contains an opening, the hours open, close again when the
     * clock goes back, and reopen when the start time comes round again,
     * exactly as {@link #open} judges the wall clock.
     */
    public ZonedDateTime nextChange(Instant now, long overrideUntilMillis) {
        if (!enabled) {
            return null;
        }
        TreeSet<Instant> candidates = new TreeSet<>();
        LocalDate date = now.atZone(zone).toLocalDate();
        for (int offset = -1; offset <= 8; offset++) {
            LocalDate day = date.plusDays(offset);
            if (days.contains(day.getDayOfWeek())) {
                candidates.addAll(edgeInstants(day.atTime(start)));
                candidates.addAll(edgeInstants(day.atTime(end)));
            }
        }
        ZoneRules rules = zone.getRules();
        Instant horizon = date.plusDays(LOOKAHEAD_DAYS + 1L).atStartOfDay(zone).toInstant();
        for (ZoneOffsetTransition transition = rules.nextTransition(now);
             transition != null && transition.getInstant().isBefore(horizon);
             transition = rules.nextTransition(transition.getInstant())) {
            candidates.add(transition.getInstant());
        }
        if (overrideUntilMillis > now.toEpochMilli()) {
            candidates.add(Instant.ofEpochMilli(overrideUntilMillis));
        }
        for (Instant candidate : candidates.tailSet(now, false)) {
            if (resting(candidate, overrideUntilMillis) != resting(candidate.minusMillis(1), overrideUntilMillis)) {
                return candidate.atZone(zone);
            }
        }
        return null;
    }

    /**
     * The instants at which the wall clock in {@link #zone()} reaches
     * {@code local}, earliest first: one normally, two on a fall-back overlap,
     * and on a spring-forward gap the transition itself (the first instant
     * whose local time is past {@code local}).
     */
    private List<Instant> edgeInstants(LocalDateTime local) {
        ZoneRules rules = zone.getRules();
        List<ZoneOffset> offsets = rules.getValidOffsets(local);
        List<Instant> instants = new ArrayList<>();
        if (offsets.isEmpty()) {
            ZoneOffsetTransition gap = rules.getTransition(local);
            if (gap != null) {
                instants.add(gap.getInstant());
            }
            return instants;
        }
        for (ZoneOffset offset : offsets) {
            instants.add(local.toInstant(offset));
        }
        instants.sort(null);
        return instants;
    }

    /** An override end no earlier than 0 and no later than one override from {@code nowMillis}. */
    public static long capOverrideUntil(long untilMillis, long nowMillis) {
        return Math.max(0L, Math.min(untilMillis, nowMillis + OVERRIDE_MINUTES * 60_000L));
    }

    /** "sun" ... "sat". */
    public static String dayWire(DayOfWeek day) {
        return day.name().substring(0, 3).toLowerCase(java.util.Locale.ROOT);
    }

    /** @throws IllegalArgumentException {@code school-hours-day-invalid} */
    public static DayOfWeek parseDay(String wire) {
        for (DayOfWeek day : DayOfWeek.values()) {
            if (dayWire(day).equals(wire)) {
                return day;
            }
        }
        throw new IllegalArgumentException("school-hours-day-invalid");
    }

    public static Set<DayOfWeek> parseDays(Collection<String> wire) {
        EnumSet<DayOfWeek> days = EnumSet.noneOf(DayOfWeek.class);
        for (String day : wire) {
            if (!days.add(parseDay(day))) {
                throw new IllegalArgumentException("school-hours-day-repeated");
            }
        }
        return days;
    }

    /** The days in week order, as wire names. */
    public List<String> dayList() {
        List<String> list = new ArrayList<>();
        for (DayOfWeek day : WEEK) {
            if (days.contains(day)) {
                list.add(dayWire(day));
            }
        }
        return list;
    }

    /** @throws IllegalArgumentException {@code school-hours-zone-invalid} */
    public static ZoneId parseZone(String value) {
        try {
            if (value == null || value.length() > 64 || !value.contains("/") && !"UTC".equals(value)) {
                throw new IllegalArgumentException();
            }
            return ZoneId.of(value);
        } catch (RuntimeException invalid) {
            throw new IllegalArgumentException("school-hours-zone-invalid");
        }
    }

    /** The QR form: {@code sun,mon,tue,wed,thu,fri 07:30-16:00}, or {@code off}. */
    public String wireText() {
        return enabled
                ? String.join(",", dayList()) + " " + SessionReset.formatTime(start) + "-" + SessionReset.formatTime(end)
                : "off";
    }

    /**
     * Reads the QR form over {@code current}: {@code off} keeps the stored days
     * and times and turns the switch off; anything else turns it on.
     */
    public static SchoolHours parseWire(String value, ZoneId zone, SchoolHours current) {
        if ("off".equals(value)) {
            return new SchoolHours(false, current.days(), current.start(), current.end(),
                    zone == null ? current.zone() : zone);
        }
        Matcher matcher = value == null ? null : WIRE.matcher(value);
        if (matcher == null || !matcher.matches()) {
            throw new IllegalArgumentException("school-hours-invalid");
        }
        return new SchoolHours(true, parseDays(List.of(matcher.group(1).split(","))),
                SessionReset.parseTime(matcher.group(2)), SessionReset.parseTime(matcher.group(4)),
                zone == null ? current.zone() : zone);
    }
}
