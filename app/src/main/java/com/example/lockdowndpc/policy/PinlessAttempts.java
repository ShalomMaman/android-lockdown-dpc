package com.example.lockdowndpc.policy;

import java.util.ArrayList;
import java.util.List;

/**
 * A small bounded buffer of per-day counters for actions anyone can repeat
 * without a PIN, kept apart from the shared security log. Free of Android types.
 *
 * <p>Each (UTC day, event code) pair has one row, updated in place: the attempt
 * count, the first and last attempt time and the last outcome code. Repeating an
 * action never adds a row to the security log, so it can never displace one of its
 * entries; once this buffer is full only its own oldest row is dropped.
 *
 * <p>A row is stored as {@code day|code|count|firstMillis|lastMillis|outcome}.
 */
final class PinlessAttempts {

    static final int MAX_ROWS = 14;
    static final long DAY_MILLIS = 24L * 60L * 60L * 1_000L;
    private static final int MAX_OUTCOME = 64;

    /** One day's attempts at one action. */
    record Row(long day, String code, int count, long firstMillis, long lastMillis, String outcome) {
        String encode() {
            return day + "|" + code + "|" + count + "|" + firstMillis + "|" + lastMillis + "|" + outcome;
        }
    }

    private PinlessAttempts() {}

    /** The stored buffer with one more attempt at {@code code} counted at {@code now}. */
    static String record(String stored, String code, String outcome, long now) {
        List<Row> rows = new ArrayList<>(decode(stored));
        long day = Math.floorDiv(now, DAY_MILLIS);
        String cleanOutcome = clean(outcome);
        Row updated = null;
        for (int index = rows.size() - 1; index >= 0; index--) {
            Row row = rows.get(index);
            if (row.day() == day && row.code().equals(code)) {
                rows.remove(index);
                int count = row.count() == Integer.MAX_VALUE ? row.count() : row.count() + 1;
                updated = new Row(day, code, count, row.firstMillis(), Math.max(row.lastMillis(), now), cleanOutcome);
                break;
            }
        }
        rows.add(updated == null ? new Row(day, code, 1, now, now, cleanOutcome) : updated);
        int first = Math.max(0, rows.size() - MAX_ROWS);
        StringBuilder result = new StringBuilder();
        for (Row row : rows.subList(first, rows.size())) {
            if (result.length() > 0) {
                result.append('\n');
            }
            result.append(row.encode());
        }
        return result.toString();
    }

    /** The readable rows, oldest update first; unreadable rows are skipped. */
    static List<Row> decode(String stored) {
        List<Row> rows = new ArrayList<>();
        if (stored == null || stored.isEmpty()) {
            return rows;
        }
        for (String line : stored.split("\n")) {
            String[] parts = line.split("\\|", -1);
            if (parts.length != 6 || parts[1].isEmpty()) {
                continue;
            }
            try {
                int count = Integer.parseInt(parts[2]);
                if (count > 0) {
                    rows.add(new Row(Long.parseLong(parts[0]), parts[1], count, Long.parseLong(parts[3]),
                            Long.parseLong(parts[4]), parts[5]));
                }
            } catch (NumberFormatException unreadable) {
                // Skipped; the next attempt rewrites the buffer without it.
            }
        }
        return rows;
    }

    private static String clean(String outcome) {
        String value = outcome == null ? "" : outcome.replace('|', '_').replace('\n', ' ').replace('\r', ' ');
        return value.length() > MAX_OUTCOME ? value.substring(0, MAX_OUTCOME) : value;
    }
}
