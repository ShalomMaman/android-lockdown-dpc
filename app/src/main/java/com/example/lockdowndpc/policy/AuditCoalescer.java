package com.example.lockdowndpc.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * Folds repeats of one event into a single audit row per window, for actions
 * anyone can repeat without a PIN. Without it, tapping such a button could push
 * earlier security events out of the bounded audit log. Free of Android types.
 *
 * <p>The window's row is found by its exact timestamp and code, recorded in a
 * small marker ({@code "atMillis:count"}). The first attempt in a window appends a
 * row; later ones within the window rewrite that row's text with the new count, in
 * place, and add nothing. If the row already left the log, or the window passed,
 * the next attempt starts a new window with a new row.
 */
final class AuditCoalescer {

    /**
     * What to write. {@code entries} is null when a new row must be appended (the
     * caller appends {@code text} stamped {@code windowStart}, trimming as usual);
     * otherwise it is the full log with the window's row rewritten.
     */
    record Result(List<String> entries, String marker, int count, long windowStart, String text) {
        boolean appended() {
            return entries == null;
        }
    }

    private AuditCoalescer() {}

    static Result coalesce(List<String> entries, String marker, String code, long windowMillis, long now,
                           IntFunction<String> text) {
        long windowStart = -1L;
        int count = 0;
        int colon = marker == null ? -1 : marker.indexOf(':');
        if (colon > 0) {
            try {
                windowStart = Long.parseLong(marker.substring(0, colon));
                count = Integer.parseInt(marker.substring(colon + 1));
            } catch (NumberFormatException unreadable) {
                windowStart = -1L;
            }
        }
        boolean inWindow = windowStart >= 0 && count > 0 && now >= windowStart && now - windowStart < windowMillis;
        if (inWindow && entries != null) {
            String prefix = windowStart + "|" + code + "|";
            for (int index = entries.size() - 1; index >= 0; index--) {
                if (entries.get(index).startsWith(prefix)) {
                    int next = count == Integer.MAX_VALUE ? count : count + 1;
                    String line = text.apply(next);
                    List<String> rewritten = new ArrayList<>(entries);
                    rewritten.set(index, prefix + line.replace('\n', ' '));
                    return new Result(List.copyOf(rewritten), windowStart + ":" + next, next, windowStart, line);
                }
            }
        }
        return new Result(null, now + ":1", 1, now, text.apply(1));
    }
}
