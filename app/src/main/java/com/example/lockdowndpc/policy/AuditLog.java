package com.example.lockdowndpc.policy;

import android.content.Context;
import android.content.SharedPreferences;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.security.DurablePreferences;

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public final class AuditLog {
    private static final String PREFS = "admin_audit";
    private static final String KEY_ENTRIES = "entries";
    private static final String KEY_HAS_CODES = "entries_have_codes";
    private static final int MAX_ENTRIES = 50;
    /** Per-day counters of PIN-less actions ({@link PinlessAttempts}), apart from {@link #KEY_ENTRIES}. */
    private static final String KEY_PINLESS = "pinless_attempts";
    private static final String KEY_SESSION_FAILURE_RECORDED = "session_failure_recorded";
    private static final String KEY_SESSION_FAILURE_REPEATS = "session_failure_repeats";

    private AuditLog() {}

    /**
     * @deprecated Kept for one release. Use {@link #append(Context, AuditEvent, String)}.
     */
    @Deprecated
    public static void append(Context context, String text) {
        append(context, AuditEvent.GENERIC, text);
    }

    public static synchronized void append(Context context, AuditEvent event, String text) {
        if (Boolean.TRUE.equals(QUIET.get())) {
            return;
        }
        edit(preferences(context), event, text).apply();
    }

    /** Set on a thread running a PIN-less action past its daily log cap ({@link #runPinlessCapped}). */
    private static final ThreadLocal<Boolean> QUIET = new ThreadLocal<>();

    /**
     * Runs {@code action}, a PIN-less action anyone can repeat, so that the entries
     * it appends with {@link #append(Context, AuditEvent, String)} on this thread
     * (such as a network save's own entry) reach the security log only while
     * {@code event} has been counted fewer than {@code dailyLogCap} times this UTC
     * day: past the cap repeating it can never push other entries out. Call
     * {@link #recordPinlessLogged} with the same cap after it, which counts it.
     * Entries persisted with {@link #appendCommitted} are never held back.
     */
    public static <T> T runPinlessCapped(Context context, AuditEvent event, int dailyLogCap,
                                         java.util.function.Supplier<T> action) {
        boolean quiet;
        synchronized (AuditLog.class) {
            quiet = pinlessCountToday(preferences(context), event, System.currentTimeMillis()) >= dailyLogCap;
        }
        Boolean outer = QUIET.get();
        QUIET.set(quiet || Boolean.TRUE.equals(outer));
        try {
            return action.get();
        } finally {
            if (outer == null) {
                QUIET.remove();
            } else {
                QUIET.set(outer);
            }
        }
    }

    /**
     * Appends and persists before returning. For entries that must be on disk
     * together with the change they record.
     *
     * @return whether the entry was persisted
     */
    public static synchronized boolean appendCommitted(Context context, AuditEvent event, String text) {
        return edit(preferences(context), event, text).commit();
    }

    /**
     * Counts one attempt at an action anyone can repeat without a PIN. Attempts
     * go to their own small bounded buffer of
     * per-day counter rows ({@link PinlessAttempts}), never to the security log, so
     * however often the action is repeated no security log entry is displaced.
     * {@code outcome} is a stable machine code, never a value.
     */
    public static synchronized void recordPinless(Context context, AuditEvent event, String outcome) {
        recordPinless(preferences(context), event, outcome, System.currentTimeMillis()).apply();
    }

    /**
     * Counts one attempt at a PIN-less action, as {@link #recordPinless}, and also
     * writes {@code text} to the security log while that action has been tried at
     * most {@code dailyLogCap} times this UTC day. The first attempts of a day are
     * readable in full; repeating the action past the cap only raises its counter,
     * so it can never push every other entry out of the security log.
     * {@code text} must never hold a secret.
     *
     * @return whether {@code text} was written to the security log
     */
    public static synchronized boolean recordPinlessLogged(Context context, AuditEvent event, String outcome,
                                                           String text, int dailyLogCap) {
        SharedPreferences prefs = preferences(context);
        long now = System.currentTimeMillis();
        SharedPreferences.Editor update = recordPinless(prefs, event, outcome, now);
        update.apply();
        if (pinlessCountToday(prefs, event, now) > dailyLogCap) {
            return false;
        }
        edit(prefs, event, text).apply();
        return true;
    }

    /** How often {@code event} was counted in the PIN-less buffer on {@code now}'s UTC day. */
    static int pinlessCountToday(SharedPreferences prefs, AuditEvent event, long now) {
        long day = Math.floorDiv(now, PinlessAttempts.DAY_MILLIS);
        for (PinlessAttempts.Row row : pinlessRows(prefs)) {
            if (row.day() == day && row.code().equals(event.code())) {
                return row.count();
            }
        }
        return 0;
    }

    static SharedPreferences.Editor recordPinless(SharedPreferences prefs, AuditEvent event, String outcome,
                                                  long now) {
        return prefs.edit().putString(KEY_PINLESS,
                PinlessAttempts.record(prefs.getString(KEY_PINLESS, ""), event.code(), outcome, now));
    }

    /** Allows the next failure to open a new audited run, retaining any unreported failures. */
    public static synchronized void startSessionClearRun(Context context) {
        SharedPreferences prefs = preferences(context);
        if (prefs.contains(KEY_SESSION_FAILURE_RECORDED)) {
            prefs.edit().remove(KEY_SESSION_FAILURE_RECORDED).commit();
        }
    }

    public static synchronized boolean recordSessionClearFailure(
            Context context, String trigger, String failure, boolean pinless) {
        SharedPreferences prefs = preferences(context);
        AuditEvent event = AuditEvent.KIOSK_SESSION_CLEAR_FAILED;
        long repeats = prefs.getLong(KEY_SESSION_FAILURE_REPEATS, 0L);
        if (!pinless && !prefs.getBoolean(KEY_SESSION_FAILURE_RECORDED, false)) {
            String text = context.getString(R.string.audit_kiosk_session_clear_failed,
                    FactoryResetProtectionLabels.isolate(trigger), FactoryResetProtectionLabels.isolate(failure));
            return edit(prefs, event, withSessionClearRepeats(context, text, repeats))
                    .putBoolean(KEY_SESSION_FAILURE_RECORDED, true)
                    .remove(KEY_SESSION_FAILURE_REPEATS)
                    .commit();
        }
        SharedPreferences.Editor update = pinless
                ? recordPinless(prefs, event, trigger + "-" + failure, System.currentTimeMillis())
                : prefs.edit();
        return update.putLong(KEY_SESSION_FAILURE_REPEATS, repeats == Long.MAX_VALUE ? repeats : repeats + 1L)
                .commit();
    }

    public static synchronized void recordSessionClearSuccess(Context context, String trigger, boolean pinless) {
        SharedPreferences prefs = preferences(context);
        AuditEvent event = AuditEvent.KIOSK_SESSION_CLEARED;
        long repeats = prefs.getLong(KEY_SESSION_FAILURE_REPEATS, 0L);
        SharedPreferences.Editor update;
        if (pinless) {
            String outcome = trigger + "-cleared";
            if (repeats > 0L) {
                outcome += "-" + repeats + "-additional-failures";
            }
            update = recordPinless(prefs, event, outcome, System.currentTimeMillis());
        } else {
            String text = context.getString(R.string.audit_kiosk_session_cleared,
                    FactoryResetProtectionLabels.isolate(trigger));
            update = edit(prefs, event, withSessionClearRepeats(context, text, repeats));
        }
        update.remove(KEY_SESSION_FAILURE_RECORDED).remove(KEY_SESSION_FAILURE_REPEATS).apply();
    }

    private static String withSessionClearRepeats(Context context, String text, long repeats) {
        return repeats == 0L ? text : context.getString(R.string.audit_kiosk_session_clear_repeats, text, repeats);
    }

    /** The PIN-less attempt counters, oldest update first. */
    static List<PinlessAttempts.Row> pinlessRows(SharedPreferences prefs) {
        return PinlessAttempts.decode(prefs.getString(KEY_PINLESS, ""));
    }

    /** Writes all rows of one transition together, so the caller can retry the whole transition. */
    static boolean appendBatchCommitted(Context context, AuditEvent event, List<String> lines) {
        return appendBatchCommitted(preferences(context), event, lines);
    }

    static synchronized boolean appendBatchCommitted(SharedPreferences prefs, AuditEvent event, List<String> lines) {
        return DurablePreferences.commit(prefs, edit(prefs, event, lines), KEY_ENTRIES, KEY_HAS_CODES);
    }

    static SharedPreferences.Editor edit(SharedPreferences prefs, AuditEvent event, String text) {
        return edit(prefs, event, List.of(text));
    }

    private static SharedPreferences.Editor edit(SharedPreferences prefs, AuditEvent event, List<String> lines) {
        ArrayList<String> entries = new ArrayList<>(rawEntries(prefs));
        // Old text could begin with a code and a pipe. Migrate using the
        // preference marker, and write the marker and all rows in one edit.
        if (!prefs.getBoolean(KEY_HAS_CODES, false)) {
            entries.replaceAll(line -> {
                Entry entry = parse(line, false);
                return entry == null ? line : entry.encode();
            });
        }
        for (String line : lines) {
            entries.add(new Entry(System.currentTimeMillis(), event.code(), line).encode());
        }
        int first = Math.max(0, entries.size() - MAX_ENTRIES);
        return prefs.edit()
                .putString(KEY_ENTRIES, String.join("\n", entries.subList(first, entries.size())))
                .putBoolean(KEY_HAS_CODES, true);
    }

    public static synchronized String formatted(Context context) {
        SharedPreferences prefs = preferences(context);
        List<String> entries = rawEntries(prefs);
        List<PinlessAttempts.Row> pinless = pinlessRows(prefs);
        if (entries.isEmpty() && pinless.isEmpty()) {
            return context.getString(R.string.audit_empty);
        }
        DateFormat formatter = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT);
        String log = format(entries, prefs.getBoolean(KEY_HAS_CODES, false), formatter);
        StringBuilder counters = new StringBuilder();
        for (int index = pinless.size() - 1; index >= 0; index--) {
            PinlessAttempts.Row row = pinless.get(index);
            String text = AuditEvent.KIOSK_WIFI_RECONNECT.code().equals(row.code())
                    ? context.getString(R.string.audit_kiosk_wifi_reconnect_offline, row.count(), row.outcome())
                    : AuditEvent.KIOSK_WIFI_OPEN.code().equals(row.code())
                    ? context.getString(R.string.audit_kiosk_wifi_open_count, row.count(), row.outcome())
                    : row.code() + " ×" + row.count() + " (" + row.outcome() + ")";
            counters.append(formatter.format(new Date(row.lastMillis()))).append(" — ").append(text).append('\n');
        }
        return (log + "\n" + counters).trim();
    }

    static String format(List<String> entries, boolean hasCodes, DateFormat formatter) {
        StringBuilder result = new StringBuilder();
        for (int index = entries.size() - 1; index >= 0; index--) {
            Entry entry = parse(entries.get(index), hasCodes);
            if (entry != null) {
                result.append(formatter.format(new Date(entry.atMillis())))
                        .append(" — ")
                        .append(entry.text())
                        .append('\n');
            }
        }
        return result.toString().trim();
    }

    /** An exportable audit record. */
    public record CodeEntry(long atMillis, String code) {}

    /** Returns the retained timestamps and codes, oldest first. */
    public static synchronized List<CodeEntry> codes(Context context) {
        return readCodes(preferences(context));
    }

    static List<CodeEntry> readCodes(SharedPreferences prefs) {
        boolean hasCodes = prefs.getBoolean(KEY_HAS_CODES, false);
        List<CodeEntry> result = new ArrayList<>();
        for (String line : rawEntries(prefs)) {
            Entry entry = parse(line, hasCodes);
            if (entry != null) {
                result.add(new CodeEntry(entry.atMillis(), entry.code()));
            }
        }
        return List.copyOf(result);
    }

    record Entry(long atMillis, String code, String text) {
        String encode() {
            return atMillis + "|" + code + "|" + text.replace('\n', ' ');
        }
    }

    static Entry parse(String line, boolean hasCodes) {
        int separator = line.indexOf('|');
        if (separator <= 0) {
            return null;
        }
        try {
            long atMillis = Long.parseLong(line.substring(0, separator));
            if (!hasCodes) {
                return new Entry(atMillis, AuditEvent.LEGACY_CODE, line.substring(separator + 1));
            }
            int textSeparator = line.indexOf('|', separator + 1);
            if (textSeparator < 0) {
                return null;
            }
            String code = line.substring(separator + 1, textSeparator);
            return AuditEvent.knownCodes().contains(code)
                    ? new Entry(atMillis, code, line.substring(textSeparator + 1))
                    : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static List<String> rawEntries(SharedPreferences prefs) {
        String stored = prefs.getString(KEY_ENTRIES, "");
        if (stored == null || stored.isEmpty()) {
            return List.of();
        }
        return List.of(stored.split("\n"));
    }
}
