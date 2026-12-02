package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import org.junit.Test;

import java.util.List;

public final class PinlessAttemptsTest {
    private static final String CODE = "kiosk.wifi.reconnect";
    private static final long DAY = PinlessAttempts.DAY_MILLIS;

    @Test
    public void oneRowPerDayIsUpdatedInPlace() {
        String stored = "";
        for (int attempt = 1; attempt <= 500; attempt++) {
            stored = PinlessAttempts.record(stored, CODE, "wifi-reconnecting", 10L + attempt);
        }
        List<PinlessAttempts.Row> rows = PinlessAttempts.decode(stored);
        assertEquals(List.of(new PinlessAttempts.Row(0, CODE, 500, 11L, 510L, "wifi-reconnecting")), rows);

        stored = PinlessAttempts.record(stored, CODE, "wifi-no-approved-network", DAY + 5);
        rows = PinlessAttempts.decode(stored);
        assertEquals(2, rows.size());
        assertEquals(new PinlessAttempts.Row(1, CODE, 1, DAY + 5, DAY + 5, "wifi-no-approved-network"), rows.get(1));
    }

    @Test
    public void theBufferIsBoundedAndDropsOnlyItsOwnOldestRow() {
        String stored = "";
        for (int day = 0; day < 40; day++) {
            stored = PinlessAttempts.record(stored, CODE, "x", day * DAY);
        }
        List<PinlessAttempts.Row> rows = PinlessAttempts.decode(stored);
        assertEquals(PinlessAttempts.MAX_ROWS, rows.size());
        assertEquals(40 - PinlessAttempts.MAX_ROWS, rows.get(0).day());
        assertEquals(39, rows.get(rows.size() - 1).day());
    }

    @Test
    public void outcomesCannotBreakTheFormatAndBadRowsAreSkipped() {
        String stored = PinlessAttempts.record("garbage\n1|c|x|2|3|y\n", CODE, "a|b\nc", 5L);
        List<PinlessAttempts.Row> rows = PinlessAttempts.decode(stored);
        assertEquals(1, rows.size());
        assertEquals("a_b c", rows.get(0).outcome());
        assertFalse(stored.contains("garbage"));
        assertEquals(1, PinlessAttempts.decode(PinlessAttempts.record("", CODE, "y".repeat(500), 1L))
                .get(0).outcome().length() / 64);
    }
}
