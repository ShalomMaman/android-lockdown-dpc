package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

/** Repeated PIN-less attempts take one audit row per window, never more. */
public final class AuditCoalescerTest {
    private static final String CODE = AuditEvent.KIOSK_WIFI_RECONNECT.code();
    private static final long WINDOW = 1_000L;

    @Test
    public void repeatsInAWindowRewriteOneRowInPlace() {
        List<String> log = new ArrayList<>(List.of("10|pin.set|earlier"));
        String marker = "";

        AuditCoalescer.Result first = AuditCoalescer.coalesce(log, marker, CODE, WINDOW, 100L, n -> "tries " + n);
        assertTrue(first.appended());
        assertEquals(1, first.count());
        assertEquals(100L, first.windowStart());
        assertEquals("tries 1", first.text());
        log.add(100L + "|" + CODE + "|" + first.text());
        log.add("150|pin.replaced|later security event");
        marker = first.marker();

        for (int attempt = 2; attempt <= 500; attempt++) {
            AuditCoalescer.Result next = AuditCoalescer.coalesce(log, marker, CODE, WINDOW, 100L + attempt,
                    n -> "tries " + n);
            assertFalse(next.appended());
            assertEquals(attempt, next.count());
            log = new ArrayList<>(next.entries());
            marker = next.marker();
        }
        assertEquals(List.of("10|pin.set|earlier", "100|" + CODE + "|tries 500",
                "150|pin.replaced|later security event"), log);
    }

    @Test
    public void aNewWindowOrALostRowStartsANewRow() {
        List<String> log = List.of("100|" + CODE + "|tries 3");
        // The window passed.
        AuditCoalescer.Result later = AuditCoalescer.coalesce(log, "100:3", CODE, WINDOW, 1_100L, n -> "tries " + n);
        assertTrue(later.appended());
        assertEquals("1100:1", later.marker());
        // The row already left the bounded log.
        AuditCoalescer.Result lost = AuditCoalescer.coalesce(List.of("90|pin.set|x"), "100:3", CODE, WINDOW,
                200L, n -> "tries " + n);
        assertTrue(lost.appended());
        // A clock that went backwards, a broken marker, or rows not yet migrated.
        assertTrue(AuditCoalescer.coalesce(log, "100:3", CODE, WINDOW, 50L, n -> "t").appended());
        assertTrue(AuditCoalescer.coalesce(log, "x:y", CODE, WINDOW, 150L, n -> "t").appended());
        assertTrue(AuditCoalescer.coalesce(null, "100:3", CODE, WINDOW, 150L, n -> "t").appended());
    }

    @Test
    public void anotherEventWithTheSameTimestampIsNeverRewritten() {
        List<String> log = List.of("100|pin.set|security event");
        assertTrue(AuditCoalescer.coalesce(log, "100:1", CODE, WINDOW, 150L, n -> "t").appended());
    }

    @Test
    public void newlinesInTheTextCannotSplitTheRow() {
        AuditCoalescer.Result next = AuditCoalescer.coalesce(List.of("100|" + CODE + "|a"), "100:1", CODE, WINDOW,
                150L, n -> "a\nb");
        assertEquals(List.of("100|" + CODE + "|a b"), next.entries());
    }
}
