package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

public class DeviceNameTest {
    /** "Class gimel - tablet 5" in Hebrew. */
    static final String HEBREW_NAME = "כיתה ג' – טאבלט 5";

    @Test
    public void forbiddenTableIsPackagedAsWellFormedRanges() throws IOException {
        InputStream resource = DeviceName.class.getResourceAsStream("/device-name-forbidden.txt");
        assertNotNull("Missing device-name-forbidden.txt", resource);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(resource, StandardCharsets.US_ASCII))) {
            String[] boundaries = reader.lines().map(String::trim)
                    .filter(line -> !line.isEmpty() && !line.startsWith("#"))
                    .flatMap(line -> Arrays.stream(line.split("\\s+")))
                    .toArray(String[]::new);
            assertTrue("The forbidden table must have at least one range", boundaries.length > 0);
            assertEquals("Expected pairs of range boundaries", 0, boundaries.length % 2);
            int previous = -1;
            for (String hex : boundaries) {
                assertTrue("Invalid hex boundary: " + hex, hex.matches("[0-9A-Fa-f]{1,6}"));
                int boundary = Integer.parseInt(hex, 16);
                assertTrue("Boundary outside Unicode range: " + hex, boundary <= Character.MAX_CODE_POINT + 1);
                assertTrue("Boundaries must be in strictly increasing order: " + hex, boundary > previous);
                previous = boundary;
            }
        }
    }

    @Test
    public void namesAreStrippedAndEmptyMeansNone() {
        assertEquals(HEBREW_NAME, DeviceName.normalize("\u00A0 " + HEBREW_NAME + "\u3000"));
        assertEquals("", DeviceName.normalize(null));
        assertEquals("", DeviceName.normalize("   "));
    }

    @Test
    public void fortyCodePointsIsTheLimit() {
        String forty = "📚".repeat(40);
        assertEquals(forty, DeviceName.normalize(forty));
        assertEquals("device-name-too-long",
                assertThrows(IllegalArgumentException.class, () -> DeviceName.normalize("x".repeat(41))).getMessage());
    }

    @Test
    public void controlAndDirectionCharactersAreRefused() {
        for (String bad : new String[] {"a\nb", "a\u202Eb", "a\u2066b", "a\u200Fb", "a\u0000b",
                "\t", "a\t", "\u0085a", "\u2028a", "a\u2029"}) {
            assertInvalid(bad);
        }
    }

    @Test
    public void forbiddenCodePointsAreRefusedAloneAndInsideNames() {
        for (int codePoint : new int[] {
                0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
                0x00AD, 0x180E, 0xE0001, 0xE007F, 0x115F, 0x1160, 0x3164, 0xFFA0,
                0xD800, 0xDC00, 0x0378, 0xE000, 0xF0000
        }) {
            String forbidden = new String(Character.toChars(codePoint));
            assertInvalid(forbidden);
            assertInvalid("Tablet " + forbidden + " 5");
        }
    }

    @Test
    public void visibleNamesAndJoinersAreAccepted() {
        for (String name : new String[] {HEBREW_NAME, "Class 3 tablet 5", "👩\u200D💻", "می\u200Cروم", "🫨"}) {
            assertTrue(DeviceName.valid(name));
            assertEquals(name, DeviceName.normalize(name));
        }
    }

    private static void assertInvalid(String name) {
        assertFalse(DeviceName.valid(name));
        assertEquals("device-name-invalid",
                assertThrows(IllegalArgumentException.class, () -> DeviceName.normalize(name)).getMessage());
    }
}
