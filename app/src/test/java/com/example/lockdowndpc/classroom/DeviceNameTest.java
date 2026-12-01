package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class DeviceNameTest {
    /** "Class gimel - tablet 5" in Hebrew, written with escapes: the source tree holds no Hebrew. */
    static final String HEBREW_NAME = "כיתה ג' – טאבלט 5";

    @Test
    public void namesAreStrippedAndEmptyMeansNone() {
        assertEquals(HEBREW_NAME, DeviceName.normalize("  " + HEBREW_NAME + "\t"));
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
        for (String bad : new String[] {"a\nb", "a‮b", "a⁦b", "a‏b", "a\u0000b"}) {
            assertFalse(bad, DeviceName.valid(bad));
            assertEquals("device-name-invalid",
                    assertThrows(IllegalArgumentException.class, () -> DeviceName.normalize(bad)).getMessage());
        }
        assertTrue(DeviceName.valid(HEBREW_NAME));
    }
}
