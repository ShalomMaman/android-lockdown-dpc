package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

public class SystemUpdateWindowTest {

    private static final class Device implements SystemUpdateWindow.Gateway {
        final List<SystemUpdateWindow.Window> writes = new ArrayList<>();
        SystemUpdateWindow.Observed stored = new SystemUpdateWindow.Observed(false, -1, -1);
        RuntimeException failure;
        boolean ignoreWrites;

        @Override public void write(SystemUpdateWindow.Window window) {
            if (failure != null) throw failure;
            writes.add(window);
            if (!ignoreWrites) {
                stored = new SystemUpdateWindow.Observed(true, window.startMinutes(), window.endMinutes());
            }
        }

        @Override public SystemUpdateWindow.Observed read() {
            return stored;
        }
    }

    @Test
    public void defaultIsTwoToFourAtNight() {
        assertEquals(120, SystemUpdateWindow.DEFAULT.startMinutes());
        assertEquals(240, SystemUpdateWindow.DEFAULT.endMinutes());
        assertEquals("02:00-04:00", SystemUpdateWindow.DEFAULT.text());
    }

    @Test
    public void parsesAndPrintsWindowsIncludingAcrossMidnight() {
        SystemUpdateWindow.Window late = SystemUpdateWindow.parse(" 23:30-01:15 ");
        assertEquals(23 * 60 + 30, late.startMinutes());
        assertEquals(75, late.endMinutes());
        assertTrue(late.crossesMidnight());
        assertEquals("23:30-01:15", late.text());
        assertFalse(SystemUpdateWindow.DEFAULT.crossesMidnight());
    }

    @Test
    public void refusesMalformedAndEmptyWindows() {
        for (String bad : new String[] {null, "", "2:00-4:00", "24:00-01:00", "02:60-03:00", "02:00-02:00", "02:00 04:00"}) {
            assertThrows(String.valueOf(bad), IllegalArgumentException.class, () -> SystemUpdateWindow.parse(bad));
        }
        assertThrows(IllegalArgumentException.class, () -> new SystemUpdateWindow.Window(-1, 10));
        assertThrows(IllegalArgumentException.class, () -> new SystemUpdateWindow.Window(10, 1440));
    }

    @Test
    public void appliesAndReadsBackTheWindow() {
        Device device = new Device();
        SystemUpdateWindow.Result result = SystemUpdateWindow.reconcile(SystemUpdateWindow.parse("01:00-03:00"), device);
        assertEquals(SystemUpdateWindow.Outcome.APPLIED, result.outcome());
        assertEquals("01:00-03:00", result.detail());
        assertFalse(result.faultsProtection());
    }

    @Test
    public void nullWindowAppliesTheDefault() {
        Device device = new Device();
        SystemUpdateWindow.reconcile(null, device);
        assertEquals(List.of(SystemUpdateWindow.DEFAULT), device.writes);
    }

    @Test
    public void aReadBackThatDisagreesFaults() {
        Device device = new Device();
        device.ignoreWrites = true;
        SystemUpdateWindow.Result result = SystemUpdateWindow.reconcile(SystemUpdateWindow.DEFAULT, device);
        assertEquals(SystemUpdateWindow.Outcome.FAILED, result.outcome());
        assertEquals("readback-mismatch", result.detail());
        assertTrue(result.faultsProtection());
    }

    @Test
    public void aRefusedWriteFaults() {
        Device device = new Device();
        device.failure = new SecurityException();
        SystemUpdateWindow.Result result = SystemUpdateWindow.reconcile(SystemUpdateWindow.DEFAULT, device);
        assertEquals("securityexception", result.detail());
        assertTrue(result.faultsProtection());
    }
}
