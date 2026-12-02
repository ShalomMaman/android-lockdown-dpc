package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;

import com.example.lockdowndpc.classroom.SchoolHours;

import org.junit.Test;

/** An opening outside school hours lasts at most one override, whatever the caller asks for. */
public class OverrideCapTest {
    private static final long NOW = 1_800_000_000_000L;
    private static final long LONGEST = SchoolHours.OVERRIDE_MINUTES * 60_000L;

    @Test
    public void anOverrideIsCappedAtOneOverrideFromNow() {
        assertEquals(NOW + 60_000L, AuthorizedPolicyWriter.capOverride(NOW + 60_000L, NOW));
        assertEquals(NOW + LONGEST, AuthorizedPolicyWriter.capOverride(NOW + LONGEST, NOW));
        assertEquals(NOW + LONGEST, AuthorizedPolicyWriter.capOverride(Long.MAX_VALUE, NOW));
        assertEquals(0L, AuthorizedPolicyWriter.capOverride(0L, NOW));
        assertEquals(0L, AuthorizedPolicyWriter.capOverride(-5L, NOW));
    }
}
