package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

public class UpdateRolloutTest {
    private static final long ISSUED = 1_800_000_000L;

    @Test
    public void generalWithADayIsTheDefault() {
        assertEquals(UpdateRollout.Ring.GENERAL, UpdateRollout.DEFAULT.ring());
        assertEquals(24, UpdateRollout.DEFAULT.delayHours());
    }

    @Test
    public void pilotInstallsAtOnceAndGeneralAfterTheDelay() {
        assertEquals(ISSUED, new UpdateRollout(UpdateRollout.Ring.PILOT, 24).eligibleAtSeconds(ISSUED));
        assertEquals(ISSUED + 24 * 3_600L, UpdateRollout.DEFAULT.eligibleAtSeconds(ISSUED));
        assertEquals(ISSUED, new UpdateRollout(UpdateRollout.Ring.GENERAL, 0).eligibleAtSeconds(ISSUED));
    }

    @Test
    public void aRefreshedEnvelopeNeverRestartsTheDelayButANewVersionDoes() {
        // First sighting of version 23.
        long first = UpdateRollout.publishedAt(-1L, 0L, 23L, ISSUED);
        assertEquals(ISSUED, first);
        // The same version re-signed a week later keeps the earliest issuedAt.
        assertEquals(ISSUED, UpdateRollout.publishedAt(23L, first, 23L, ISSUED + 7 * 86_400L));
        // A new version starts its own clock.
        assertEquals(ISSUED + 100, UpdateRollout.publishedAt(23L, first, 24L, ISSUED + 100));
    }

    @Test
    public void ringsAndDelaysAreClosed() {
        assertEquals(UpdateRollout.Ring.PILOT, UpdateRollout.Ring.fromWire("pilot"));
        assertThrows(IllegalArgumentException.class, () -> UpdateRollout.Ring.fromWire("beta"));
        assertThrows(IllegalArgumentException.class, () -> new UpdateRollout(UpdateRollout.Ring.GENERAL, -1));
        assertThrows(IllegalArgumentException.class,
                () -> new UpdateRollout(UpdateRollout.Ring.GENERAL, UpdateRollout.MAX_DELAY_HOURS + 1));
    }
}
