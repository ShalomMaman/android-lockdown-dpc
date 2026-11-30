package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * Regression for 0.6.0: with managed filtering paused (a kiosk-only school
 * tablet) the policy pass is skipped, and every kiosk change used to come back
 * unverified, so the console said the policy match had failed even though lock
 * task was in place. A kiosk change is now verified on its own readback.
 */
public class PausedKioskVerificationTest {

    @Test
    public void aMatchingKioskReadbackVerifiesThePausedChange() {
        assertTrue(PolicyReconciliationCoordinator.pausedKioskChangeVerified(
                () -> false, () -> { throw new AssertionError("nothing to release"); }, errors -> true));
    }

    @Test
    public void aMismatchedReadbackStaysUnverified() {
        assertFalse(PolicyReconciliationCoordinator.pausedKioskChangeVerified(
                () -> false, () -> true, errors -> {
                    errors.add("kiosk-readback:home-not-host");
                    return false;
                }));
    }

    @Test
    public void leavingKioskMustAlsoReleaseItsEscapeSurfaces() {
        AtomicInteger releases = new AtomicInteger();
        assertFalse(PolicyReconciliationCoordinator.pausedKioskChangeVerified(
                () -> true, () -> {
                    releases.incrementAndGet();
                    return false;
                }, errors -> true));
        assertTrue(PolicyReconciliationCoordinator.pausedKioskChangeVerified(
                () -> true, () -> {
                    releases.incrementAndGet();
                    return true;
                }, errors -> true));
        assertEquals(2, releases.get());
    }

    @Test
    public void theKioskReasonIsTheOneKioskTransitionsUse() {
        assertEquals("kiosk-state-change", com.example.lockdowndpc.kiosk.KioskController.RECONCILE_REASON);
    }
}
