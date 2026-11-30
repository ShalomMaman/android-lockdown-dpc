package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.maintenance.MaintenanceCapability;
import com.example.lockdowndpc.maintenance.MaintenancePlan;
import com.example.lockdowndpc.maintenance.MaintenanceWindow;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

public class StudentKioskHardeningTest {

    private static Map<SystemPolicyControl, Boolean> everythingOff() {
        Map<SystemPolicyControl, Boolean> choices = new LinkedHashMap<>();
        for (SystemPolicyControl control : SystemPolicyControl.values()) {
            choices.put(control, false);
        }
        return choices;
    }

    @Test
    public void containedKioskForcesFactoryResetAndSafeBootOn() {
        Map<SystemPolicyControl, Boolean> raised = StudentKioskHardening.choicesFor(everythingOff(), true);
        assertTrue(raised.get(SystemPolicyControl.FACTORY_RESET));
        assertTrue(raised.get(SystemPolicyControl.SAFE_BOOT));
        // Nothing else is touched.
        assertFalse(raised.get(SystemPolicyControl.USB_FILE_TRANSFER));
        assertFalse(raised.get(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
    }

    @Test
    public void noKioskMeansNoFloor() {
        Map<SystemPolicyControl, Boolean> base = everythingOff();
        assertSame(base, StudentKioskHardening.choicesFor(base, false));
        assertFalse(StudentKioskHardening.locksControl(SystemPolicyControl.FACTORY_RESET, false));
    }

    /**
     * Blocker 7: ADB stays reachable until the signed self-update drill has passed
     * on the tablet's firmware family. Flipping this needs the drill evidence in
     * docs/hardware-validation.md and a reviewed change to this assertion.
     */
    @Test
    public void adbLockStaysOffUntilTheSelfUpdateDrillIsRecorded() {
        assertFalse(StudentKioskHardening.ADB_LOCK_AFTER_DRILL);
        assertEquals(EnumSet.of(SystemPolicyControl.FACTORY_RESET, SystemPolicyControl.SAFE_BOOT),
                StudentKioskHardening.requiredControls());
    }

    @Test
    public void withTheDrillFlagTheKioskAlsoLocksDebugging() {
        Map<SystemPolicyControl, Boolean> raised = StudentKioskHardening.choicesFor(everythingOff(), true, true);
        assertTrue(raised.get(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
        assertTrue(StudentKioskHardening.requiredControls(true)
                .contains(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
    }

    /** Even when the kiosk locks ADB, the PIN-gated maintenance window can still reopen it. */
    @Test
    public void maintenanceWindowRemainsTheWayToReopenDebugging() {
        Map<SystemPolicyControl, Boolean> base = StudentKioskHardening.choicesFor(everythingOff(), true, true);
        MaintenanceWindow window = new MaintenanceWindow(
                EnumSet.of(MaintenanceCapability.ADB_DEBUGGING),
                30 * 60_000L, 1_700_000_000_000L, 60_000L, 1_700_000_000_000L, 60_000L);
        MaintenancePlan plan = MaintenancePlan.forWindow(SystemPolicyProfile.PILOT, base, window);
        assertFalse(plan.effectiveChoices().get(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
        assertTrue(plan.relaxed().contains(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
        assertTrue(plan.effectiveChoices().get(SystemPolicyControl.FACTORY_RESET));
    }

    /** No maintenance capability may ever open the kiosk's reset and boot floor. */
    @Test
    public void noMaintenanceCapabilityRelaxesResetOrSafeBoot() {
        Set<SystemPolicyControl> floor = StudentKioskHardening.requiredControls(false);
        for (MaintenanceCapability capability : MaintenanceCapability.values()) {
            for (SystemPolicyControl relaxed : capability.relaxes()) {
                assertFalse(capability + " relaxes " + relaxed, floor.contains(relaxed));
            }
        }
    }
}
