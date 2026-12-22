package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The PIN-less open Wi-Fi rules, without Android. */
public class OpenWifiTest {

    @Test
    public void offeredOnlyForOpenAccessInAContainedKioskInLockTask() {
        for (KioskPresentation.WifiAccess access : KioskPresentation.WifiAccess.values()) {
            for (boolean contained : new boolean[]{false, true}) {
                for (boolean lockTask : new boolean[]{false, true}) {
                    boolean expected = access == KioskPresentation.WifiAccess.OPEN && contained && lockTask;
                    assertEquals(access + " contained=" + contained + " lockTask=" + lockTask,
                            expected, OpenWifi.offered(access, contained, lockTask));
                }
            }
        }
        assertFalse(OpenWifi.offered(null, true, true));
    }

    @Test
    public void absentAndUnknownWireValuesAreNeverOpen() {
        assertEquals(KioskPresentation.WifiAccess.OPEN, KioskPresentation.WifiAccess.fromWire("open"));
        assertEquals(KioskPresentation.WifiAccess.APPROVED, KioskPresentation.WifiAccess.fromWire("approved"));
        for (String value : new String[]{null, "", "OPEN", "any", " open"}) {
            assertEquals(String.valueOf(value), null, KioskPresentation.WifiAccess.fromWire(value));
        }
        // The presentation reads a missing value as the default.
        assertEquals(KioskPresentation.WifiAccess.APPROVED, KioskPresentation.DEFAULT.wifiAccess());
        assertFalse(KioskPresentation.DEFAULT.openWifi());
        assertEquals(KioskPresentation.DEFAULT,
                KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.APPROVED));
        assertTrue(KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.OPEN).openWifi());
    }

    @Test
    public void theControlsKeepWifiAccess() {
        KioskPresentation open = KioskPresentation.DEFAULT.withWifiAccess(KioskPresentation.WifiAccess.OPEN);
        assertTrue(open.withControls(KioskPresentation.Controls.DEFAULT.withVolume(10)).openWifi());
    }

    @Test
    public void theCounterOutcomeHoldsNoNetworkNameOrPassword() {
        assertEquals("added:WPA2", OpenWifi.counterOutcome("added", KioskWifi.Security.WPA2));
        assertEquals("wifi-passphrase-invalid:", OpenWifi.counterOutcome("wifi-passphrase-invalid", null));
    }
}
