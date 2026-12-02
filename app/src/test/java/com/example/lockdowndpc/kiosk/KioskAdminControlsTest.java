package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;

import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AdminPinStore;
import com.example.lockdowndpc.security.AdminSession;
import com.example.lockdowndpc.security.PinLockoutPolicy;
import com.example.lockdowndpc.security.ShellPinProviderCallTest;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The kiosk administrator sheet's gate and writes, through the real PIN store,
 * kiosk store, controller and audit log: a wrong PIN changes nothing and counts
 * toward the console's lockout; a right one opens the ordinary session; every
 * change is stored as a kiosk field and audited without secrets.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class KioskAdminControlsTest {
    private static final String PIN = "123456";
    private static final String WRONG_PIN = "000000";
    private static final String PASSPHRASE = "correct-horse-42";

    private final Provider keystore = new ShellPinProviderCallTest.TestKeyStoreProvider();
    private Context context;
    private SharedPreferences pinPrefs;

    @Before
    public void setUp() {
        Security.addProvider(keystore);
        context = RuntimeEnvironment.getApplication();
        assertTrue(Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 1));
        pinPrefs = context.getSharedPreferences("admin_security", Context.MODE_PRIVATE);
        assertTrue(ManagementModeStore.selectLocal(context));
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
        activeKiosk(KioskPresentation.Controls.DEFAULT);
    }

    @After
    public void tearDown() {
        Security.removeProvider(keystore.getName());
        AdminPinStore.clearRecoveryGrant();
        AdminSession.lock();
        KioskWifi.install(null);
    }

    private void activeKiosk(KioskPresentation.Controls controls) {
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_mode", "MULTI_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_sites", KioskSites.encodeSites(List.of(
                        new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
                        new KioskSite("קידום קריאה", "https://kidumlemida.com/"))))
                .commit());
        assertTrue(KioskConfigStore.writePresentation(context,
                KioskPresentation.DEFAULT.withControls(controls)));
    }

    private List<String> auditCodes() {
        List<String> codes = new ArrayList<>();
        for (AuditLog.CodeEntry entry : AuditLog.codes(context)) {
            codes.add(entry.code());
        }
        return codes;
    }

    @Test
    public void aWrongPinChangesNothingAndCountsTowardTheConsoleLockout() {
        KioskPresentation before = KioskConfigStore.readPresentation(context);

        assertEquals(KioskAdminControls.Gate.WRONG, KioskAdminControls.unlock(context, WRONG_PIN).gate());

        assertEquals(1, pinPrefs.getInt("pin_failures", -1));
        assertFalse(AdminSession.isUnlocked());
        assertFalse(KioskAdminControls.sessionLive(context));
        assertEquals(KioskAdminControls.Change.DENIED, KioskAdminControls.setBrightness(context, 10));
        assertEquals(KioskAdminControls.Change.DENIED, KioskAdminControls.setVolume(context, 90));
        assertEquals(before, KioskConfigStore.readPresentation(context));
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_ADMIN_CONTROLS_REFUSED.code()));
        assertFalse(auditCodes().contains(AuditEvent.KIOSK_ADMIN_CONTROLS_OPENED.code()));
        assertFalse(auditCodes().contains(AuditEvent.KIOSK_BRIGHTNESS_CHANGED.code()));
    }

    @Test
    public void repeatedWrongPinsLockTheGateLikeTheConsole() {
        for (int attempt = 1; attempt < PinLockoutPolicy.FIRST_PENALTY_FAILURE; attempt++) {
            assertEquals(KioskAdminControls.Gate.WRONG, KioskAdminControls.unlock(context, WRONG_PIN).gate());
        }
        // The failure that arms the penalty is answered with the lockout, as in the console.
        assertEquals(KioskAdminControls.Gate.LOCKED, KioskAdminControls.unlock(context, WRONG_PIN).gate());
        assertEquals(PinLockoutPolicy.FIRST_PENALTY_FAILURE, pinPrefs.getInt("pin_failures", -1));

        // The lockout is the store's own: even the right PIN is not compared now.
        KioskAdminControls.Unlock locked = KioskAdminControls.unlock(context, PIN);
        assertEquals(KioskAdminControls.Gate.LOCKED, locked.gate());
        assertTrue(locked.remainingMillis() > 0);
        assertFalse(AdminSession.isUnlocked());
        // And the console's own verification sees the same lockout.
        assertEquals(AdminPinStore.Status.LOCKED, AdminPinStore.verify(context, PIN).status());
    }

    @Test
    public void theRightPinOpensTheSessionAndChangesAreStoredAsKioskFieldsAndAudited() {
        assertEquals(KioskAdminControls.Gate.OPEN, KioskAdminControls.unlock(context, PIN).gate());
        assertTrue(KioskAdminControls.sessionLive(context));
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_ADMIN_CONTROLS_OPENED.code()));

        // Robolectric is not the device owner: stored, reported as not applied.
        assertEquals(KioskAdminControls.Change.NOT_APPLIED, KioskAdminControls.setBrightness(context, 200));
        assertEquals(KioskAdminControls.Change.NOT_APPLIED, KioskAdminControls.setVolume(context, 40));
        KioskPresentation.Controls stored = KioskConfigStore.readPresentation(context).controls();
        assertEquals(Integer.valueOf(200), stored.brightness());
        assertEquals(Integer.valueOf(40), stored.volume());
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_BRIGHTNESS_CHANGED.code()));
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_VOLUME_CHANGED.code()));

        assertEquals(KioskAdminControls.Change.NOT_APPLIED,
                KioskAdminControls.setBrightness(context, KioskPresentation.Controls.BRIGHTNESS_AUTO));
        assertEquals(Integer.valueOf(KioskPresentation.Controls.BRIGHTNESS_AUTO),
                KioskConfigStore.readPresentation(context).controls().brightness());

        // Closing the sheet ends the session; nothing more changes.
        KioskAdminControls.close();
        assertEquals(KioskAdminControls.Change.DENIED, KioskAdminControls.setVolume(context, 90));
        assertEquals(Integer.valueOf(40), KioskConfigStore.readPresentation(context).controls().volume());
    }

    @Test
    public void outOfRangeLevelsAreRefusedBeforeAnythingIsStored() {
        assertEquals(KioskAdminControls.Gate.OPEN, KioskAdminControls.unlock(context, PIN).gate());
        assertEquals(KioskAdminControls.Change.FAILED, KioskAdminControls.setBrightness(context, 256));
        assertEquals(KioskAdminControls.Change.FAILED, KioskAdminControls.setVolume(context, 101));
        assertNull(KioskConfigStore.readPresentation(context).controls().brightness());
        assertNull(KioskConfigStore.readPresentation(context).controls().volume());
    }

    @Test
    public void theIconIsOfferedOnlyWithALocalPinAndTheControlsOn() {
        assertTrue(KioskAdminControls.available(context, KioskConfigStore.readPresentation(context)));

        activeKiosk(new KioskPresentation.Controls(false, null, null));
        assertFalse(KioskAdminControls.available(context, KioskConfigStore.readPresentation(context)));
        // Unavailable: the PIN is not even compared, so no attempt is counted.
        assertEquals(KioskAdminControls.Gate.UNAVAILABLE, KioskAdminControls.unlock(context, WRONG_PIN).gate());
        assertEquals(KioskAdminControls.Gate.UNAVAILABLE, KioskAdminControls.unlock(context, PIN).gate());
        assertEquals(0, pinPrefs.getInt("pin_failures", 0));
        assertFalse(AdminSession.isUnlocked());

        activeKiosk(KioskPresentation.Controls.DEFAULT);
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_state", "OFF").commit());
        assertFalse(KioskAdminControls.available(context, KioskConfigStore.readPresentation(context)));
    }

    @Test
    public void wifiGoesThroughTheSeamAndTheAuditNeverHoldsThePassphrase() {
        AtomicReference<String> received = new AtomicReference<>();
        KioskWifi.install((ignored, network, passphrase) -> {
            received.set(network.ssid() + "/" + network.security() + "/" + passphrase);
            return new KioskWifi.Outcome(true, "added");
        });
        KioskWifi.Network school = new KioskWifi.Network("בית ספר", KioskWifi.Security.WPA2, false);

        // No session: refused before the seam is reached.
        assertEquals(KioskAdminControls.SESSION_REQUIRED,
                KioskAdminControls.addWifi(context, school, PASSPHRASE).code());
        assertNull(received.get());

        assertEquals(KioskAdminControls.Gate.OPEN, KioskAdminControls.unlock(context, PIN).gate());
        assertTrue(KioskAdminControls.addWifi(context, school, PASSPHRASE).added());
        assertEquals("בית ספר/WPA2/" + PASSPHRASE, received.get());
        // A passphrase the platform would refuse never reaches the seam.
        received.set(null);
        assertEquals("wifi-passphrase-invalid", KioskAdminControls.addWifi(context, school, "short").code());
        assertNull(received.get());

        assertTrue(auditCodes().contains(AuditEvent.KIOSK_WIFI_ADDED.code()));
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_WIFI_FAILED.code()));
        String audit = AuditLog.formatted(context);
        assertTrue(audit, audit.contains("בית ספר"));
        assertFalse(audit, audit.contains(PASSPHRASE));
        assertFalse(audit, audit.contains("short"));
        assertFalse(audit, audit.contains(PIN));
        assertFalse(audit, audit.contains(WRONG_PIN));
    }

    @Test
    public void theOfflineWifiButtonIsNeverOfferedUnderALocalPin() {
        // This device is under its local PIN, not in lock task, and has no approved
        // network saved: never offered, whatever the network does.
        assertFalse(KioskAdminControls.offlineWifiAvailable(context, KioskConfigStore.readPresentation(context)));
        assertFalse(KioskAdminControls.lockTaskActive(context));
    }

    @Test
    public void offlineWifiOnlyReconnectsAndNeedsTheOfferAtTheMomentOfUse() {
        AtomicInteger reconnects = new AtomicInteger();
        AtomicReference<String> added = new AtomicReference<>();
        KioskWifi.installReconnector((ignored, eligible) -> {
            reconnects.incrementAndGet();
            return new KioskWifi.Outcome(true, OfflineWifi.RECONNECTING);
        });
        KioskWifi.install((ignored, network, passphrase) -> {
            added.set(network.ssid());
            return new KioskWifi.Outcome(true, "added");
        });
        try {
            // Not offered now (local PIN, no lock task): nothing is asked of the
            // platform and nothing is audited.
            assertEquals(KioskAdminControls.OFFLINE_WIFI_CLOSED, KioskAdminControls.reconnectOffline(context).code());
            assertEquals(KioskAdminControls.OFFLINE_WIFI_CLOSED,
                    KioskAdminControls.reconnectOffline(context, false).code());
            assertEquals(0, reconnects.get());
            assertFalse(auditCodes().contains(AuditEvent.KIOSK_WIFI_RECONNECT.code()));

            // Offered: the reconnector runs, with no PIN and no session, and the
            // adder that writes credentials is never reached.
            assertTrue(KioskAdminControls.reconnectOffline(context, true).added());
            assertEquals(1, reconnects.get());
            assertNull(added.get());
            assertFalse(AdminSession.isUnlocked());
            assertFalse(auditCodes().contains(AuditEvent.KIOSK_WIFI_ADDED.code()));
            assertTrue(AuditLog.formatted(context).contains(OfflineWifi.RECONNECTING));
        } finally {
            KioskWifi.installReconnector(null);
        }
    }

    @Test
    public void noCredentialWritePathIsReachableWithoutThePin() throws Exception {
        AtomicReference<String> added = new AtomicReference<>();
        KioskWifi.install((ignored, network, passphrase) -> {
            added.set(network.ssid());
            return new KioskWifi.Outcome(true, "added");
        });
        KioskWifi.Network school = new KioskWifi.Network("School", KioskWifi.Security.WPA2, false);

        // The PIN-less action takes no network and no password at all.
        for (java.lang.reflect.Method method : KioskAdminControls.class.getDeclaredMethods()) {
            if (!method.isSynthetic()
                    && method.getName().toLowerCase(java.util.Locale.ROOT).contains("offline")) {
                for (Class<?> parameter : method.getParameterTypes()) {
                    assertTrue(method.toString(), parameter == Context.class || parameter == boolean.class
                            || parameter == KioskPresentation.class);
                }
            }
        }
        assertEquals(1, KioskWifi.Reconnector.class.getDeclaredMethods().length);
        assertEquals(List.of(Context.class, java.util.function.BooleanSupplier.class),
                List.of(KioskWifi.Reconnector.class.getDeclaredMethods()[0].getParameterTypes()));

        // The only save path needs the administrator session, which only the local
        // PIN opens (a remotely managed device has none).
        assertEquals(KioskAdminControls.SESSION_REQUIRED,
                KioskAdminControls.addWifi(context, school, PASSPHRASE).code());
        assertNull(added.get());
    }

    @Test
    public void repeatedOfflineAttemptsStayOutOfTheSecurityLog() {
        KioskWifi.installReconnector((ignored, eligible) -> new KioskWifi.Outcome(false, OfflineWifi.NO_APPROVED_NETWORK));
        try {
            AuditLog.append(context, AuditEvent.PIN_SET, "earlier PIN event");
            List<AuditLog.CodeEntry> before = AuditLog.codes(context);
            for (int attempt = 0; attempt < 120; attempt++) {
                KioskAdminControls.reconnectOffline(context, true);
            }
            // The security log is untouched: nothing appended, nothing evicted.
            assertEquals(before, AuditLog.codes(context));
            assertFalse(auditCodes().contains(AuditEvent.KIOSK_WIFI_RECONNECT.code()));
            String audit = AuditLog.formatted(context);
            assertTrue(audit, audit.contains("earlier PIN event"));
            assertTrue(audit, audit.contains("120"));
            assertTrue(audit, audit.contains(OfflineWifi.NO_APPROVED_NETWORK));
        } finally {
            KioskWifi.installReconnector(null);
        }
    }

    @Test
    public void eligibilityLostDuringTheActionStopsTheNextWifiStep() {
        AtomicInteger checks = new AtomicInteger();
        AtomicInteger steps = new AtomicInteger();
        KioskWifi.installReconnector((ignored, eligible) -> {
            // Step one (radio) runs while eligible; the wait flips eligibility.
            if (!eligible.getAsBoolean()) {
                return new KioskWifi.Outcome(false, KioskAdminControls.OFFLINE_WIFI_CLOSED);
            }
            steps.incrementAndGet();
            if (!eligible.getAsBoolean()) {
                return new KioskWifi.Outcome(false, KioskAdminControls.OFFLINE_WIFI_CLOSED);
            }
            steps.incrementAndGet();
            return new KioskWifi.Outcome(true, OfflineWifi.RECONNECTING);
        });
        try {
            // Eligible for the entry check and the first step only.
            KioskWifi.Outcome outcome = KioskAdminControls.reconnectWhileEligible(context,
                    () -> checks.incrementAndGet() <= 2);
            assertEquals(KioskAdminControls.OFFLINE_WIFI_CLOSED, outcome.code());
            assertFalse(outcome.added());
            assertEquals(1, steps.get());
        } finally {
            KioskWifi.installReconnector(null);
        }
    }

    @Test
    public void theFullOfflineActionRechecksEligibilityAndFailsClosed() {
        AtomicInteger reconnects = new AtomicInteger();
        KioskWifi.installReconnector((ignored, eligible) -> {
            reconnects.incrementAndGet();
            return new KioskWifi.Outcome(true, OfflineWifi.RECONNECTING);
        });
        try {
            // Not in lock task, not remote, connectivity not known to be offline:
            // re-checked under the store lock, so the reconnector never runs.
            assertEquals(KioskAdminControls.OFFLINE_WIFI_CLOSED, KioskAdminControls.reconnectOffline(context).code());
            assertEquals(0, reconnects.get());
        } finally {
            KioskWifi.installReconnector(null);
        }
    }

    @Test
    public void wifiInputIsValidatedWithoutEchoingIt() {
        KioskWifi.Network open = new KioskWifi.Network("Library", KioskWifi.Security.OPEN, false);
        assertNull(KioskWifi.problem(open, ""));
        assertEquals("wifi-passphrase-unexpected", KioskWifi.problem(open, "x"));
        KioskWifi.Network wpa = new KioskWifi.Network("Library", KioskWifi.Security.WPA2, false);
        assertNull(KioskWifi.problem(wpa, "12345678"));
        assertNull(KioskWifi.problem(wpa, "a".repeat(63)));
        assertNull(KioskWifi.problem(wpa, "0123456789abcdef".repeat(4)));
        assertEquals("wifi-passphrase-invalid", KioskWifi.problem(wpa, "1234567"));
        assertEquals("wifi-passphrase-invalid", KioskWifi.problem(wpa, "z".repeat(64)));
        assertEquals("wifi-passphrase-invalid", KioskWifi.problem(wpa, "סיסמהארוכה"));
        assertEquals(KioskWifi.SSID_INVALID,
                KioskWifi.problem(new KioskWifi.Network("", KioskWifi.Security.OPEN, false), ""));
        assertEquals(KioskWifi.SSID_INVALID,
                KioskWifi.problem(new KioskWifi.Network("א".repeat(17), KioskWifi.Security.OPEN, false), ""));
        assertEquals(KioskWifi.Security.WPA2, KioskWifi.securityOf("[WPA2-PSK-CCMP][ESS]"));
        assertEquals(KioskWifi.Security.WPA2, KioskWifi.securityOf("[WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS]"));
        assertEquals(KioskWifi.Security.WPA3, KioskWifi.securityOf("[RSN-SAE-CCMP][ESS]"));
        assertEquals(KioskWifi.Security.OPEN, KioskWifi.securityOf("[ESS]"));
        assertNull(KioskWifi.securityOf("[WPA2-EAP-CCMP][ESS]"));
        assertNull(KioskWifi.securityOf("[WEP][ESS]"));
    }

    @Test
    public void theDefaultAdderSavesThroughTheWifiStoreGatewayAsTheDeviceOwner() {
        assertEquals(com.example.lockdowndpc.wifi.WifiNetworkSpec.Security.NONE,
                KioskWifi.specSecurity(KioskWifi.Security.OPEN));
        assertEquals(com.example.lockdowndpc.wifi.WifiNetworkSpec.Security.WPA,
                KioskWifi.specSecurity(KioskWifi.Security.WPA2));
        assertEquals(com.example.lockdowndpc.wifi.WifiNetworkSpec.Security.SAE,
                KioskWifi.specSecurity(KioskWifi.Security.WPA3));
        // Robolectric is not the device owner: refused before anything is saved or recorded.
        assertEquals(KioskAdminControls.Gate.OPEN, KioskAdminControls.unlock(context, PIN).gate());
        assertEquals("not-device-owner", KioskAdminControls.addWifi(context,
                new KioskWifi.Network("School", KioskWifi.Security.WPA2, false), PASSPHRASE).code());
        assertTrue(com.example.lockdowndpc.wifi.WifiNetworkStore.read(context).isEmpty());
    }

    @Test
    public void volumePercentMapsOntoTheStreamRange() {
        assertEquals(0, KioskDeviceControls.volumeIndex(0, 15, 0));
        assertEquals(15, KioskDeviceControls.volumeIndex(0, 15, 100));
        assertEquals(8, KioskDeviceControls.volumeIndex(0, 15, 50));
        assertEquals(1, KioskDeviceControls.volumeIndex(1, 25, 0));
        assertEquals(25, KioskDeviceControls.volumeIndex(1, 25, 150));
    }
}
