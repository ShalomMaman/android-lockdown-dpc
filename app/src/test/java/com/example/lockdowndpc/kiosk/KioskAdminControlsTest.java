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
import com.example.lockdowndpc.policy.ManagementMode;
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
    public void theOfflineWifiButtonIsOfferedOnlyToARemoteKioskWithNoWorkingNetwork() {
        ManagementMode remote = ManagementMode.REMOTE;
        assertTrue(KioskAdminControls.offlineWifiOffered(true, remote, true, true, false));
        // An enrolling device has committed to remote management and has no PIN either.
        assertTrue(KioskAdminControls.offlineWifiOffered(true, ManagementMode.ENROLLING, true, true, false));
        // The network works: the status is read-only again.
        assertFalse(KioskAdminControls.offlineWifiOffered(true, remote, true, true, true));
        // No kiosk holds the device: the ordinary settings are reachable.
        assertFalse(KioskAdminControls.offlineWifiOffered(true, remote, true, false, false));
        // kiosk.adminControls: false turns it off with the icon.
        assertFalse(KioskAdminControls.offlineWifiOffered(false, remote, true, true, false));
        // A local-PIN device keeps its PIN gate.
        assertFalse(KioskAdminControls.offlineWifiOffered(true, ManagementMode.LOCAL_PIN, false, true, false));
        assertFalse(KioskAdminControls.offlineWifiOffered(true, ManagementMode.UNDECIDED, false, true, false));

        // This device is under its local PIN: never offered, whatever the network does.
        assertFalse(KioskAdminControls.offlineWifiAvailable(context, KioskConfigStore.readPresentation(context)));
    }

    @Test
    public void offlineWifiNeedsTheOfferAndIsAuditedWithoutThePassphrase() {
        AtomicReference<String> received = new AtomicReference<>();
        KioskWifi.install((ignored, network, passphrase) -> {
            received.set(network.ssid() + "/" + network.security() + "/" + passphrase);
            return new KioskWifi.Outcome(true, "added");
        });
        KioskWifi.Network school = new KioskWifi.Network("בית ספר", KioskWifi.Security.WPA2, false);

        // Not offered (a local-PIN device): refused before the seam, nothing audited.
        assertEquals(KioskAdminControls.OFFLINE_WIFI_CLOSED,
                KioskAdminControls.addWifiOffline(context, school, PASSPHRASE).code());
        assertNull(received.get());
        assertFalse(auditCodes().contains(AuditEvent.KIOSK_WIFI_ADDED.code()));
        assertFalse(auditCodes().contains(AuditEvent.KIOSK_WIFI_FAILED.code()));

        // Offered: saved through the seam with no PIN and no administrator session.
        assertTrue(KioskAdminControls.addWifiOffline(context, school, PASSPHRASE, true).added());
        assertEquals("בית ספר/WPA2/" + PASSPHRASE, received.get());
        assertFalse(AdminSession.isUnlocked());
        received.set(null);
        assertEquals("wifi-passphrase-invalid",
                KioskAdminControls.addWifiOffline(context, school, "short", true).code());
        assertNull(received.get());

        assertTrue(auditCodes().contains(AuditEvent.KIOSK_WIFI_ADDED.code()));
        assertTrue(auditCodes().contains(AuditEvent.KIOSK_WIFI_FAILED.code()));
        String audit = AuditLog.formatted(context);
        assertTrue(audit, audit.contains("בית ספר"));
        assertFalse(audit, audit.contains(PASSPHRASE));
        assertFalse(audit, audit.contains("short"));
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
