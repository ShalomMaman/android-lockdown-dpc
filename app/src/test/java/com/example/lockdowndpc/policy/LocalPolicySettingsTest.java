package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The console settings in the local policy document: protection, home filter,
 * system controls (the Wi-Fi lock among them), pins, update window, FRP, schedule,
 * exemptions and language. Each validates before anything is written, an unchanged
 * section is dropped, and the applier runs them in a fixed order.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LocalPolicySettingsTest {
    private final Context context = RuntimeEnvironment.getApplication();

    private LocalPolicyDocument.Checked check(String json) {
        return LocalPolicyDocument.check(context, json.getBytes(StandardCharsets.UTF_8));
    }

    private static String doc(String body) {
        return "{\"schemaVersion\":1," + body + "}";
    }

    @Test
    public void theExportedDocumentReappliesAsUnchanged() {
        String exported = LocalPolicyDocument.export(context);
        for (String field : List.of("\"protection\"", "\"systemUpdateWindow\"", "\"schedule\"", "\"locale\"",
                "\"builtInExemptions\"")) {
            assertTrue(field + " in " + exported, exported.contains(field));
        }
        LocalPolicyDocument.Checked checked = check(exported);
        assertTrue(checked.errors.toString(), checked.getValid());
        assertTrue(checked.plan.settings.isEmpty());
    }

    @Test
    public void theWifiLockAndOtherRestrictionsAreOneSection() {
        LocalPolicyDocument.Checked checked = check(doc(
                "\"systemControls\":{\"wifi_configuration\":true,\"usb_file_transfer\":false}"));
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(Map.of(SystemPolicyControl.WIFI_CONFIGURATION, true,
                SystemPolicyControl.USB_FILE_TRANSFER, false), checked.plan.settings.controls);
        // The closed schema refuses a control it does not know.
        assertEquals(List.of("doc-field-unknown:/systemControls/wifi"),
                check(doc("\"systemControls\":{\"wifi\":true}")).errors);
    }

    @Test
    public void anExplicitChoiceAlreadyStoredIsUnchanged() {
        assertTrue(SystemPolicyStore.setRequested(context, SystemPolicyControl.WIFI_CONFIGURATION, true));
        LocalPolicyDocument.Checked checked = check(doc("\"systemControls\":{\"wifi_configuration\":true}"));
        assertTrue(checked.plan.settings.controls.isEmpty());
        assertTrue(LocalPolicyDocument.export(context).contains("\"wifi_configuration\":true"));
    }

    @Test
    public void theUpdateWindowFrpAndScheduleValidateWithTheConsoleRules() {
        LocalPolicyDocument.Checked checked = check(doc("\"systemUpdateWindow\":\"01:00-03:30\","
                + "\"frp\":{\"accounts\":[\"222\",\"111\"]},\"schedule\":{\"enabled\":true}"));
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals("01:00-03:30", checked.plan.settings.updateWindow.text());
        assertEquals(List.of("111", "222"), checked.plan.settings.frpAccounts);
        assertEquals(Boolean.TRUE, checked.plan.settings.scheduleEnabled);

        assertFalse(check(doc("\"systemUpdateWindow\":\"25:00-03:00\"")).getValid());
        assertFalse(check(doc("\"frp\":{\"accounts\":[\"me@example.com\"]}")).getValid());
        // The default window is what the device already has: unchanged.
        assertNull(check(doc("\"systemUpdateWindow\":\"02:00-04:00\"")).plan.settings.updateWindow);
    }

    @Test
    public void protectionOnNeedsAnAppSelection() {
        LocalPolicyDocument.Checked alone = check(doc("\"protection\":\"on\""));
        assertEquals(List.of("protection:apps-required"), alone.errors);
        LocalPolicyDocument.Checked withApps = check(doc("\"protection\":\"on\","
                + "\"apps\":{\"mode\":\"BLOCK_SELECTED\",\"allowed\":[]}"));
        assertTrue(withApps.errors.toString(), withApps.getValid());
        assertEquals(Boolean.TRUE, withApps.plan.settings.protection);
    }

    @Test
    public void theHomeFilterIsEnabledFromTheFleetShape() {
        LocalPolicyDocument.Checked checked = check(doc("\"homeFilter\":{\"enabled\":true,"
                + "\"vpnPackage\":\"com.tailscale.ipn\",\"pacUrl\":\"https://filter.example/proxy.pac\","
                + "\"routing\":{\"tailnetId\":\"T1234\",\"loginUrl\":\"https://login.tailscale.com\","
                + "\"exitNodeId\":\"node1\",\"organizationName\":\"School\"}}"));
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(LocalPolicySettings.HomeFilterOp.ENABLE, checked.plan.settings.homeFilter.op);
        // Off while none is configured is unchanged.
        assertNull(check(doc("\"homeFilter\":{\"enabled\":false}")).plan.settings.homeFilter);
        // A blocked browser can never become the VPN, as in the console.
        assertEquals(List.of("homeFilter:vpn-built-in-blocked"), check(doc("\"homeFilter\":{\"enabled\":true,"
                + "\"vpnPackage\":\"com.android.chrome\",\"pacUrl\":\"https://filter.example/proxy.pac\","
                + "\"routing\":{\"tailnetId\":\"T1234\",\"loginUrl\":\"https://login.tailscale.com\","
                + "\"exitNodeId\":\"node1\",\"organizationName\":\"School\"}}")).errors);
    }

    @Test
    public void eachHalfOfTheFilterSwitchWorksInItsOwnDocument() {
        HomeFilterPolicy.Config full = new HomeFilterPolicy.Config("", "https://filter.example/home.pac");
        HomeFilterStore.write(context, new HomeFilterPolicy.Settings(full, true, null, false));
        String familyOn = "\"filter\":{\"familyDns\":{\"enabled\":true}}";
        String homeOff = "\"homeFilter\":{\"enabled\":false}";
        assertEquals(List.of("filter:familyDns:home-filter-enabled"), check(doc(familyOn)).errors);

        Recorder device = new Recorder() {
            @Override public String saveHomeFilter(LocalPolicySettings.HomeFilterPlan plan, AdminAuthority a) {
                assertEquals(LocalPolicySettings.HomeFilterOp.DISABLE, plan.op);
                HomeFilterStore.write(context, HomeFilterPolicy.Settings.OFF);
                return null;
            }

            @Override public String saveFilter(LocalPolicyDocument.FilterPlan filter, AdminAuthority a) {
                assertTrue(FamilyFilterStore.write(context, filter.familyDns));
                return null;
            }
        };
        LocalPolicyDocument.Checked disableHome = check(doc(homeOff));
        assertTrue(disableHome.errors.toString(), disableHome.getValid());
        LocalPolicyApplier.Outcome disabled = LocalPolicyApplier.apply(disableHome.plan, null, device);
        assertTrue(disabled.code(), disabled.ok());
        assertEquals(List.of("homeFilter:disable"), disabled.steps());
        assertFalse(HomeFilterController.isEnabled(context));
        assertFalse(FamilyFilterStore.isEnabled(context));

        assertTrue(check(doc(homeOff + "," + familyOn)).getValid());
        LocalPolicyDocument.Checked enableFamily = check(doc(familyOn));
        assertTrue(enableFamily.errors.toString(), enableFamily.getValid());
        LocalPolicyApplier.Outcome enabled = LocalPolicyApplier.apply(enableFamily.plan, null, device);
        assertTrue(enabled.code(), enabled.ok());
        assertEquals(List.of("filter:saved"), enabled.steps());
        assertTrue(FamilyFilterStore.isEnabled(context));
        assertFalse(HomeFilterController.isEnabled(context));
    }

    @Test
    public void unconfirmedQrAccountsAreConfirmedOnlyByAnExplicitTrue() {
        // What a QR code leaves behind: accounts waiting for confirmation.
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111"), false));
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"frp\":{\"accounts\":[\"111\"],\"confirmed\":false}"));
        // get-policy -> apply-policy changes nothing, so it never confirms them silently.
        assertNull(check(exported).plan.settings.frpAccounts);
        assertNull(check(doc("\"frp\":{\"accounts\":[\"111\"]}")).plan.settings.frpAccounts);
        assertEquals(List.of("111"),
                check(doc("\"frp\":{\"accounts\":[\"111\"],\"confirmed\":true}")).plan.settings.frpAccounts);
        // New accounts are stored confirmed; "false" cannot describe them.
        assertEquals(List.of("frp:new-accounts-need-confirmation"),
                check(doc("\"frp\":{\"accounts\":[\"222\"],\"confirmed\":false}")).errors);
    }

    @Test
    public void exemptionsChangeOnlyWhileProtectionStaysOn() {
        assertEquals(List.of("builtInExemptions:needs-protection-on"),
                check(doc("\"builtInExemptions\":{\"chrome\":true}")).errors);
    }

    @Test
    public void aHomeFilterNeedsItsRouting() {
        assertEquals(List.of("homeFilter:routing-required"), check(doc("\"homeFilter\":{\"enabled\":true,"
                + "\"vpnPackage\":\"com.tailscale.ipn\",\"pacUrl\":\"https://filter.example/proxy.pac\"}")).errors);
    }

    @Test
    public void aWriteThatThrowsIsARefusalWithTheEarlierStepsKept() {
        Recorder device = new Recorder() {
            @Override public String saveFrpAccounts(List<String> accounts, AdminAuthority a) {
                throw new IllegalStateException("boom");
            }
        };
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(new LocalPolicyDocument.Plan(null, null, null,
                null, new LocalPolicySettings.Plan(null, null, Map.of(), Map.of(),
                        SystemUpdateWindow.parse("01:00-03:00"), List.of("111"), null, null, null)), null, device);
        assertFalse(outcome.ok());
        assertEquals("frp:failed:IllegalStateException", outcome.code());
        assertEquals(List.of("systemUpdateWindow:saved"), outcome.steps());
    }

    /** An owned-elsewhere network is a warning: the step counts and the code is reported. */
    @Test
    public void anOwnedElsewhereNetworkIsAWarningInTheApplyResult() {
        String json = doc("\"locale\":\"en\",\"wifi\":{\"networks\":["
                + "{\"ssid\":\"School\",\"security\":\"WPA\",\"password\":\"correct-horse\"}]}");
        Recorder device = new Recorder();
        device.wifiCodes = List.of("wifi:owned-elsewhere");
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(check(json).plan, null, device);
        assertTrue(outcome.code(), outcome.ok());
        assertEquals(List.of("locale:saved", "wifi:networks"), outcome.steps());
        assertEquals(List.of("wifi:owned-elsewhere"), outcome.errors());
    }

    /** A failed save is the refusal, and the warning of the same pass is still reported next to it. */
    @Test
    public void aWifiSaveFailureNeverMasksTheOwnedElsewhereWarning() {
        String json = doc("\"locale\":\"en\",\"wifi\":{\"networks\":["
                + "{\"ssid\":\"School\",\"security\":\"WPA\",\"password\":\"correct-horse\"},"
                + "{\"ssid\":\"Lab\",\"security\":\"WPA\",\"password\":\"lab-pass-12\"}]}");
        Recorder device = new Recorder();
        device.wifiCodes = List.of("wifi:save-failed", "wifi:owned-elsewhere");
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(check(json).plan, null, device);
        assertFalse(outcome.ok());
        assertEquals("wifi:save-failed", outcome.code());
        assertTrue(outcome.errors().toString(), outcome.errors().contains("wifi:owned-elsewhere"));
    }

    /** A setup package the last pass kept visible for a network is reported, never a failure. */
    @Test
    public void theKeptSetupPackageWarningIsInTheApplyResult() {
        Recorder device = new Recorder();
        device.passWarnings = List.of("apps:kept-network-owner");
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(check(doc("\"locale\":\"en\"")).plan, null, device);
        assertTrue(outcome.code(), outcome.ok());
        assertEquals(List.of("apps:kept-network-owner"), outcome.errors());

        // Reported next to a refusal too, and only once.
        Recorder refusing = new Recorder();
        refusing.passWarnings = List.of("apps:kept-network-owner");
        refusing.wifiCodes = List.of("wifi:save-failed", "wifi:owned-elsewhere");
        LocalPolicyApplier.Outcome refused = LocalPolicyApplier.apply(check(doc("\"wifi\":{\"networks\":["
                + "{\"ssid\":\"School\",\"security\":\"WPA\",\"password\":\"correct-horse\"}]}")).plan,
                null, refusing);
        assertFalse(refused.ok());
        assertEquals("wifi:save-failed", refused.code());
        assertEquals(List.of("wifi:owned-elsewhere", "apps:kept-network-owner"), refused.errors());
    }

    @Test
    public void wifiNetworksAreWriteOnlyAndAppliedLastThenWiped() {
        LocalPolicyDocument.Checked checked = check(doc("\"locale\":\"en\",\"wifi\":{\"networks\":["
                + "{\"ssid\":\"School\",\"security\":\"WPA\",\"password\":\"correct-horse\"},"
                + "{\"ssid\":\"Guest\",\"security\":\"NONE\"}]}"));
        assertTrue(checked.errors.toString(), checked.getValid());
        com.example.lockdowndpc.wifi.WifiPolicyPlan wifi = checked.plan.settings.wifi;
        assertEquals(2, wifi.save.size());
        Recorder device = new Recorder();
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(checked.plan, null, device);
        assertTrue(outcome.code(), outcome.ok());
        assertEquals(List.of("locale:saved", "wifi:networks"), outcome.steps());
        assertEquals("correct-horse", new String(device.wifiSecretSeen));
        // The applier wipes the plan's passphrase once the call returns.
        assertEquals(new String(new char[13]), new String(wifi.save.get(0).secret()));
        assertFalse(outcome.toString().contains("correct-horse"));
    }

    @Test
    public void aNewProtectedNetworkWithoutItsPasswordIsRefusedByPosition() {
        assertEquals(List.of("wifi:networks:password-required:0"), check(doc(
                "\"wifi\":{\"networks\":[{\"ssid\":\"School\",\"security\":\"WPA\"}]}")).errors);
        // The schema refuses WEP and EAP before the console rules run.
        assertEquals(List.of("doc-field-invalid:/wifi/networks/0/security"), check(doc(
                "\"wifi\":{\"networks\":[{\"ssid\":\"School\",\"security\":\"WEP\"}]}")).errors);
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"wifi\":{\"networks\":[]}"));
        assertFalse(exported.contains("password"));
    }

    @Test
    public void exemptionsAndLanguageAreChecked() {
        // Protection on, as the console requires for an exemption edit.
        assertTrue(AllowedAppsStore.projectSelection(context, AllowedAppsStore.ProtectionMode.BLOCK_SELECTED, Set.of()));
        assertTrue(AllowedAppsStore.isProtectionEnabled(context));
        LocalPolicyDocument.Checked checked = check(doc("\"builtInExemptions\":{\"chrome\":true}"));
        assertTrue(checked.errors.toString(), checked.getValid());
        assertTrue(checked.plan.settings.exemptions.chrome());
        assertEquals("he", check(doc("\"locale\":\"he\"")).plan.settings.locale);
        // Only a social app may be pinned as an exemption.
        assertEquals(List.of("builtInExemptions:invalid"), check(doc("\"builtInExemptions\":{\"chrome\":false,"
                + "\"social\":[{\"package\":\"org.example.notsocial\",\"signerSha256\":\"" + "a".repeat(64)
                + "\"}]}")).errors);
    }

    @Test
    public void theApplierPausesFirstAndTurnsProtectionOnLast() {
        Recorder device = new Recorder();
        LocalPolicySettings.Plan settings = new LocalPolicySettings.Plan(true, null,
                Map.of(SystemPolicyControl.WIFI_CONFIGURATION, true), Map.of(),
                SystemUpdateWindow.parse("01:00-03:00"), List.of("111"), true, null, "he");
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(new LocalPolicyDocument.Plan(null,
                new LocalPolicyDocument.AppsPlan(AllowedAppsStore.ProtectionMode.BLOCK_SELECTED, Set.of(), null),
                null, null, settings), null, device);
        assertTrue(outcome.toString(), outcome.ok());
        assertEquals(List.of("systemControls:saved", "systemUpdateWindow:saved", "frp:saved", "schedule:saved",
                "locale:saved", "apps:saved", "protection:on"), outcome.steps());
        assertEquals(List.of("controls", "window", "frp", "schedule", "locale", "apps", "protection:true"),
                device.calls);

        Recorder pausing = new Recorder();
        LocalPolicyApplier.Outcome paused = LocalPolicyApplier.apply(new LocalPolicyDocument.Plan(null, null, null,
                null, new LocalPolicySettings.Plan(false, null, Map.of(), Map.of(), null, List.of("1"), null, null,
                null)), null, pausing);
        assertEquals(List.of("protection:false", "frp"), pausing.calls);
        assertEquals(List.of("protection:paused", "frp:saved"), paused.steps());
    }

    @Test
    public void aRefusedSettingStopsEverythingAfterIt() {
        Recorder device = new Recorder();
        device.refuse = "window";
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(new LocalPolicyDocument.Plan(null,
                new LocalPolicyDocument.AppsPlan(AllowedAppsStore.ProtectionMode.BLOCK_SELECTED, Set.of(), null),
                null, null, new LocalPolicySettings.Plan(true, null, Map.of(), Map.of(),
                        SystemUpdateWindow.parse("01:00-03:00"), List.of("111"), null, null, null)), null, device);
        assertFalse(outcome.ok());
        assertEquals("systemUpdateWindow:refused", outcome.code());
        assertEquals(List.of("window"), device.calls);
    }

    /** A device that records the order of writes; every pass verifies. */
    private static class Recorder implements LocalPolicyApplier.Device {
        final List<String> calls = new ArrayList<>();
        String refuse;

        private String call(String name, String error) {
            calls.add(name);
            return name.equals(refuse) ? error : null;
        }

        @Override public String setProtection(boolean on, AdminAuthority authority) {
            return call("protection:" + on, "protection:refused");
        }

        @Override public String saveControls(Map<SystemPolicyControl, Boolean> c, AdminAuthority a) {
            return call("controls", "systemControls:refused");
        }

        @Override public String saveUpdateWindow(SystemUpdateWindow.Window w, AdminAuthority a) {
            return call("window", "systemUpdateWindow:refused");
        }

        @Override public String saveFrpAccounts(List<String> accounts, AdminAuthority a) {
            return call("frp", "frp:refused");
        }

        @Override public String saveSchedule(boolean enabled, AdminAuthority a) {
            return call("schedule", "schedule:refused");
        }

        @Override public String saveLocale(String locale, AdminAuthority a) {
            return call("locale", "locale:refused");
        }

        @Override public String saveApps(LocalPolicyDocument.AppsPlan apps, AdminAuthority a) {
            return call("apps", "apps:refused");
        }

        char[] wifiSecretSeen;

        /** Every code the Wi-Fi pass returns when it is not refused (null: only {@link #saveWifi}'s). */
        List<String> wifiCodes;

        /** What {@link LocalPolicyApplier.Device#passWarnings} reports. */
        List<String> passWarnings = List.of();

        @Override public List<String> passWarnings() {
            return passWarnings;
        }

        @Override public String saveWifi(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi, AdminAuthority a) {
            wifiSecretSeen = wifi.save.isEmpty() ? null : wifi.save.get(0).secret().clone();
            return call("wifi", "wifi:refused");
        }

        @Override public List<String> saveWifiCodes(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi,
                                                    AdminAuthority a) {
            String refused = saveWifi(wifi, a);
            if (refused != null || wifiCodes == null) {
                return refused == null ? List.of() : List.of(refused);
            }
            return wifiCodes;
        }

        @Override public boolean reconcileApps(Consumer<Boolean> done) {
            done.accept(true);
            return true;
        }

        @Override public com.example.lockdowndpc.kiosk.KioskConfigStore.Settings readKiosk() {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskPresentation readPresentation() {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result configure(
                com.example.lockdowndpc.kiosk.KioskConfig config,
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, boolean keepLocked,
                AdminAuthority authority, Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result present(
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, AdminAuthority authority,
                Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result clear(AdminAuthority a,
                                                                                    Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result enter(AdminAuthority a,
                                                                                    Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result exit(AdminAuthority a,
                                                                                   Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }
    }
}
