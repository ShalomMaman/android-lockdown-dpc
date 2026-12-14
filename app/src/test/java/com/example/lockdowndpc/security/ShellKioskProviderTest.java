package com.example.lockdowndpc.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.kiosk.KioskApp;
import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskConfigValidator;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskNavigation;
import com.example.lockdowndpc.kiosk.KioskPresentation;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskStateMachine;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskAction;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AllowedAppsStore;
import com.example.lockdowndpc.policy.LocalPolicyApplier;
import com.example.lockdowndpc.policy.LocalPolicyDocument;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/** The shell bridge's rules, against a fake device that issues the real authority. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class ShellKioskProviderTest {
    private static final String PIN = "123456";
    private static final String MAAKAV = "מעקב למידה";
    private static final String KIDUM = "קידום קריאה";
    private static final String SUPABASE = "https://kvofzfquirmrvuvmyceu.supabase.co";

    private final Provider keystore = new ShellPinProviderCallTest.TestKeyStoreProvider();

    /** A configured PIN is what puts the device in local PIN management, which the authority requires. */
    @Before
    public void localPinManagement() {
        Security.addProvider(keystore);
        Context context = RuntimeEnvironment.getApplication();
        assertTrue(android.provider.Settings.Global.putInt(
                context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, 1));
        assertTrue(AdminPinStore.setInitialPin(context, PIN));
    }

    @After
    public void resetProcess() {
        Security.removeProvider(keystore.getName());
        AdminPinStore.clearRecoveryGrant();
        AdminSession.lock();
    }

    @Test
    public void withoutAPlainPinMatchNoAuthorityIsIssued() {
        Context context = RuntimeEnvironment.getApplication();
        assertTrue(AdminAuthority.ShellPin.fromVerifiedPin(context,
                new AdminPinStore.Verification(AdminPinStore.Status.SUCCESS, 0L, null)) != null);
        assertNull(AdminAuthority.ShellPin.fromVerifiedPin(context,
                new AdminPinStore.Verification(AdminPinStore.Status.INVALID, 0L, null)));
    }

    @Test
    public void onlyTheShellUidIsServed() {
        FakeBackend backend = new FakeBackend();
        for (int uid : new int[]{0, 1000, 10_035, 1999, 2001, 102_000, -1}) {
            for (String method : new String[]{"status", "set-multi-site", "lock", "unlock",
                    "get-policy", "validate-policy", "apply-policy", "x", null}) {
                assertError("refused-caller", ShellKioskProvider.handleCall(uid, method, schoolSites(), backend));
            }
        }
        assertEquals(0, backend.charges);
        assertEquals(0, backend.verifications);
        assertNull(backend.configured);
    }

    @Test
    public void statusNeedsNoPinAndNeverEchoesOne() {
        FakeBackend backend = new FakeBackend();
        backend.settings = new KioskConfigStore.Settings(KioskState.ACTIVE, schoolConfig(), "");
        ShellKioskProvider.Result result = call("status", Map.of(), backend);

        assertEquals("ok", result.status());
        assertEquals("MULTI_SITE", result.get("mode"));
        assertEquals("ACTIVE", result.get("state"));
        assertEquals("true", result.get("locked"));
        assertEquals(MAAKAV, result.get("site1-label"));
        assertEquals(b64(MAAKAV), result.get("site1-label-b64"));
        assertEquals("https://maakav-lemida.com/", result.get("site1-url"));
        assertEquals(KIDUM, result.get("site2-label"));
        assertEquals(SUPABASE, result.get("extra-origins"));
        assertEquals("paused", result.get("protection"));
        assertEquals("ok", result.get("readback"));
        assertEquals(0, backend.charges);
        assertFalse(result.values.containsValue(PIN));
    }

    @Test
    public void everyChangeNeedsThePinAndATypoSpendsNoAttempt() {
        FakeBackend backend = new FakeBackend();
        for (String method : new String[]{"set-multi-site", "lock", "unlock"}) {
            Map<String, String> args = method.equals("set-multi-site") ? schoolSites() : new LinkedHashMap<>();
            args.remove("pin");
            assertError("pin-required", call(method, args, backend));
        }
        Map<String, String> apply = new LinkedHashMap<>();
        apply.put("policy", schoolDocument(true));
        assertError("pin-required", call("apply-policy", apply, backend));
        Map<String, String> typo = schoolSites();
        typo.put("site1-lable", "x");
        assertError("unknown-extra:site1-lable", call("set-multi-site", typo, backend));
        assertEquals(0, backend.charges);
        assertNull(backend.configured);
    }

    @Test
    public void aWrongPinIsChargedAndChangesNothing() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("pin", "000000");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertError("pin-mismatch", result);
        assertEquals(1, backend.charges);
        assertEquals(0, backend.clears);
        assertNull(backend.configured);
        assertFalse(result.values.containsValue("000000"));
    }

    @Test
    public void theSharedShellBudgetAndTheConsoleLockoutBothStopTheShell() {
        FakeBackend backend = new FakeBackend();
        backend.charge = ShellPinGuard.Charge.EXHAUSTED;
        assertError("shell-locked", call("lock", pin(), backend));
        assertEquals(0, backend.verifications);

        backend.charge = ShellPinGuard.Charge.CHARGED;
        backend.verification = new AdminPinStore.Verification(AdminPinStore.Status.LOCKED, 30_000L, null);
        ShellKioskProvider.Result locked = call("lock", pin(), backend);
        assertEquals("error", locked.status());
        assertEquals("pin-locked", locked.code());
        assertEquals(30_000L, locked.get("remainingMillis"));
        assertEquals(0, backend.enters);
    }

    @Test
    public void aRecoveryCodeIsNotThePin() {
        FakeBackend backend = new FakeBackend();
        backend.verification = new AdminPinStore.Verification(
                AdminPinStore.Status.SUCCESS, 0L, AdminPinStore.RecoveryGrant.forTest());
        assertError("pin-mismatch", call("lock", pin(), backend));
        assertEquals(0, backend.enters);
    }

    @Test
    public void noPinConfiguredRefundsTheAttempt() {
        FakeBackend backend = new FakeBackend();
        backend.verification = new AdminPinStore.Verification(AdminPinStore.Status.NOT_CONFIGURED, 0L, null);
        assertError("pin-not-configured", call("lock", pin(), backend));
        assertEquals(1, backend.refunds);
    }

    @Test
    public void hebrewLabelsReachTheControllerUnchanged() {
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result result = call("set-multi-site", schoolSites(), backend);

        assertEquals("ok", result.status());
        assertEquals("configured", result.code());
        assertEquals(schoolConfig(), backend.configured);
        assertTrue(KioskConfigValidator.validate(backend.configured, null).valid());
        assertEquals(MAAKAV, result.get("site1-label"));
        assertEquals(1, backend.clears);
        assertTrue(backend.issued != null);
        assertFalse("authority closed after the call",
                AdminAuthority.permitsKiosk(RuntimeEnvironment.getApplication(), backend.issued));
    }

    @Test
    public void base64LabelsDecodeToTheSameConfiguration() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = new LinkedHashMap<>();
        args.put("pin", PIN);
        args.put("site1-label-b64", b64(MAAKAV));
        args.put("site1-url", "https://maakav-lemida.com");
        args.put("site2-label-b64", b64(KIDUM).replace('+', '-').replace('/', '_'));
        args.put("site2-url-b64", b64("https://kidumlemida.com"));
        args.put("extra-origins-b64", b64(SUPABASE));

        assertEquals("ok", call("set-multi-site", args, backend).status());
        assertEquals(schoolConfig(), backend.configured);
    }

    @Test
    public void malformedOrConflictingBase64IsRefusedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> invalid = schoolSites();
        invalid.remove("site1-label");
        invalid.put("site1-label-b64", "not base64!");
        assertError("invalid-base64:site1-label-b64", call("set-multi-site", invalid, backend));

        Map<String, String> notUtf8 = schoolSites();
        notUtf8.remove("site1-label");
        notUtf8.put("site1-label-b64", Base64.getEncoder().encodeToString(new byte[]{(byte) 0xff, (byte) 0xfe}));
        assertError("invalid-base64:site1-label-b64", call("set-multi-site", notUtf8, backend));

        Map<String, String> both = schoolSites();
        both.put("site1-label-b64", b64(MAAKAV));
        assertError("conflicting-extras:site1-label", call("set-multi-site", both, backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void appTileExtrasAddInstalledAppTilesAfterTheSites() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("app1-package", "org.example.reader");
        args.put("app1-label-b64", b64("ספרייה"));
        args.put("app2-package", "org.example.math");

        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertEquals("ok", result.status());
        assertEquals(List.of(new KioskApp("ספרייה", "org.example.reader"), new KioskApp("", "org.example.math")),
                backend.configured.apps());
        assertEquals(schoolConfig().sites(), backend.configured.sites());
        assertEquals("org.example.reader", result.get("app1-package"));
        assertEquals(b64("ספרייה"), result.get("app1-label-b64"));
        assertEquals("org.example.math", result.get("app2-package"));
        assertNull(result.get("app2-label"));
    }

    @Test
    public void appTileSlotRulesAreCheckedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> five = schoolSites();
        for (int index = 1; index <= 5; index++) {
            five.put("app" + index + "-package", "org.example.app" + (char) ('a' + index));
        }
        assertError("apps:too-many", call("set-multi-site", five, backend));

        Map<String, String> labelOnly = schoolSites();
        labelOnly.put("app1-label", "x");
        assertError("app-missing:1", call("set-multi-site", labelOnly, backend));

        Map<String, String> gap = schoolSites();
        gap.put("app2-package", "org.example.reader");
        assertError("app-missing:1", call("set-multi-site", gap, backend));

        Map<String, String> typo = schoolSites();
        typo.put("app1-pakage", "org.example.reader");
        assertError("unknown-extra:app1-pakage", call("set-multi-site", typo, backend));

        Map<String, String> malformed = schoolSites();
        malformed.put("app1-package", "not a package");
        ShellKioskProvider.Result invalid = call("set-multi-site", malformed, backend);
        assertError("invalid-configuration", invalid);
        assertEquals("app:invalid-package-name", invalid.get("errors"));

        Map<String, String> sevenTiles = schoolSites();
        sevenTiles.put("site3-label", "c");
        sevenTiles.put("site3-url", "https://c.example.org");
        sevenTiles.put("site4-label", "d");
        sevenTiles.put("site4-url", "https://d.example.org");
        for (int index = 1; index <= 3; index++) {
            sevenTiles.put("app" + index + "-package", "org.example.app" + (char) ('a' + index));
        }
        ShellKioskProvider.Result tooMany = call("set-multi-site", sevenTiles, backend);
        assertError("invalid-configuration", tooMany);
        assertEquals("tiles:too-many", tooMany.get("errors"));

        assertEquals(0, backend.charges);
        assertNull(backend.configured);
    }

    @Test
    public void slotRulesAreCheckedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> five = schoolSites();
        five.put("site5-label", "x");
        five.put("site5-url", "https://example.com");
        assertError("sites:too-many", call("set-multi-site", five, backend));

        Map<String, String> gap = schoolSites();
        gap.put("site3-label", "x");
        gap.put("site3-url", "https://example.com");
        gap.remove("site2-label");
        gap.remove("site2-url");
        assertError("site-missing:2", call("set-multi-site", gap, backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void validationErrorsComeFromTheConsoleValidator() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> http = schoolSites();
        http.put("site2-url", "http://kidumlemida.com");
        ShellKioskProvider.Result result = call("set-multi-site", http, backend);
        assertEquals("error", result.status());
        assertEquals("invalid-configuration", result.code());
        assertTrue(String.valueOf(result.get("errors")).startsWith("site:"));

        Map<String, String> noLabel = schoolSites();
        noLabel.put("site1-label", "  ");
        assertEquals("sites:label-missing", call("set-multi-site", noLabel, backend).get("errors"));

        Map<String, String> pathOrigin = schoolSites();
        pathOrigin.put("extra-origins", SUPABASE + "/auth");
        assertEquals("origin:not-an-origin", call("set-multi-site", pathOrigin, backend).get("errors"));
        assertEquals(KioskState.OFF, backend.settings.state());
        assertEquals(0, backend.charges);
    }

    @Test
    public void extraOriginsAcceptNewlinesCommasAndSpaces() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("extra-origins", SUPABASE + ",\nhttps://accounts.example.com  https://a.example.org");
        assertEquals("ok", call("set-multi-site", args, backend).status());
        assertEquals(List.of(SUPABASE, "https://accounts.example.com", "https://a.example.org"),
                backend.configured.extraOrigins());
    }

    @Test
    public void lockEntersKioskAndStartsTheHost() {
        FakeBackend backend = new FakeBackend();
        assertEquals("ok", call("set-multi-site", schoolSites(), backend).status());
        ShellKioskProvider.Result locked = call("lock", pin(), backend);

        assertEquals("ok", locked.status());
        assertEquals("locked", locked.code());
        assertEquals("true", locked.get("verified"));
        assertEquals("ACTIVE", locked.get("state"));
        assertEquals(1, backend.hostStarts);

        ShellKioskProvider.Result again = call("lock", pin(), backend);
        assertEquals("already-locked", again.code());
        assertEquals(1, backend.enters);
    }

    @Test
    public void setMultiSiteCanLockInTheSameCallAndKeepsALockedKioskLocked() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("lock", "true");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertEquals("ok", result.status());
        assertEquals("configured-and-locked", result.code());
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals(1, backend.hostStarts);
        assertEquals("1 PIN comparison for both steps", 1, backend.verifications);

        // A locked kiosk is changed in place: it never passes through ARMED.
        Map<String, String> changed = schoolSites();
        changed.put("site1-label", "מעקב");
        ShellKioskProvider.Result again = call("set-multi-site", changed, backend);
        assertEquals("ok", again.status());
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals("kiosk:reconfigured", again.get("steps"));
        assertFalse("never unlocked", backend.states.subList(1, backend.states.size()).contains(KioskState.ARMED));

        Map<String, String> bad = schoolSites();
        bad.put("lock", "yes");
        assertError("invalid-extra:lock", call("set-multi-site", bad, backend));
    }

    @Test
    public void lockWithoutAProfileIsRefused() {
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result result = call("lock", pin(), backend);
        assertEquals("error", result.status());
        assertEquals("not-configured", result.code());
        assertEquals(0, backend.hostStarts);
    }

    @Test
    public void unlockLeavesKioskAndIsIdempotent() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = schoolSites();
        args.put("lock", "true");
        call("set-multi-site", args, backend);

        ShellKioskProvider.Result unlocked = call("unlock", pin(), backend);
        assertEquals("ok", unlocked.status());
        assertEquals("unlocked", unlocked.code());
        assertEquals("ARMED", unlocked.get("state"));
        assertEquals("false", unlocked.get("locked"));

        ShellKioskProvider.Result again = call("unlock", pin(), backend);
        assertEquals("ok", again.status());
        assertEquals("already-unlocked", again.code());
        assertEquals(1, backend.exits);
    }

    @Test
    public void anUnverifiedPolicyPassIsReportedAsAnError() {
        FakeBackend backend = new FakeBackend();
        backend.passVerified = false;
        ShellKioskProvider.Result result = call("set-multi-site", schoolSites(), backend);
        assertEquals("error", result.status());
        assertEquals("unverified", result.code());
        assertEquals("false", result.get("verified"));

        backend.passVerified = null;
        Map<String, String> changed = schoolSites();
        changed.put("site2-label", "קריאה");
        ShellKioskProvider.Result timedOut = call("set-multi-site", changed, backend);
        assertEquals("policy-pass-timeout", timedOut.code());
        assertEquals("timeout", timedOut.get("verified"));
    }

    @Test
    public void theBridgeSwitchTurnsThisProviderOffToo() {
        FakeBackend backend = new FakeBackend();
        backend.bridgeDisabled = true;
        for (String method : new String[]{"status", "set-multi-site", "lock", "unlock",
                "get-policy", "validate-policy", "apply-policy"}) {
            assertError("disabled", call(method, schoolSites(), backend));
        }
        assertError("unknown-method", call("enable", Map.of(), backend));
        assertEquals(0, backend.charges);
    }

    @Test
    public void base64DecodingIsStrict() {
        assertEquals(MAAKAV, ShellKioskProvider.decodeBase64Utf8(b64(MAAKAV)));
        assertEquals(MAAKAV, ShellKioskProvider.decodeBase64Utf8(" " + b64(MAAKAV) + "\n"));
        assertNull(ShellKioskProvider.decodeBase64Utf8("%%%"));
        assertNull(ShellKioskProvider.decodeBase64Utf8(
                Base64.getEncoder().encodeToString(new byte[]{(byte) 0xc3})));
    }

    // ------------------------------------------------------------- documents

    @Test
    public void applyPolicyConfiguresPresentsAndLocksInOneCall() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = pin();
        args.put("policy-b64", b64(schoolDocument(true)));
        ShellKioskProvider.Result result = call("apply-policy", args, backend);

        assertEquals("ok", result.status());
        assertEquals("applied", result.code());
        assertEquals("kiosk:configured,kiosk:locked", result.get("steps"));
        assertEquals(schoolConfig(), backend.configured);
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals("בית הספר", backend.presentation.title());
        assertEquals(KioskPresentation.SiteHeader.COMPACT, backend.presentation.siteHeader());
        assertEquals("#0B6E4F", backend.presentation.tile(1).color());
        assertEquals("📚", backend.presentation.tile(0).icon());
        assertEquals(Boolean.FALSE, backend.presentation.powerMenu());
        assertEquals(1, backend.hostStarts);

        // The same document again changes nothing.
        ShellKioskProvider.Result again = call("apply-policy", args, backend);
        assertEquals("unchanged", again.code());
        assertNull(again.get("steps"));
    }

    @Test
    public void openNavigationIsAppliedReportedAndKeptBySetMultiSite() {
        FakeBackend backend = new FakeBackend();
        String openSchool = schoolDocument(true).replace("\"rememberLastSite\":true,",
                "\"rememberLastSite\":true,\"navigation\":\"open\",");
        Map<String, String> args = pin();
        args.put("policy", openSchool);
        ShellKioskProvider.Result result = call("apply-policy", args, backend);

        assertEquals("ok", result.status());
        assertEquals("kiosk:configured,kiosk:locked", result.get("steps"));
        assertEquals(schoolConfig().withNavigation(KioskNavigation.OPEN), backend.configured);
        assertEquals("open", result.get("navigation"));
        assertEquals("open", call("status", Map.of(), backend).get("navigation"));
        // The same document again changes nothing.
        assertEquals("unchanged", call("apply-policy", args, backend).code());

        // The legacy set-multi-site call changes the sites and keeps the navigation.
        Map<String, String> sites = schoolSites();
        sites.put("site1-label", "מעקב");
        ShellKioskProvider.Result changed = call("set-multi-site", sites, backend);
        assertEquals("ok", changed.status());
        assertEquals(KioskNavigation.OPEN, backend.settings.config().navigation());
        assertEquals(KioskState.ACTIVE, backend.settings.state());

        // A document without it goes back to sites, in place on the locked kiosk.
        Map<String, String> closed = pin();
        closed.put("policy", schoolDocument(true));
        int before = backend.states.size();
        ShellKioskProvider.Result back = call("apply-policy", closed, backend);
        assertEquals("kiosk:reconfigured", back.get("steps"));
        assertEquals(KioskNavigation.SITES, backend.settings.config().navigation());
        assertEquals("sites", back.get("navigation"));
        assertFalse("never unlocked",
                backend.states.subList(before, backend.states.size()).contains(KioskState.ARMED));

        // Only "sites" and "open"; refused before the PIN.
        int charges = backend.charges;
        Map<String, String> bad = pin();
        bad.put("policy", openSchool.replace("\"open\"", "\"everywhere\""));
        ShellKioskProvider.Result refused = call("apply-policy", bad, backend);
        assertEquals("invalid-policy", refused.code());
        assertEquals("doc-field-invalid:/kiosk/navigation", refused.get("errors"));
        assertEquals(charges, backend.charges);
    }

    @Test
    public void statusNamesTheNavigationOfSiteKiosksOnly() {
        FakeBackend backend = new FakeBackend();
        assertNull(call("status", Map.of(), backend).get("navigation"));
        backend.setState(KioskState.ARMED, schoolConfig());
        assertEquals("sites", call("status", Map.of(), backend).get("navigation"));
        backend.setState(KioskState.ARMED, KioskConfig.singleApp("org.example.reader"));
        assertNull(call("status", Map.of(), backend).get("navigation"));
    }

    @Test
    public void applyPolicyCanUnlockAndSaveTheAppSelection() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = pin();
        args.put("policy", schoolDocument(true));
        call("apply-policy", args, backend);

        String document = "{\"schemaVersion\":1,"
                + "\"apps\":{\"mode\":\"ALLOW_SELECTED\",\"allowed\":[\"org.example.reader\"]},"
                + "\"kiosk\":" + kioskJson(false) + "}";
        Map<String, String> unlock = pin();
        unlock.put("policy", document);
        ShellKioskProvider.Result result = call("apply-policy", unlock, backend);
        assertEquals("ok", result.status());
        assertEquals("apps:saved,kiosk:unlocked", result.get("steps"));
        assertEquals(AllowedAppsStore.ProtectionMode.ALLOW_SELECTED, backend.apps.mode);
        assertEquals(Set.of("org.example.reader"), backend.apps.selection);
        assertEquals(KioskState.ARMED, backend.settings.state());
    }

    @Test
    public void anInvalidDocumentIsRefusedBeforeThePinWithAPointer() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = pin();
        args.put("policy", schoolDocument(true).replace("#0B6E4F", "green"));
        ShellKioskProvider.Result result = call("apply-policy", args, backend);
        assertEquals("invalid-policy", result.code());
        assertEquals("doc-field-invalid:/kiosk/sites/1/color", result.get("errors"));

        Map<String, String> http = pin();
        http.put("policy", schoolDocument(true).replace("https://kidumlemida.com", "http://kidumlemida.com"));
        assertEquals("invalid-policy", call("apply-policy", http, backend).code());

        Map<String, String> unknownKey = pin();
        unknownKey.put("policy", "{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"OFF\"},\"bluetooth\":{}}");
        assertEquals("doc-field-unknown:/bluetooth", call("apply-policy", unknownKey, backend).get("errors"));

        Map<String, String> iconElsewhere = pin();
        iconElsewhere.put("policy", schoolDocument(true).replace("📚", "https://evil.example/icon.png"));
        assertEquals("kiosk:presentation:icon-origin-not-allowed",
                call("apply-policy", iconElsewhere, backend).get("errors"));
        assertEquals(0, backend.charges);
        assertNull(backend.configured);
    }

    @Test
    public void validatePolicyIsADryRunWithoutAPin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = new LinkedHashMap<>();
        args.put("policy-b64", b64(schoolDocument(true)));
        assertEquals("valid", call("validate-policy", args, backend).code());
        assertNull(backend.configured);
        assertEquals(0, backend.charges);
        assertError("policy-required", call("validate-policy", new LinkedHashMap<>(), backend));
    }

    @Test
    public void theExportedDocumentValidates() {
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result exported = call("get-policy", Map.of(), backend);
        assertEquals("ok", exported.status());
        String json = (String) exported.get("policy");
        assertTrue(json, json.contains("\"schemaVersion\":1"));
        assertEquals(json, new String(Base64.getDecoder().decode((String) exported.get("policy-b64")),
                StandardCharsets.UTF_8));
        // get-policy says which Wi-Fi networks it leaves out of wifi.networks on purpose.
        assertEquals("0", exported.get(ShellKioskProvider.KEY_WIFI_OUTSIDE));
        assertTrue(((String) exported.get(ShellKioskProvider.KEY_WIFI_NOTE)).contains("added on the device"));
        Map<String, String> args = new LinkedHashMap<>();
        args.put("policy", json);
        assertEquals("valid", call("validate-policy", args, backend).code());
    }

    // ------------------------------------------- review: no escape on re-config

    /** A locked school kiosk whose second tile has an icon on its own origin. */
    private static FakeBackend lockedSchoolWithIcon() {
        FakeBackend backend = new FakeBackend();
        backend.setState(KioskState.ACTIVE, schoolConfig());
        backend.presentation = new KioskPresentation(null, null, null, null, "", false, List.of(
                KioskPresentation.Tile.NONE,
                new KioskPresentation.Tile("https://kidumlemida.com/icon.png", "#0B6E4F")));
        backend.states.clear();
        return backend;
    }

    @Test
    public void replacingASiteWhileLockedNeverUnlocksAndDropsThatTilesOldIcon() {
        FakeBackend backend = lockedSchoolWithIcon();
        Map<String, String> args = schoolSites();
        args.put("site2-label", "ספרייה");
        args.put("site2-url", "https://library.example.org");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertEquals(String.valueOf(result.values), "ok", result.status());
        assertEquals("kiosk:reconfigured", result.get("steps"));
        assertEquals(List.of(KioskState.ACTIVE), backend.states);
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        // The icon belonged to the replaced site: dropped, not carried onto the new origin.
        assertEquals(KioskPresentation.Tile.NONE, backend.presentation.tile(1));
        assertEquals(0, backend.enters);
        assertEquals(1, backend.hostStarts);
    }

    @Test
    public void anApplyThatCannotValidateIsRefusedBeforeThePinAndLeavesTheKioskLocked() {
        FakeBackend backend = lockedSchoolWithIcon();
        Map<String, String> args = pin();
        args.put("policy", schoolDocument(true).replace("📚", "https://elsewhere.example/icon.png"));
        assertEquals("invalid-policy", call("apply-policy", args, backend).code());
        assertEquals(0, backend.charges);
        assertEquals(List.of(), backend.states);
        assertEquals(KioskState.ACTIVE, backend.settings.state());
    }

    @Test
    public void aFailureAfterTheKioskWasReArmedIsFollowedByARelock() {
        FakeBackend backend = lockedSchoolWithIcon();
        // Force the old re-arming path and a failure after it, as a damaged
        // device might: the applier must still leave the kiosk locked.
        backend.failAfterConfigure = "kiosk-save-failed";
        backend.forceRearm = true;
        Map<String, String> args = schoolSites();
        args.put("site1-label", "מעקב");
        ShellKioskProvider.Result result = call("set-multi-site", args, backend);

        assertEquals("error", result.status());
        assertEquals("kiosk-save-failed", result.code());
        assertTrue(String.valueOf(result.get("steps")), String.valueOf(result.get("steps")).contains("kiosk:relocked"));
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals(1, backend.enters);
    }

    @Test
    public void everyShellMutationAndFailedPinIsAuditedWithoutThePin() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> wrong = schoolSites();
        wrong.put("pin", "000000");
        call("set-multi-site", wrong, backend);
        call("set-multi-site", schoolSites(), backend);
        call("lock", pin(), backend);
        backend.charge = ShellPinGuard.Charge.EXHAUSTED;
        call("unlock", pin(), backend);
        assertEquals(List.of(
                "set-multi-site error:pin-mismatch",
                "set-multi-site configured",
                "lock locked",
                "unlock error:shell-locked"), backend.audits);
        for (String line : backend.audits) {
            assertFalse(line.contains(PIN) || line.contains("000000"));
        }
    }

    @Test
    public void statusReportsWhatAndroidSaysAboutLockTask() {
        FakeBackend backend = new FakeBackend();
        backend.setState(KioskState.ACTIVE, schoolConfig());
        backend.lockTaskMode = "none";
        ShellKioskProvider.Result result = call("status", Map.of(), backend);
        assertEquals("none", result.get("lock-task"));
        assertEquals("kiosk-readback:lock-task-not-running", result.get("readback"));
    }

    // ------------------------------------------------- review: second round

    @Test
    public void offIsATerminalUnlockedStateEvenFromALockedKiosk() {
        FakeBackend backend = lockedSchoolWithIcon();
        Map<String, String> args = pin();
        args.put("policy", "{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"OFF\"}}");
        ShellKioskProvider.Result result = call("apply-policy", args, backend);

        assertEquals(String.valueOf(result.values), "ok", result.status());
        assertEquals("kiosk:cleared", result.get("steps"));
        assertEquals(KioskState.OFF, backend.settings.state());
        assertEquals("no re-lock of a cleared kiosk", 0, backend.enters);
    }

    @Test
    public void lockRecoversAFaultedKiosk() {
        FakeBackend backend = new FakeBackend();
        backend.setState(KioskState.FAULT, schoolConfig());
        ShellKioskProvider.Result result = call("lock", pin(), backend);

        assertEquals("ok", result.status());
        assertEquals("locked", result.code());
        assertEquals(KioskState.ACTIVE, backend.settings.state());
        assertEquals(1, backend.enters);
        assertEquals(1, backend.hostStarts);
    }

    @Test
    public void aPresentationChangeOnALockedKioskBringsTheHostForward() {
        FakeBackend backend = new FakeBackend();
        Map<String, String> args = pin();
        args.put("policy", schoolDocument(true));
        call("apply-policy", args, backend);
        int before = backend.hostStarts;

        Map<String, String> retitled = pin();
        retitled.put("policy", schoolDocument(true).replace("בית הספר", "כיתה ד"));
        ShellKioskProvider.Result result = call("apply-policy", retitled, backend);

        assertEquals("kiosk:presented", result.get("steps"));
        assertEquals("כיתה ד", backend.presentation.title());
        assertEquals(before + 1, backend.hostStarts);
        assertEquals(KioskState.ACTIVE, backend.settings.state());
    }

    // ------------------------------------------------------------------ helpers

    @Test
    public void theOneOffConsoleActionsNeedThePinAndAreAudited() {
        for (String method : new String[]{"reapply", "lock-screen", "health", "audit", "update-check"}) {
            FakeBackend backend = new FakeBackend();
            assertError("pin-required", call(method, Map.of(), backend));
            assertError("unknown-extra:x", call(method, Map.of("pin", PIN, "x", "1"), backend));
            assertEquals(method, 0, backend.charges);
        }
        FakeBackend backend = new FakeBackend();
        ShellKioskProvider.Result health = call("health", Map.of("pin", PIN), backend);
        assertEquals("ok", health.status());
        assertEquals("{\"health\":true}", health.get("health"));
        assertEquals(b64("{\"health\":true}"), health.get("health-b64"));
        ShellKioskProvider.Result reapply = call("reapply", Map.of("pin", PIN), backend);
        assertEquals("applied", reapply.code());
        assertEquals(List.of("on"), backend.protection);
        assertEquals("update-up_to_date", call("update-check", Map.of("pin", PIN), backend).code());
        assertTrue(backend.audits.toString(), backend.audits.contains("reapply applied"));
        assertFalse(health.values.containsValue(PIN));
    }

    @Test
    public void maintenanceIsCheckedBeforeThePin() {
        FakeBackend backend = new FakeBackend();
        assertError("missing-extra:open", call("maintenance", Map.of("pin", PIN, "minutes", "10"), backend));
        assertError("invalid-extra:open", call("maintenance",
                Map.of("pin", PIN, "open", "root_shell", "minutes", "10"), backend));
        assertError("invalid-extra:minutes", call("maintenance",
                Map.of("pin", PIN, "open", "wifi_settings", "minutes", "0"), backend));
        assertError("invalid-extra:minutes", call("maintenance",
                Map.of("pin", PIN, "open", "wifi_settings", "minutes", "100000"), backend));
        assertError("cancel-with-open", call("maintenance",
                Map.of("pin", PIN, "cancel", "true", "open", "wifi_settings"), backend));
        assertEquals(0, backend.charges);

        ShellKioskProvider.Result opened = call("maintenance",
                Map.of("pin", PIN, "open", "wifi_settings", "minutes", "15"), backend);
        assertEquals("opened", opened.code());
        assertEquals("wifi_settings/15/false", backend.maintenance);
        assertEquals("closed", call("maintenance", Map.of("pin", PIN, "cancel", "true"), backend).code());
        assertEquals("/0/true", backend.maintenance);
    }

    @Test
    public void everyServedMethodIsListed() {
        FakeBackend backend = new FakeBackend();
        assertError("unknown-method", call("reboot", Map.of("pin", PIN), backend));
        assertTrue(ShellKioskProvider.METHODS.containsAll(List.of("status", "get-policy", "apply-policy",
                "frp-set", "reapply", "lock-screen", "health", "audit", "update-check", "maintenance")));
    }

    @Test
    public void sessionClearReportsFailureSeparatelyFromAShellTimeout() {
        FakeBackend backend = new FakeBackend();

        assertError("session-clear-failed", call("session-clear", pin(), backend));
        backend.sessionClearResult = ShellKioskProvider.SessionClearResult.TIMED_OUT;
        assertError("session-clear-timeout", call("session-clear", pin(), backend));
        backend.sessionClearResult = ShellKioskProvider.SessionClearResult.CLEARED;
        ShellKioskProvider.Result cleared = call("session-clear", pin(), backend);
        assertEquals("ok", cleared.status());
        assertEquals("session-cleared", cleared.code());
    }

    private static ShellKioskProvider.Result call(String method, Map<String, String> args, FakeBackend backend) {
        return ShellKioskProvider.handleCall(ShellPinProvider.SHELL_UID, method, new LinkedHashMap<>(args), backend);
    }

    private static void assertError(String code, ShellKioskProvider.Result result) {
        assertEquals("error", result.status());
        assertEquals(code, result.code());
    }

    private static Map<String, String> pin() {
        Map<String, String> args = new LinkedHashMap<>();
        args.put("pin", PIN);
        return args;
    }

    private static Map<String, String> schoolSites() {
        Map<String, String> args = pin();
        args.put("site1-label", MAAKAV);
        args.put("site1-url", "https://maakav-lemida.com");
        args.put("site2-label", KIDUM);
        args.put("site2-url", "https://kidumlemida.com");
        args.put("extra-origins", SUPABASE);
        return args;
    }

    static String kioskJson(boolean locked) {
        return "{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":\"" + MAAKAV + "\",\"url\":\"https://maakav-lemida.com\",\"icon\":\"📚\"},"
                + "{\"label\":\"" + KIDUM + "\",\"url\":\"https://kidumlemida.com\",\"color\":\"#0B6E4F\"}],"
                + "\"allowedOrigins\":[\"" + SUPABASE + "\"],"
                + "\"statusBar\":true,\"powerMenu\":false,\"siteHeader\":\"compact\","
                + "\"title\":\"בית הספר\",\"rememberLastSite\":true,\"locked\":" + locked + "}";
    }

    static String schoolDocument(boolean locked) {
        return "{\"schemaVersion\":1,\"kiosk\":" + kioskJson(locked) + "}";
    }

    private static KioskConfig schoolConfig() {
        return KioskConfig.multiSite(List.of(
                new KioskSite(MAAKAV, "https://maakav-lemida.com/"),
                new KioskSite(KIDUM, "https://kidumlemida.com/")
        ), List.of(SUPABASE));
    }

    private static String b64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    /** A device that runs the real state machine and validator over in-memory state. */
    static final class FakeBackend implements ShellKioskProvider.Backend {
        KioskConfigStore.Settings settings = new KioskConfigStore.Settings(KioskState.OFF, KioskConfig.OFF, "");
        KioskPresentation presentation = KioskPresentation.DEFAULT;
        LocalPolicyDocument.AppsPlan apps;
        ShellPinGuard.Charge charge = ShellPinGuard.Charge.CHARGED;
        AdminPinStore.Verification verification;
        boolean bridgeDisabled;
        Boolean passVerified = true;
        ShellKioskProvider.SessionClearResult sessionClearResult = ShellKioskProvider.SessionClearResult.FAILED;
        KioskConfig configured;
        AdminAuthority issued;
        int charges;
        int clears;
        int refunds;
        int verifications;
        int enters;
        int exits;
        int hostStarts;
        /** Every state this fake device passed through, in order. */
        final List<KioskState> states = new ArrayList<>();
        /** When set, configure stores and re-arms, then fails with this reason. */
        String failAfterConfigure;
        /** When set, configure re-arms even when asked to keep the kiosk locked. */
        boolean forceRearm;
        final List<String> audits = new ArrayList<>();
        String lockTaskMode = "locked";
        private final Context context = RuntimeEnvironment.getApplication();

        void setState(KioskState state, KioskConfig config) {
            settings = new KioskConfigStore.Settings(state, config, "");
            states.add(state);
        }

        @Override public void auditShell(String method, String outcome) {
            audits.add(method + " " + outcome);
        }

        @Override public String lockTaskMode() {
            return lockTaskMode;
        }

        @Override public ShellKioskProvider.SessionClearResult clearSession() {
            return sessionClearResult;
        }

        @Override public boolean isBridgeDisabled() {
            return bridgeDisabled;
        }

        @Override public ShellPinGuard.Charge chargeShellAttempt() {
            charges++;
            return charge;
        }

        @Override public void clearShellAttempts() {
            clears++;
        }

        @Override public void refundShellAttempt() {
            refunds++;
        }

        @Override public AdminPinStore.Verification verify(String pin) {
            verifications++;
            if (verification != null) {
                return verification;
            }
            return new AdminPinStore.Verification(
                    PIN.equals(pin) ? AdminPinStore.Status.SUCCESS : AdminPinStore.Status.INVALID, 0L, null);
        }

        @Override public AdminAuthority issueAuthority(AdminPinStore.Verification verification) {
            issued = AdminAuthority.ShellPin.fromVerifiedPin(context, verification);
            return issued;
        }

        /** The same check KioskController makes. */
        private boolean authorized(AdminAuthority authority) {
            return AdminAuthority.permitsKiosk(context, authority);
        }

        @Override public KioskConfigStore.Settings readKiosk() {
            return settings;
        }

        @Override public KioskPresentation readPresentation() {
            return presentation;
        }

        @Override public KioskController.Result configure(KioskConfig config, KioskPresentation next,
                                                          boolean keepLocked, AdminAuthority authority,
                                                          Consumer<Boolean> done) {
            KioskConfigValidator.Validation validation = KioskConfigValidator.validate(config, null);
            boolean inPlace = keepLocked && !forceRearm && KioskConfigStore.isContainmentState(settings.state());
            KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                    settings.state(), inPlace ? KioskAction.RECONFIGURE_LOCKED : KioskAction.CONFIGURE,
                    authorized(authority), validation.valid()));
            if (!outcome.allowed()) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), outcome.reason(), validation.errors());
            }
            List<String> problems = next.validate(config.sites().size(), validation.allowedOrigins());
            if (!problems.isEmpty()) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), "invalid-presentation", problems);
            }
            presentation = next;
            configured = validation.sites().toConfig(config.navigation());
            setState(outcome.state(), configured);
            if (failAfterConfigure != null) {
                // A failure after the profile was stored and the kiosk re-armed.
                done.accept(false);
                return new KioskController.Result(false, settings.state(), failAfterConfigure, List.of());
            }
            return pass(outcome, done);
        }

        @Override public KioskController.Result present(KioskPresentation next, AdminAuthority authority,
                                                        Consumer<Boolean> done) {
            if (!authorized(authority)) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), "admin-authentication-required",
                        List.of());
            }
            presentation = next;
            return pass(new KioskStateMachine.Outcome(true, settings.state(), "presented"), done);
        }

        @Override public KioskController.Result clear(AdminAuthority authority, Consumer<Boolean> done) {
            return transition(KioskAction.CLEAR, authority, done);
        }

        @Override public KioskController.Result enter(AdminAuthority authority, Consumer<Boolean> done) {
            enters++;
            return transition(KioskAction.ENTER, authority, done);
        }

        @Override public KioskController.Result exit(AdminAuthority authority, Consumer<Boolean> done) {
            exits++;
            return transition(KioskAction.EXIT, authority, done);
        }

        private KioskController.Result transition(KioskAction action, AdminAuthority authority,
                                                  Consumer<Boolean> done) {
            boolean valid = KioskConfigValidator.validate(settings.config(), null).valid();
            KioskStateMachine.Outcome outcome = KioskStateMachine.transition(new KioskStateMachine.Request(
                    settings.state(), action, authorized(authority), valid));
            if (!outcome.allowed()) {
                done.accept(false);
                return new KioskController.Result(false, settings.state(), outcome.reason(), List.of());
            }
            setState(outcome.state(), action == KioskAction.CLEAR ? KioskConfig.OFF : settings.config());
            return pass(outcome, done);
        }

        private KioskController.Result pass(KioskStateMachine.Outcome outcome, Consumer<Boolean> done) {
            if (passVerified != null) {
                done.accept(passVerified);
            }
            return new KioskController.Result(true, outcome.state(), outcome.reason(), List.of());
        }

        @Override public String saveApps(LocalPolicyDocument.AppsPlan plan, AdminAuthority authority) {
            if (!AdminAuthority.permitsKiosk(context, authority)) {
                return "apps:save-failed";
            }
            apps = plan;
            return null;
        }

        @Override public Boolean await(LocalPolicyApplier.Waiter waiter) {
            return waiter.latch.getCount() == 0 ? waiter.verified.get() : null;
        }

        @Override public void startHost() {
            hostStarts++;
        }

        @Override public List<String> readBack() {
            return new ArrayList<>();
        }

        @Override public String exportPolicy() {
            return LocalPolicyDocument.export(context);
        }

        @Override public LocalPolicyDocument.Checked checkPolicy(byte[] json) {
            return LocalPolicyDocument.check(context, json);
        }

        /** Whether protection is on, so a change starts a (simulated) verified pass. Off by default, as before. */
        boolean protectionOn;
        int passes;

        @Override public boolean reconcileApps(Consumer<Boolean> done) {
            if (!protectionOn) {
                return false;
            }
            passes++;
            if (passVerified != null) {
                done.accept(passVerified);
            }
            return true;
        }

        // FRP goes through the real writer and store, so the real authority check runs.
        @Override public ShellKioskProvider.FrpState frpState() {
            return new ShellKioskProvider.FrpState(
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readLastOutcome(context).name(),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readAccounts(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.isConfirmed(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readOnDevice(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readLastDetail(context));
        }

        @Override public boolean saveFrp(List<String> accounts, AdminAuthority authority) {
            return com.example.lockdowndpc.policy.AuthorizedPolicyWriter
                    .setFactoryResetProtectionAccounts(context, authority, accounts);
        }

        @Override public boolean confirmFrp(List<String> accounts, AdminAuthority authority) {
            return com.example.lockdowndpc.policy.AuthorizedPolicyWriter
                    .confirmFactoryResetProtectionAccounts(context, authority, accounts);
        }

        final List<String> protection = new ArrayList<>();
        String maintenance;

        @Override public String setProtection(boolean on, AdminAuthority authority) {
            protection.add(on ? "on" : "paused");
            return null;
        }

        @Override public boolean lockScreen() {
            return true;
        }

        @Override public String healthReport() {
            return "{\"health\":true}";
        }

        @Override public String auditText() {
            return "audit";
        }

        @Override public String checkForUpdate() {
            return "UP_TO_DATE";
        }

        @Override public String[] maintenance(Set<String> capabilities, long minutes, boolean cancel) {
            maintenance = String.join(",", capabilities) + "/" + minutes + "/" + cancel;
            return new String[] {"ok", cancel ? "closed" : "opened"};
        }
    }
}
