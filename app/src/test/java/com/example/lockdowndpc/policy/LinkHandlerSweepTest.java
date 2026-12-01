package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowDevicePolicyManager;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** The browser sweep that clears the default-browser role holder and keeps browsers contained. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LinkHandlerSweepTest {
    private static final String SELF = "com.example.lockdowndpc";
    private static final String ROLE_HOLDER = "org.chromium.webview_shell";
    private static final String MI_BROWSER = "com.mi.globalbrowser";
    private static final String CHROME = BuiltInBlockExemptions.CHROME;
    private static final String WEBVIEW = "com.google.android.webview";
    private static final String THIRD_PARTY = "org.example.browser";
    private static final ComponentName BLOCKED = new ComponentName(SELF, SELF + ".ui.BlockedBrowserActivity");
    private static final ComponentName CHROME_VIEW = new ComponentName(CHROME, "com.google.android.apps.chrome.IntentDispatcher");

    private FakeDevice device;
    private LinkHandlerSweep.Keep keep;

    @Before
    public void setUp() {
        device = new FakeDevice();
        keep = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW), Set.of(SELF), true);
    }

    /** The emulator shape: the role holder wins until it is hidden. */
    @Test
    public void roleHolderIsHiddenThenLinksResolveToTheBlockedPage() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors, keep));

        assertTrue(errors.toString(), errors.isEmpty());
        assertEquals(Set.of(ROLE_HOLDER), device.hidden);
        assertEquals(List.of(ROLE_HOLDER), device.records);
    }

    /** The field shape: an OEM catalogue browser holds the role. */
    @Test
    public void catalogueBrowserHoldingTheRoleIsHidden() {
        device.system(MI_BROWSER).handlers(SELF).holder(MI_BROWSER);
        sweep(keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors, keep));
        assertTrue(device.hidden.contains(MI_BROWSER));
    }

    /** Android may hand the role on once its holder is hidden; verification follows it. */
    @Test
    public void roleHandedToAnotherSystemBrowserIsHiddenOnVerification() {
        String second = "com.oem.browser";
        device.system(ROLE_HOLDER).system(second).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER).fallback(second);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors, keep));
        assertEquals(Set.of(ROLE_HOLDER, second), device.hidden);
    }

    /**
     * Field regression (0.7.3 QR enrolment, MQ-F07ACDFF): during setup with
     * setup.deferHides, Chrome (the default browser) still wins http and https. The
     * deferred pass neither hides it nor fails; after setup the same state fails as before.
     */
    @Test
    public void aDeferredSetupPassNeitherContainsNorReportsTheWinningBrowser() {
        device.system(CHROME).handlers(CHROME, SELF).holder(CHROME);
        List<String> errors = new ArrayList<>();
        for (String scheme : List.of("http", "https")) {
            assertTrue(LinkHandlerSweep.verifyUnlessDeferred(device, keep, scheme,
                    () -> SELF.equals(device.winner(scheme)), true, errors));
        }
        assertEquals(List.of(), errors);
        assertFalse(device.hidden.contains(CHROME));

        for (String scheme : List.of("http", "https")) {
            LinkHandlerSweep.verifyUnlessDeferred(device, keep, scheme,
                    () -> SELF.equals(device.winner(scheme)), false, errors);
        }
        assertTrue(errors.toString(), device.hidden.contains(CHROME) || errors.stream()
                .anyMatch(error -> error.startsWith("link-filter-target-unverified:")));
    }

    /** The fallback chain is bounded: three hide-and-retry rounds, then the winner is named. */
    @Test
    public void retryRoundsAreBoundedAndTheLastWinnerIsNamed() {
        device.handlers(SELF);
        for (String browser : List.of("com.oem.b1", "com.oem.b2", "com.oem.b3", "com.oem.b4", "com.oem.b5")) {
            device.system(browser).fallback(browser);
        }
        sweep(keep);
        assertEquals(Set.of("com.oem.b1"), device.hidden);

        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, keep, "https", () -> SELF.equals(device.winner("https")), errors));
        assertEquals(3, LinkHandlerSweep.WINNER_ROUNDS);
        assertEquals(Set.of("com.oem.b1", "com.oem.b2", "com.oem.b3", "com.oem.b4"), device.hidden);
        assertEquals(List.of("link-filter-target-unverified:https:com.oem.b5"), errors);
    }

    /** Chrome stays with its exemption: never contained here, never a kept-browser failure. */
    @Test
    public void chromeKeptByTheExemptionIsNeverContained() {
        LinkHandlerSweep.Keep exemption = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, CHROME), Set.of(SELF, CHROME), true);
        device.system(CHROME).system(ROLE_HOLDER).handlers(CHROME, ROLE_HOLDER, SELF).browsers(CHROME, ROLE_HOLDER).holder(CHROME);

        sweep(exemption);
        assertFalse(device.hidden.contains(CHROME));
        assertTrue(device.hidden.contains(ROLE_HOLDER));
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, exemption, Set.of(), errors);
        assertTrue(errors.toString(), errors.isEmpty());

        // Routed to the blocked page while Chrome still wins: fail closed and name it.
        assertFalse(LinkHandlerSweep.verify(device, exemption, "https", () -> SELF.equals(device.winner("https")), errors));
        assertEquals(List.of("link-filter-target-unverified:https:" + CHROME), errors);
        assertFalse(device.hidden.contains(CHROME));
    }

    @Test
    public void chromeOutsideTheExemptionIsHidden() {
        device.system(CHROME).handlers(CHROME, SELF).holder(CHROME);
        sweep(keep);
        assertTrue(device.hidden.contains(CHROME));
    }

    /** The WebView provider is never contained, even as the winner; the code names it. */
    @Test
    public void webViewProviderIsNeverHiddenAndNamedWhenItWins() {
        LinkHandlerSweep.Keep providerChrome = new LinkHandlerSweep.Keep(Set.of(SELF, CHROME), Set.of(SELF), true);
        device.system(CHROME).system(WEBVIEW).handlers(CHROME, WEBVIEW, SELF).holder(CHROME);

        sweep(providerChrome);
        List<String> errors = new ArrayList<>();
        assertFalse(verifyBoth(errors, providerChrome));
        assertTrue(device.hidden.isEmpty());
        assertEquals(List.of("link-filter-target-unverified:http:" + CHROME,
                "link-filter-target-unverified:https:" + CHROME), errors);
    }

    /** A user-installed browser the administrator allowed stays visible; when it wins, the code names it. */
    @Test
    public void winningAllowedBrowserIsNotHiddenAndIsNamed() {
        LinkHandlerSweep.Keep allowed = new LinkHandlerSweep.Keep(
                Set.of(SELF, WEBVIEW), Set.of(SELF), Set.of(THIRD_PARTY), true);
        device.handlers(THIRD_PARTY, SELF).browsers(THIRD_PARTY).launchable(THIRD_PARTY).holder(THIRD_PARTY);
        sweep(allowed);
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, allowed, "https",
                () -> SELF.equals(device.winner("https")), errors));
        assertTrue(device.hidden.isEmpty());
        assertEquals(List.of("link-filter-target-unverified:https:" + THIRD_PARTY), errors);

        errors.clear();
        LinkHandlerSweep.verifyContained(device, allowed, Set.of(), errors);
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** A user-installed browser holding the role is contained like any other, then links verify. */
    @Test
    public void winningUserInstalledBrowserIsHidden() {
        device.handlers(THIRD_PARTY, SELF).browsers(THIRD_PARTY).holder(THIRD_PARTY);
        sweep(keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors, keep));
        assertEquals(Set.of(THIRD_PARTY), device.hidden);
    }

    /**
     * Firefox Focus: in no catalogue, not the role holder, but launchable and it
     * takes every web link. With the home filter off it would browse unfiltered
     * while both routes verify, so it is contained, and the check proves it.
     */
    @Test
    public void userInstalledUncataloguedBrowserIsContained() {
        String focus = "org.mozilla.focus";
        device.handlers(focus, SELF).launchable(focus);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors, keep));
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);

        assertEquals(Set.of(focus), device.hidden);
        assertEquals(List.of(focus), device.records);
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** A user-installed browser shown again by another step is reported, then contained at the end. */
    @Test
    public void userInstalledBrowserNotContainedFailsTheEndOfPassCheck() {
        String focus = "org.mozilla.focus";
        device.handlers(focus, SELF).launchable(focus);
        device.refuseHide.add(focus);
        device.refuseSuspend.add(focus);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertEquals(List.of("link-handler-visible:" + focus), errors);
    }

    /** A user app that takes every web link but cannot be opened is no browser; nothing is touched. */
    @Test
    public void unlaunchableUserCatchAllHandlerIsLeftAlone() {
        String helper = "org.example.linkhelper";
        device.handlers(helper, SELF);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertTrue(device.hidden.isEmpty());
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** An allowlist entry is not a way around the catalogues. */
    @Test
    public void allowedCataloguedBrowserIsStillContained() {
        String firefox = "org.mozilla.firefox";
        LinkHandlerSweep.Keep allowed = new LinkHandlerSweep.Keep(
                Set.of(SELF, WEBVIEW), Set.of(SELF), Set.of(firefox), true);
        device.handlers(firefox, SELF).launchable(firefox);
        sweep(allowed);
        assertTrue(device.hidden.contains(firefox));
    }

    @Test
    public void catalogueBrowserIsHiddenEvenWhenNotSystem() {
        String firefox = "org.mozilla.firefox";
        device.handlers(firefox, SELF).holder(firefox);
        sweep(keep);
        assertTrue(device.hidden.contains(firefox));
    }

    @Test
    public void nothingResolvingIsNamedNone() {
        device.nothingResolves = true;
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, keep, "http", () -> false, errors));
        assertEquals(List.of("link-filter-target-unverified:http:none"), errors);
    }

    /** Only browser evidence counts: a system app that merely matches a web URL is left alone. */
    @Test
    public void uncataloguedSystemAppNeedsBrowserEvidence() {
        String themes = "com.samsung.android.themestore";
        String oemBrowser = "com.oem.browser";
        device.system(themes).system(oemBrowser).handlers(themes, oemBrowser, SELF).browsers(oemBrowser);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, Set.of(), errors);

        assertEquals(Set.of(oemBrowser), device.hidden);
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** A refused hide falls back to a suspension, read back; contained, so no visibility failure. */
    @Test
    public void refusedHideFallsBackToSuspension() {
        String secondary = "com.oem.secondbrowser";
        device.system(ROLE_HOLDER).system(secondary).handlers(ROLE_HOLDER, secondary, SELF)
                .browsers(secondary).holder(ROLE_HOLDER);
        device.refuseHide.add(secondary);

        sweep(keep);
        assertTrue(device.suspended.contains(secondary));
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** Refused hide and refused suspension: the pass fails, naming the package. */
    @Test
    public void refusedHideAndSuspensionFailTheEndOfPassCheck() {
        String secondary = "com.oem.secondbrowser";
        device.system(secondary).handlers(secondary, SELF).browsers(secondary);
        device.refuseHide.add(secondary);
        device.refuseSuspend.add(secondary);

        sweep(keep);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertEquals(List.of("link-handler-visible:" + secondary), errors);
    }

    /** A package another step showed again after routing is contained again at the end of the pass. */
    @Test
    public void ownedPackageShownAgainIsContainedAgainAtTheEnd() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);
        sweep(keep);
        device.hidden.remove(ROLE_HOLDER); // e.g. a kiosk cleanup unhid it

        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertTrue(device.hidden.contains(ROLE_HOLDER));
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** An incomplete inventory keeps existing containment, contains nothing new outside the catalogues, and fails. */
    @Test
    public void incompleteInventoryKeepsContainmentAndFails() {
        String older = "com.android.htmlviewer";
        device.system(older).system(ROLE_HOLDER).handlers(older, ROLE_HOLDER, MI_BROWSER, SELF).holder(ROLE_HOLDER);
        device.records.add(older);
        LinkHandlerSweep.Keep partial = new LinkHandlerSweep.Keep(Set.of(SELF), Set.of(SELF), false);

        Set<String> owned = LinkHandlerSweep.owned(Set.of(older), partial);
        assertEquals(Set.of(older), owned);
        LinkHandlerSweep.sweep(device, partial, owned);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, partial, owned, errors);

        assertTrue(device.hidden.containsAll(Set.of(older, MI_BROWSER)));
        assertFalse(device.hidden.contains(ROLE_HOLDER));
        assertEquals(List.of(LinkHandlerSweep.INVENTORY_INCOMPLETE), errors);
    }

    /** Keeping a launcher visible is not proof it holds no browser: an evident browser fails, named. */
    @Test
    public void keptPackageThatIsABrowserFailsClosed() {
        String launcher = "com.oem.home";
        LinkHandlerSweep.Keep withLauncher = new LinkHandlerSweep.Keep(Set.of(SELF, launcher), Set.of(SELF), true);
        device.system(launcher).handlers(launcher, SELF).browsers(launcher);

        sweep(withLauncher);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, withLauncher, Set.of(), errors);

        assertFalse(device.hidden.contains(launcher));
        assertEquals(List.of("link-handler-kept-browser:" + launcher), errors);

        device.suspended.add(launcher);
        errors.clear();
        LinkHandlerSweep.verifyContained(device, withLauncher, Set.of(), errors);
        assertTrue(errors.isEmpty());
    }

    /** Launchers and live VPNs without browser evidence are kept and never touched. */
    @Test
    public void launcherAndLiveVpnInTheKeepSetAreNeverHidden() {
        String launcher = "com.miui.home";
        String oldVpn = "com.oem.vpn";
        LinkHandlerSweep.Keep withCore = new LinkHandlerSweep.Keep(Set.of(SELF, launcher, oldVpn), Set.of(SELF), true);
        device.system(launcher).system(oldVpn).handlers(launcher, oldVpn, SELF);

        sweep(withCore);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, withCore, Set.of(), errors);
        assertTrue(device.hidden.isEmpty());
        assertTrue(errors.isEmpty());
    }

    @Test
    public void protectedPackagesAreNeverContained() {
        for (String protectedPackage : List.of(SELF, WEBVIEW, "android", "com.android.settings",
                "com.tailscale.ipn", "com.whatsapp")) {
            assertFalse(protectedPackage, LinkHandlerSweep.mayContain(protectedPackage, true, keep));
        }
        assertFalse(LinkHandlerSweep.mayContain(null, true, keep));
        assertFalse(LinkHandlerSweep.mayContain("com.oem.notes", false, keep));
        assertTrue(LinkHandlerSweep.mayContain("com.oem.notes", true, keep));
        assertTrue(LinkHandlerSweep.mayContain(MI_BROWSER, false, keep));
        LinkHandlerSweep.Keep partial = new LinkHandlerSweep.Keep(Set.of(SELF), Set.of(SELF), false);
        assertFalse(LinkHandlerSweep.mayContain("com.oem.notes", true, partial));
        assertEquals(Set.of(MI_BROWSER),
                LinkHandlerSweep.owned(Set.of(SELF, MI_BROWSER, "com.whatsapp", "android"), keep));
    }

    /** An early route failure stays a failure for this pass even if the routes recover later. */
    @Test
    public void earlyRouteFailureStaysFailedAfterLateRecovery() {
        List<String> early = List.of(
                "link-filter-target-unverified:http:" + ROLE_HOLDER,
                "link-filter-target-unverified:https:" + ROLE_HOLDER);
        List<String> errors = new ArrayList<>(early);
        assertTrue(LinkHandlerSweep.settleRoutes(BLOCKED, BLOCKED, BLOCKED, null, errors));
        assertEquals(early, errors);

        // A route still failing at the end is reported once, not twice.
        assertFalse(LinkHandlerSweep.settleRoutes(
                new ComponentName(ROLE_HOLDER, "Browser"), BLOCKED, BLOCKED, null, errors));
        assertEquals(early, errors);
    }

    /** An unreadable browser inventory fails the end-of-pass check instead of being skipped. */
    @Test
    public void unreadableBrowserInventoryFailsTheEndOfPassCheck() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);
        device.inventoryFails = true;

        sweep(keep);
        assertTrue("the winner is still contained", device.hidden.contains(ROLE_HOLDER));
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertEquals(List.of("link-handler-inventory:IllegalStateException"), errors);
    }

    /** Chrome shown: both schemes in Chrome, or both on the blocked page after a fallback, verify. */
    @Test
    public void chromeRouteAndItsFallbackVerifyButMixedOutcomesDoNot() {
        List<String> errors = new ArrayList<>();
        assertTrue(LinkHandlerSweep.settleRoutes(CHROME_VIEW, CHROME_VIEW, BLOCKED, CHROME_VIEW, errors));
        assertTrue(LinkHandlerSweep.settleRoutes(BLOCKED, BLOCKED, BLOCKED, CHROME_VIEW, errors));
        assertTrue(errors.isEmpty());

        assertFalse(LinkHandlerSweep.settleRoutes(BLOCKED, CHROME_VIEW, BLOCKED, CHROME_VIEW, errors));
        assertEquals(List.of("link-filter-target-unverified:http:" + SELF), errors);
    }

    @Test
    public void chromeNotShownOrNothingResolvingFailsNamingTheWinner() {
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.settleRoutes(CHROME_VIEW, null, BLOCKED, null, errors));
        assertEquals(List.of("link-filter-target-unverified:http:" + CHROME,
                "link-filter-target-unverified:https:none"), errors);
    }

    @Test
    public void homeAndSettingsHandlersAreFound() {
        Context context = RuntimeEnvironment.getApplication();
        var packages = Shadows.shadowOf(context.getPackageManager());
        register(packages, "com.miui.home", Intent.ACTION_MAIN, Intent.CATEGORY_HOME);
        register(packages, "com.oem.secondlauncher", Intent.ACTION_MAIN, Intent.CATEGORY_HOME);
        register(packages, "com.oem.settings", android.provider.Settings.ACTION_SETTINGS, null);

        Set<String> home = LinkHandlerSweep.homeHandlers(context.getPackageManager());
        assertTrue(home.toString(), home.containsAll(Set.of("com.miui.home", "com.oem.secondlauncher")));
        assertTrue(LinkHandlerSweep.settingsHandlers(context.getPackageManager()).contains("com.oem.settings"));
    }

    /** The device gateway: finds browser evidence, records first, hides through the device owner. */
    @Test
    public void androidGatewayFindsBrowsersAndHidesThem() {
        Context context = RuntimeEnvironment.getApplication();
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        ShadowDevicePolicyManager shadow = Shadow.extract(dpm);
        assertTrue(shadow.setDeviceOwner(admin));
        var packages = Shadows.shadowOf(context.getPackageManager());
        PackageInfo info = new PackageInfo();
        info.packageName = ROLE_HOLDER;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = ROLE_HOLDER;
        info.applicationInfo.flags = ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_INSTALLED;
        packages.installPackage(info);
        ComponentName browser = new ComponentName(ROLE_HOLDER, ROLE_HOLDER + ".Browser");
        packages.addActivityIfNotPresent(browser);
        IntentFilter view = new IntentFilter(Intent.ACTION_VIEW);
        view.addCategory(Intent.CATEGORY_DEFAULT);
        view.addCategory(Intent.CATEGORY_BROWSABLE);
        view.addDataScheme("https");
        packages.addIntentFilterForActivity(browser, view);
        IntentFilter main = new IntentFilter(Intent.ACTION_MAIN);
        main.addCategory(Intent.CATEGORY_APP_BROWSER);
        packages.addIntentFilterForActivity(browser, main);

        LinkHandlerSweep.AndroidGateway gateway = new LinkHandlerSweep.AndroidGateway(context, dpm, admin);
        assertTrue(gateway.catchAllHandlers().contains(ROLE_HOLDER));
        assertTrue(gateway.browserApps().contains(ROLE_HOLDER));
        assertTrue(gateway.isSystem(ROLE_HOLDER));
        assertFalse(gateway.isLaunchable(ROLE_HOLDER));

        LinkHandlerSweep.Keep own = new LinkHandlerSweep.Keep(Set.of(context.getPackageName()),
                Set.of(context.getPackageName()), true);
        LinkHandlerSweep.sweep(gateway, own, Set.of());
        assertTrue(dpm.isApplicationHidden(admin, ROLE_HOLDER));
        assertEquals(Set.of(ROLE_HOLDER), LinkHandlerSweep.recorded(context));
    }

    /**
     * The kiosk-target case (Codex P2 on #122): a package the sweep suspended
     * because its hide was refused moves to the keep set. The suspension this
     * class applied is lifted, read back and forgotten.
     */
    @Test
    public void releasedPackageGetsItsSweepSuspensionLifted() {
        String secondary = "com.oem.secondbrowser";
        device.system(secondary).handlers(secondary, SELF).browsers(secondary);
        device.refuseHide.add(secondary);
        sweep(keep);
        assertTrue(device.suspended.contains(secondary));
        assertEquals(Set.of(secondary), device.suspendedRecords);

        LinkHandlerSweep.Keep kept = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, secondary), Set.of(SELF), true);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.releaseSuspensions(device, kept, packageName -> false, errors);

        assertTrue(errors.toString(), errors.isEmpty());
        assertFalse(device.suspended.contains(secondary));
        assertTrue(device.suspendedRecords.isEmpty());
        assertTrue(LinkHandlerSweep.owned(new LinkedHashSet<>(device.records), kept).isEmpty());
    }

    /** An administrator allowing a contained user browser releases it the same way. */
    @Test
    public void allowedUserBrowserGetsItsSweepSuspensionLifted() {
        String focus = "org.mozilla.focus";
        device.handlers(focus, SELF).launchable(focus);
        device.refuseHide.add(focus);
        sweep(keep);
        assertTrue(device.suspended.contains(focus));

        LinkHandlerSweep.Keep allowed = new LinkHandlerSweep.Keep(
                Set.of(SELF, WEBVIEW), Set.of(SELF), Set.of(focus), true);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.releaseSuspensions(device, allowed, packageName -> false, errors);
        assertTrue(errors.toString(), errors.isEmpty());
        assertFalse(device.suspended.contains(focus));
    }

    /** Owned packages, suspensions held by another step, and other owners' suspensions all stay. */
    @Test
    public void onlyReleasedSweepSuspensionsAreLifted() {
        String owned = "com.oem.secondbrowser";
        String held = "com.oem.heldbrowser";
        String foreign = "com.oem.kept";
        device.system(owned).system(held).handlers(owned, held, SELF).browsers(owned, held);
        device.refuseHide.add(owned);
        device.refuseHide.add(held);
        sweep(keep);
        device.suspended.add(foreign); // suspended by another step, never recorded here

        LinkHandlerSweep.Keep kept = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, held, foreign), Set.of(SELF), true);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.releaseSuspensions(device, kept, held::equals, errors);

        assertTrue(errors.toString(), errors.isEmpty());
        assertEquals(Set.of(owned, held, foreign), device.suspended);
        assertEquals(Set.of(owned, held), device.suspendedRecords);
    }

    /** A lift Android does not apply fails the pass and keeps the record for the next one. */
    @Test
    public void refusedLiftFailsAndKeepsTheRecord() {
        String secondary = "com.oem.secondbrowser";
        device.system(secondary).handlers(secondary, SELF).browsers(secondary);
        device.refuseHide.add(secondary);
        sweep(keep);
        device.refuseUnsuspend.add(secondary);

        LinkHandlerSweep.Keep kept = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, secondary), Set.of(SELF), true);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.releaseSuspensions(device, kept, packageName -> false, errors);
        assertEquals(List.of("link-handler-release-unverified:" + secondary), errors);
        assertEquals(Set.of(secondary), device.suspendedRecords);
    }

    /** No suspension is applied without its durable record first. */
    @Test
    public void suspensionIsRecordedBeforeItIsApplied() {
        String secondary = "com.oem.secondbrowser";
        device.system(secondary).handlers(secondary, SELF).browsers(secondary);
        device.refuseHide.add(secondary);
        device.failSuspendedRecord = true;

        sweep(keep);
        assertFalse(device.suspended.contains(secondary));
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyContained(device, keep, owned(), errors);
        assertEquals(List.of("link-handler-visible:" + secondary), errors);
    }

    private static void register(org.robolectric.shadows.ShadowPackageManager packages,
                                 String packageName, String action, String category) {
        ComponentName component = new ComponentName(packageName, packageName + ".Main");
        packages.addActivityIfNotPresent(component);
        IntentFilter filter = new IntentFilter(action);
        filter.addCategory(Intent.CATEGORY_DEFAULT);
        if (category != null) filter.addCategory(category);
        packages.addIntentFilterForActivity(component, filter);
    }

    private void sweep(LinkHandlerSweep.Keep with) {
        LinkHandlerSweep.sweep(device, with, owned());
    }

    private Set<String> owned() {
        return LinkHandlerSweep.owned(new LinkedHashSet<>(device.records), keep);
    }

    private boolean verifyBoth(List<String> errors, LinkHandlerSweep.Keep with) {
        boolean http = LinkHandlerSweep.verify(device, with, "http", () -> SELF.equals(device.winner("http")), errors);
        boolean https = LinkHandlerSweep.verify(device, with, "https", () -> SELF.equals(device.winner("https")), errors);
        return http && https;
    }

    /**
     * Android's resolution in miniature: a visible role holder wins outright;
     * once hidden, the role may pass to a fallback; with no visible holder this
     * app's persistent preferred activity wins.
     */
    private static final class FakeDevice implements LinkHandlerSweep.Gateway {
        final Set<String> systemPackages = new LinkedHashSet<>();
        final Set<String> catchAll = new LinkedHashSet<>();
        final Set<String> browserApps = new LinkedHashSet<>();
        final List<String> roleChain = new ArrayList<>();
        final Set<String> hidden = new LinkedHashSet<>();
        final Set<String> suspended = new LinkedHashSet<>();
        final Set<String> refuseHide = new LinkedHashSet<>();
        final Set<String> refuseSuspend = new LinkedHashSet<>();
        final Set<String> refuseUnsuspend = new LinkedHashSet<>();
        final Set<String> launchable = new LinkedHashSet<>();
        final Set<String> suspendedRecords = new LinkedHashSet<>();
        boolean failSuspendedRecord;
        final List<String> records = new ArrayList<>();
        boolean nothingResolves;
        boolean inventoryFails;

        FakeDevice system(String packageName) {
            systemPackages.add(packageName);
            return this;
        }

        FakeDevice handlers(String... packageNames) {
            catchAll.addAll(List.of(packageNames));
            return this;
        }

        FakeDevice browsers(String... packageNames) {
            browserApps.addAll(List.of(packageNames));
            return this;
        }

        FakeDevice launchable(String... packageNames) {
            launchable.addAll(List.of(packageNames));
            return this;
        }

        FakeDevice holder(String packageName) {
            roleChain.add(0, packageName);
            return this;
        }

        FakeDevice fallback(String packageName) {
            roleChain.add(packageName);
            return this;
        }

        @Override
        public Set<String> catchAllHandlers() {
            if (inventoryFails) throw new IllegalStateException("inventory");
            Set<String> visible = new LinkedHashSet<>(catchAll);
            visible.removeAll(hidden);
            return visible;
        }

        @Override
        public Set<String> browserApps() {
            if (inventoryFails) throw new IllegalStateException("inventory");
            Set<String> visible = new LinkedHashSet<>(browserApps);
            visible.removeAll(hidden);
            return visible;
        }

        @Override
        public String winner(String scheme) {
            if (nothingResolves) return null;
            for (String holder : roleChain) {
                if (!hidden.contains(holder)) return holder;
            }
            return SELF;
        }

        @Override
        public boolean isSystem(String packageName) {
            return systemPackages.contains(packageName);
        }

        @Override
        public boolean isLaunchable(String packageName) {
            return launchable.contains(packageName);
        }

        @Override
        public boolean isInstalled(String packageName) {
            return true;
        }

        @Override
        public boolean isHidden(String packageName) {
            return hidden.contains(packageName);
        }

        @Override
        public void hide(String packageName) {
            if (!refuseHide.contains(packageName)) hidden.add(packageName);
        }

        @Override
        public boolean isSuspended(String packageName) {
            return suspended.contains(packageName);
        }

        @Override
        public void suspend(String packageName) {
            if (!refuseSuspend.contains(packageName)) suspended.add(packageName);
        }

        @Override
        public boolean record(String packageName) {
            if (!records.contains(packageName)) records.add(packageName);
            return true;
        }

        @Override
        public void unsuspend(String packageName) {
            if (!refuseUnsuspend.contains(packageName)) suspended.remove(packageName);
        }

        @Override
        public boolean recordSuspended(String packageName) {
            if (failSuspendedRecord) return false;
            suspendedRecords.add(packageName);
            return true;
        }

        @Override
        public Set<String> suspendedRecords() {
            return Set.copyOf(suspendedRecords);
        }

        @Override
        public boolean dropSuspendedRecord(String packageName) {
            suspendedRecords.remove(packageName);
            return true;
        }
    }
}
