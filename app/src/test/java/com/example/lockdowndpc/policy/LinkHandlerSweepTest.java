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
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** The link-handler sweep that clears the default-browser role holder before routing is verified. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LinkHandlerSweepTest {
    private static final String SELF = "com.example.lockdowndpc";
    private static final String ROLE_HOLDER = "com.android.webview_shell";
    private static final String MI_BROWSER = "com.mi.globalbrowser";
    private static final String CHROME = BuiltInBlockExemptions.CHROME;
    private static final String WEBVIEW = "com.google.android.webview";
    private static final String THIRD_PARTY = "org.example.browser";

    private FakeDevice device;
    private LinkHandlerSweep.Keep keep;

    @Before
    public void setUp() {
        device = new FakeDevice();
        keep = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW));
    }

    /** The emulator shape: the role holder wins until it is hidden. */
    @Test
    public void roleHolderIsHiddenThenLinksResolveToTheBlockedPage() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);

        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors));

        assertTrue(errors.toString(), errors.isEmpty());
        assertEquals(Set.of(ROLE_HOLDER), device.hidden);
        assertEquals(List.of(ROLE_HOLDER), device.records);
        assertEquals(SELF, device.winner("https"));
    }

    /** The field shape: an OEM catalogue browser holds the role; the query sees only it. */
    @Test
    public void catalogueBrowserHoldingTheRoleIsHiddenWhenTheQueryMissesIt() {
        device.system(MI_BROWSER).handlers(SELF).holder(MI_BROWSER);

        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors));
        assertTrue(errors.toString(), errors.isEmpty());
        assertTrue(device.hidden.contains(MI_BROWSER));
    }

    /** Android may hand the role on once its holder is hidden; verification follows it, bounded. */
    @Test
    public void roleHandedToAnotherSystemBrowserIsHiddenOnVerification() {
        String second = "com.oem.browser";
        device.system(ROLE_HOLDER).system(second).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER)
                .fallback(second);

        LinkHandlerSweep.sweep(device, keep);
        assertEquals(second, device.winner("https"));
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors));
        assertTrue(errors.toString(), errors.isEmpty());
        assertEquals(Set.of(ROLE_HOLDER, second), device.hidden);
    }

    /** Chrome stays with its exemption: it is never hidden here, routed to or not. */
    @Test
    public void chromeKeptByTheExemptionIsNeverHidden() {
        LinkHandlerSweep.Keep exemption = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, CHROME));
        device.system(CHROME).system(ROLE_HOLDER).handlers(CHROME, ROLE_HOLDER, SELF).holder(CHROME);

        LinkHandlerSweep.sweep(device, exemption);
        assertFalse(device.hidden.contains(CHROME));
        assertTrue(device.hidden.contains(ROLE_HOLDER));

        // Routed to Chrome: Chrome winning is the verified outcome.
        List<String> errors = new ArrayList<>();
        assertTrue(LinkHandlerSweep.verify(device, exemption, "https",
                () -> CHROME.equals(device.winner("https")), errors));
        assertTrue(errors.isEmpty());

        // Routed to the blocked page while Chrome is somehow still visible: fail
        // closed, name Chrome, leave its visibility to the exemption.
        assertFalse(LinkHandlerSweep.verify(device, exemption, "https",
                () -> SELF.equals(device.winner("https")), errors));
        assertEquals(List.of("link-filter-target-unverified:https:" + CHROME), errors);
        assertFalse(device.hidden.contains(CHROME));
    }

    /** Outside the exemption's scope Chrome is a catalogue browser like any other. */
    @Test
    public void chromeOutsideTheExemptionIsHidden() {
        device.system(CHROME).handlers(CHROME, SELF).holder(CHROME);
        LinkHandlerSweep.sweep(device, keep);
        assertTrue(device.hidden.contains(CHROME));
    }

    /** The WebView provider (Chrome on Android 8/9 included) is never hidden, even as the winner. */
    @Test
    public void webViewProviderIsNeverHiddenAndNamedWhenItWins() {
        LinkHandlerSweep.Keep providerChrome = new LinkHandlerSweep.Keep(Set.of(SELF, CHROME));
        device.system(CHROME).system(WEBVIEW).handlers(CHROME, WEBVIEW, SELF).holder(CHROME);

        LinkHandlerSweep.sweep(device, providerChrome);
        List<String> errors = new ArrayList<>();
        assertFalse(verifyBoth(errors, providerChrome));

        assertTrue(device.hidden.isEmpty());
        assertEquals(List.of(
                "link-filter-target-unverified:http:" + CHROME,
                "link-filter-target-unverified:https:" + CHROME), errors);
    }

    /** A non-system browser belongs to the allowlist; when it wins, the code names it. */
    @Test
    public void winningNonSystemBrowserIsNotHiddenAndIsNamed() {
        device.handlers(THIRD_PARTY, SELF).holder(THIRD_PARTY);

        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, keep, "https",
                () -> SELF.equals(device.winner("https")), errors));

        assertTrue(device.hidden.isEmpty());
        assertEquals(List.of("link-filter-target-unverified:https:" + THIRD_PARTY), errors);
    }

    @Test
    public void catalogueBrowserIsHiddenEvenWhenNotSystem() {
        String firefox = "org.mozilla.firefox";
        device.handlers(firefox, SELF).holder(firefox);
        LinkHandlerSweep.sweep(device, keep);
        assertTrue(device.hidden.contains(firefox));
    }

    @Test
    public void nothingResolvingIsNamedNone() {
        List<String> errors = new ArrayList<>();
        device.nothingResolves = true;
        assertFalse(LinkHandlerSweep.verify(device, keep, "http", () -> false, errors));
        assertEquals(List.of("link-filter-target-unverified:http:none"), errors);
    }

    /** OEM refusal: the package stays, verification fails closed and names it. */
    @Test
    public void refusedHideFailsClosedNamingThePackage() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);
        device.refuseHide.add(ROLE_HOLDER);

        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, keep, "https",
                () -> SELF.equals(device.winner("https")), errors));
        assertEquals(List.of("link-filter-target-unverified:https:" + ROLE_HOLDER), errors);
    }

    /** Journal first: a package that could not be recorded is not hidden. */
    @Test
    public void unrecordedPackageIsLeftVisible() {
        device.system(ROLE_HOLDER).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);
        device.recordFails = true;

        LinkHandlerSweep.sweep(device, keep);
        assertTrue(device.hidden.isEmpty());
    }

    @Test
    public void protectedPackagesAreNeverHidden() {
        for (String protectedPackage : List.of(SELF, WEBVIEW, "android", "com.android.settings",
                "com.tailscale.ipn", "com.whatsapp")) {
            assertFalse(protectedPackage,
                    LinkHandlerSweep.mayHide(protectedPackage, true, keep));
        }
        assertFalse(LinkHandlerSweep.mayHide(null, true, keep));
        assertFalse(LinkHandlerSweep.mayHide("com.oem.notes", false, keep));
        assertTrue(LinkHandlerSweep.mayHide("com.oem.notes", true, keep));
        assertTrue(LinkHandlerSweep.mayHide(MI_BROWSER, false, keep));
    }

    /** The device gateway: hides through the device owner, records first, and finds catch-all handlers. */
    @Test
    public void androidGatewayRecordsHidesAndQueriesCatchAllHandlers() throws Exception {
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
        IntentFilter filter = new IntentFilter(Intent.ACTION_VIEW);
        filter.addCategory(Intent.CATEGORY_DEFAULT);
        filter.addCategory(Intent.CATEGORY_BROWSABLE);
        filter.addDataScheme("https");
        packages.addIntentFilterForActivity(browser, filter);

        LinkHandlerSweep.AndroidGateway gateway = new LinkHandlerSweep.AndroidGateway(context, dpm, admin);
        assertTrue(gateway.catchAllHandlers().contains(ROLE_HOLDER));
        assertTrue(gateway.isSystem(ROLE_HOLDER));

        LinkHandlerSweep.sweep(gateway, new LinkHandlerSweep.Keep(Set.of(context.getPackageName())));
        assertTrue(dpm.isApplicationHidden(admin, ROLE_HOLDER));
        assertEquals(Set.of(ROLE_HOLDER), LinkHandlerSweep.recorded(context));
    }

    /** The fallback chain is bounded: three hide-and-retry rounds, then the winner is named. */
    @Test
    public void retryRoundsAreBoundedAndTheLastWinnerIsNamed() {
        List<String> chain = List.of("com.oem.b1", "com.oem.b2", "com.oem.b3", "com.oem.b4", "com.oem.b5", "com.oem.b6");
        device.handlers(SELF);
        for (String browser : chain) device.system(browser).fallback(browser);

        LinkHandlerSweep.sweep(device, keep);
        assertEquals(Set.of("com.oem.b1"), device.hidden);
        List<String> errors = new ArrayList<>();
        assertFalse(LinkHandlerSweep.verify(device, keep, "https",
                () -> SELF.equals(device.winner("https")), errors));

        assertEquals(LinkHandlerSweep.WINNER_ROUNDS, 3);
        assertEquals(Set.of("com.oem.b1", "com.oem.b2", "com.oem.b3", "com.oem.b4"), device.hidden);
        assertEquals(List.of("link-filter-target-unverified:https:com.oem.b5"), errors);
    }

    /** A refused hide of a browser that does not win still fails the pass at its end, naming it. */
    @Test
    public void refusedSecondaryHideFailsTheEndOfPassCheck() {
        String secondary = "com.oem.secondbrowser";
        device.system(ROLE_HOLDER).system(secondary).handlers(ROLE_HOLDER, secondary, SELF).holder(ROLE_HOLDER);
        device.refuseHide.add(secondary);

        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        assertTrue(verifyBoth(errors));
        assertTrue(errors.isEmpty());

        LinkHandlerSweep.verifyHidden(device, keep, LinkHandlerSweep.owned(Set.copyOf(device.records), keep), errors);
        assertEquals(List.of("link-handler-visible:" + secondary), errors);
    }

    /** A package another step showed again after routing (e.g. leaving kiosk) is caught at the end. */
    @Test
    public void ownedPackageShownAgainLaterFailsTheEndOfPassCheck() {
        String viewer = "com.android.htmlviewer";
        device.system(viewer).handlers(viewer, SELF).holder(viewer);
        LinkHandlerSweep.sweep(device, keep);
        assertTrue(device.hidden.contains(viewer));

        device.hidden.remove(viewer); // another step made it visible
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyHidden(device, keep, LinkHandlerSweep.owned(Set.of(viewer), keep), errors);
        assertEquals(List.of("link-handler-visible:" + viewer), errors);
    }

    @Test
    public void endOfPassCheckPassesWhenEverythingIsHiddenAndIgnoresUninstalledRecords() {
        String gone = "com.oem.removed";
        device.system(ROLE_HOLDER).system(gone).handlers(ROLE_HOLDER, SELF).holder(ROLE_HOLDER);
        device.uninstalled.add(gone);
        LinkHandlerSweep.sweep(device, keep);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyHidden(device, keep, Set.of(ROLE_HOLDER, gone), errors);
        assertTrue(errors.toString(), errors.isEmpty());
    }

    /** Ownership goes back to the package step once a recorded package is kept or protected. */
    @Test
    public void ownedExcludesKeptAndProtectedPackages() {
        LinkHandlerSweep.Keep kiosk = new LinkHandlerSweep.Keep(Set.of(SELF, ROLE_HOLDER));
        assertEquals(Set.of(MI_BROWSER),
                LinkHandlerSweep.owned(Set.of(ROLE_HOLDER, MI_BROWSER, "com.whatsapp", "android"), kiosk));
    }

    /** Launchers, role apps and live VPNs are passed in as kept; they are never hidden. */
    @Test
    public void launcherAndLiveVpnInTheKeepSetAreNeverHidden() {
        String launcher = "com.miui.home";
        String oldVpn = "com.oem.vpn";
        LinkHandlerSweep.Keep withCore = new LinkHandlerSweep.Keep(Set.of(SELF, WEBVIEW, launcher, oldVpn));
        device.system(launcher).system(oldVpn).handlers(launcher, oldVpn, SELF).holder(launcher);

        LinkHandlerSweep.sweep(device, withCore);
        List<String> errors = new ArrayList<>();
        LinkHandlerSweep.verifyHidden(device, withCore, Set.of(), errors);

        assertTrue(device.hidden.isEmpty());
        assertTrue(errors.isEmpty());
    }

    /** An unreadable role-app inventory limits the sweep to the catalogues. */
    @Test
    public void unreadableInventoryHidesOnlyCatalogueBrowsers() {
        LinkHandlerSweep.Keep limited = new LinkHandlerSweep.Keep(Set.of(SELF), false);
        device.system(ROLE_HOLDER).system(MI_BROWSER).handlers(ROLE_HOLDER, MI_BROWSER, SELF).holder(ROLE_HOLDER);

        LinkHandlerSweep.sweep(device, limited);
        assertEquals(Set.of(MI_BROWSER), device.hidden);
    }

    @Test
    public void homeHandlersIncludeEveryLauncher() {
        Context context = RuntimeEnvironment.getApplication();
        var packages = Shadows.shadowOf(context.getPackageManager());
        for (String launcher : List.of("com.miui.home", "com.oem.secondlauncher")) {
            ComponentName home = new ComponentName(launcher, launcher + ".Launcher");
            packages.addActivityIfNotPresent(home);
            IntentFilter filter = new IntentFilter(Intent.ACTION_MAIN);
            filter.addCategory(Intent.CATEGORY_HOME);
            filter.addCategory(Intent.CATEGORY_DEFAULT);
            packages.addIntentFilterForActivity(home, filter);
        }
        Set<String> handlers = LinkHandlerSweep.homeHandlers(context.getPackageManager());
        assertTrue(handlers.toString(), handlers.containsAll(Set.of("com.miui.home", "com.oem.secondlauncher")));
    }

    private boolean verifyBoth(List<String> errors) {
        return verifyBoth(errors, keep);
    }

    private boolean verifyBoth(List<String> errors, LinkHandlerSweep.Keep with) {
        boolean http = LinkHandlerSweep.verify(device, with, "http", () -> SELF.equals(device.winner("http")), errors);
        boolean https = LinkHandlerSweep.verify(device, with, "https",
                () -> SELF.equals(device.winner("https")), errors);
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
        final List<String> roleChain = new ArrayList<>();
        final Set<String> hidden = new LinkedHashSet<>();
        final Set<String> refuseHide = new LinkedHashSet<>();
        final Set<String> uninstalled = new LinkedHashSet<>();
        final List<String> records = new ArrayList<>();
        final Map<String, Integer> hideCalls = new HashMap<>();
        boolean recordFails;
        boolean nothingResolves;

        FakeDevice system(String packageName) {
            systemPackages.add(packageName);
            return this;
        }

        FakeDevice handlers(String... packageNames) {
            catchAll.addAll(List.of(packageNames));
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
            Set<String> visible = new LinkedHashSet<>(catchAll);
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
        public boolean isInstalled(String packageName) {
            return !uninstalled.contains(packageName);
        }

        @Override
        public boolean isHidden(String packageName) {
            return hidden.contains(packageName);
        }

        @Override
        public void hide(String packageName) {
            hideCalls.merge(packageName, 1, Integer::sum);
            if (!refuseHide.contains(packageName)) hidden.add(packageName);
        }

        @Override
        public boolean record(String packageName) {
            if (recordFails) return false;
            records.add(packageName);
            return true;
        }
    }
}
