package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowPackageManager;

import java.util.List;
import java.util.Set;

/** A browser is never a single-app kiosk target: lock task contains the app, not the web. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public final class KioskBrowserTargetTest {
    private static final String FOCUS = "org.mozilla.focus";
    private static final String LINK_HANDLER = "org.example.linkhandler";
    private static final String READER = "com.example.reader";
    private static final String FIREFOX = "org.mozilla.firefox";

    private Context context;
    private ShadowPackageManager packages;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        packages = Shadows.shadowOf(context.getPackageManager());
    }

    @Test
    public void anAppBrowserEntryPointIsRefused() {
        install(FOCUS);
        IntentFilter browser = new IntentFilter(Intent.ACTION_MAIN);
        browser.addCategory(Intent.CATEGORY_APP_BROWSER);
        packages.addIntentFilterForActivity(main(FOCUS), browser);

        assertTrue(KioskController.hasBrowserEvidence(context, FOCUS));
        assertRefused(FOCUS);
    }

    @Test
    public void aCatchAllWebHandlerIsRefused() {
        install(LINK_HANDLER);
        IntentFilter view = new IntentFilter(Intent.ACTION_VIEW);
        view.addCategory(Intent.CATEGORY_DEFAULT);
        view.addCategory(Intent.CATEGORY_BROWSABLE);
        view.addDataScheme("https");
        packages.addIntentFilterForActivity(main(LINK_HANDLER), view);

        assertTrue(KioskController.hasBrowserEvidence(context, LINK_HANDLER));
        assertRefused(LINK_HANDLER);
    }

    @Test
    public void aCataloguedBrowserIsRefusedWithoutDeviceEvidence() {
        install(FIREFOX);
        assertFalse(KioskController.hasBrowserEvidence(context, FIREFOX));
        assertRefused(FIREFOX);
    }

    @Test
    public void aHostSpecificLinkHandlerIsNotABrowserAndStaysAValidTarget() {
        install(READER);
        IntentFilter ownSite = new IntentFilter(Intent.ACTION_VIEW);
        ownSite.addCategory(Intent.CATEGORY_DEFAULT);
        ownSite.addCategory(Intent.CATEGORY_BROWSABLE);
        ownSite.addDataScheme("https");
        ownSite.addDataAuthority("reader.example.com", null);
        packages.addIntentFilterForActivity(main(READER), ownSite);

        assertFalse(KioskController.hasBrowserEvidence(context, READER));
        assertFalse(KioskController.isRefusedTarget(context, READER, Set.of()));
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(
                KioskConfig.singleApp(READER), KioskController.resolveTarget(context, READER));
        assertTrue(validation.errors().toString(), validation.valid());
    }

    @Test
    public void thisAppIsNotCountedAsABrowser() {
        assertFalse(KioskController.hasBrowserEvidence(context, context.getPackageName()));
    }

    private void assertRefused(String packageName) {
        assertTrue(KioskController.isRefusedTarget(context, packageName, Set.of()));
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(
                KioskConfig.singleApp(packageName), KioskController.resolveTarget(context, packageName));
        assertFalse(validation.valid());
        assertEquals(List.of("target:essential-system-component"), validation.errors());
    }

    /** A user-installed, enabled package with a launcher entry point. */
    private void install(String packageName) {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.flags = ApplicationInfo.FLAG_INSTALLED;
        info.applicationInfo.enabled = true;
        packages.installPackage(info);
        IntentFilter launcher = new IntentFilter(Intent.ACTION_MAIN);
        launcher.addCategory(Intent.CATEGORY_LAUNCHER);
        packages.addIntentFilterForActivity(main(packageName), launcher);
    }

    private ComponentName main(String packageName) {
        ComponentName component = new ComponentName(packageName, packageName + ".Main");
        packages.addActivityIfNotPresent(component);
        return component;
    }
}
