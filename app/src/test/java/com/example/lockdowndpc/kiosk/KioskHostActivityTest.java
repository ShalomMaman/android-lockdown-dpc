package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.widget.FrameLayout;

import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadows.ShadowLooper;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The student kiosk screens, rendered: header modes, the immersive re-apply,
 * the keyboard resize, the offline page, and right-to-left versus
 * left-to-right layout including the {@code kiosk.locale} override.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32, qualifiers = "w1280dp-h800dp-land")
public class KioskHostActivityTest {
    private static final List<KioskSite> TWO = List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com/"));

    private Context context;

    @Before
    public void enableHost() {
        context = RuntimeEnvironment.getApplication();
        context.getPackageManager().setComponentEnabledSetting(
                new ComponentName(context, KioskHostActivity.class),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
    }

    private void store(List<KioskSite> sites, KioskPresentation presentation) {
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_mode", "MULTI_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_sites", KioskSites.encodeSites(sites))
                .commit());
        assertTrue(KioskConfigStore.writePresentation(context, presentation));
    }

    private static KioskPresentation look(KioskPresentation.SiteHeader header, String locale,
                                          List<KioskPresentation.Tile> tiles) {
        return new KioskPresentation(null, null, header, KioskPresentation.Corner.BOTTOM_END, "", false,
                tiles, locale);
    }

    private KioskHostActivity launch() {
        ActivityController<KioskHostActivity> controller =
                Robolectric.buildActivity(KioskHostActivity.class).setup();
        KioskHostActivity host = controller.get();
        layOut(host);
        return host;
    }

    private static void layOut(KioskHostActivity host) {
        int width = host.getResources().getDisplayMetrics().widthPixels;
        int height = host.getResources().getDisplayMetrics().heightPixels;
        host.root.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY));
        host.root.layout(0, 0, width, height);
    }

    private static View card(KioskHostActivity host, int index) {
        return ((ViewGroup) host.tileGrid.getChildAt(0)).getChildAt(index);
    }

    private static KioskHostActivity openFirst(KioskHostActivity host) {
        card(host, 0).performClick();
        ShadowLooper.idleMainLooper();
        layOut(host);
        return host;
    }

    private int dp(int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    @Test
    @Config(shadows = ResetStorage.class)
    public void nightlyClearClosesTheLivePageBeforeTouchingStorage() {
        store(TWO, new KioskPresentation(null, null, KioskPresentation.SiteHeader.COMPACT,
                KioskPresentation.Corner.BOTTOM_END, "", true, List.of(), ""));
        assertTrue(ManagementModeStore.selectLocal(context));
        ClassroomStore.recordFromProvisioning(context, null);
        try (ActivityController<KioskHostActivity> controller =
                     Robolectric.buildActivity(KioskHostActivity.class).setup()) {
            KioskHostActivity host = openFirst(controller.get());
            WebView previous = host.webView;
            assertNotNull(previous);
            assertEquals(0, KioskConfigStore.readLastSite(context));
            AtomicInteger storageCalls = new AtomicInteger();
            ResetStorage.beforeDelete = () -> {
                storageCalls.incrementAndGet();
                assertNull(previous.getParent());
                assertNull(host.webView);
                assertTrue(card(host, 0).isShown());
            };

            new SessionResetScheduler.SessionResetReceiver().onReceive(context,
                    new Intent(SessionResetScheduler.ACTION_NIGHTLY));

            assertEquals(1, storageCalls.get());
            assertEquals(-1, KioskConfigStore.readLastSite(context));
            card(host, 0).performClick();
            assertNull(host.webView);
        } finally {
            ResetStorage.beforeDelete = null;
        }
    }

    @Test
    public void aPendingClearKeepsASingleSiteClosedWhenTheHostStarts() {
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_mode", "SINGLE_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_site_url", TWO.get(0).url())
                .commit());
        assertTrue(ClassroomStore.recordSessionClearStarted(context));
        try (ActivityController<KioskHostActivity> controller =
                     Robolectric.buildActivity(KioskHostActivity.class).setup()) {
            KioskHostActivity host = controller.get();
            assertNull(host.webView);
            assertTrue(card(host, 0).isShown());
            card(host, 0).performClick();
            assertNull(host.webView);

            assertTrue(ClassroomStore.recordSessionCleared(context, 123L, "catch-up"));
            card(host, 0).performClick();
            assertNotNull(host.webView);
        }
    }

    @Implements(WebStorage.class)
    public static class ResetStorage {
        static Runnable beforeDelete;

        @Implementation
        protected static WebStorage getInstance() {
            beforeDelete.run();
            throw new IllegalStateException("test provider unavailable");
        }
    }

    @Test
    public void compactHeaderIsASlimBarAboveThePage() {
        store(TWO, look(KioskPresentation.SiteHeader.COMPACT, "", List.of()));
        KioskHostActivity host = openFirst(launch());

        assertEquals(View.VISIBLE, host.siteBar.getVisibility());
        assertEquals(dp(40), host.siteBar.getLayoutParams().height);
        assertEquals(dp(40), ((FrameLayout.LayoutParams) host.webContainer.getLayoutParams()).topMargin);
        assertEquals(View.GONE, host.floatingHome.getVisibility());
    }

    @Test
    public void autoHideHeaderSlidesAwayAndLeavesThePill() {
        store(TWO, look(KioskPresentation.SiteHeader.AUTO_HIDE, "", List.of()));
        KioskHostActivity host = openFirst(launch());

        assertEquals(View.VISIBLE, host.siteBar.getVisibility());
        assertEquals("the page gets the whole screen",
                0, ((FrameLayout.LayoutParams) host.webContainer.getLayoutParams()).topMargin);
        assertTrue(host.siteBar.getHeight() > 0);
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(Duration.ofSeconds(4));
        assertEquals(View.VISIBLE, host.headerPill.getVisibility());

        host.headerPill.performClick();
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(Duration.ofMillis(500));
        assertEquals(View.GONE, host.headerPill.getVisibility());
    }

    @Test
    public void hiddenHeaderLeavesOnlyAFloatingButtonInTheChosenCorner() {
        store(TWO, look(KioskPresentation.SiteHeader.HIDDEN, "", List.of()));
        KioskHostActivity host = openFirst(launch());

        assertEquals(View.GONE, host.siteBar.getVisibility());
        assertEquals(View.VISIBLE, host.floatingHome.getVisibility());
        assertEquals(Gravity.BOTTOM | Gravity.END,
                ((FrameLayout.LayoutParams) host.floatingHome.getLayoutParams()).gravity);
    }

    @Test
    public void aSingleSiteHasNoHeaderAtAll() {
        store(List.of(TWO.get(0)), look(KioskPresentation.SiteHeader.COMPACT, "", List.of()));
        KioskHostActivity host = launch();

        assertEquals(View.GONE, host.siteBar.getVisibility());
        assertEquals(View.GONE, host.floatingHome.getVisibility());
        assertEquals(View.VISIBLE, host.webView.getVisibility());
    }

    @Test
    public void theNavigationBarIsHiddenAgainOnFocus() {
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = launch();
        host.onWindowFocusChanged(true);
        WindowInsetsControllerCompat bars =
                WindowCompat.getInsetsController(host.getWindow(), host.getWindow().getDecorView());
        assertEquals(WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE,
                bars.getSystemBarsBehavior());
    }

    @Test
    public void theKeyboardResizesThePageSoLoginFieldsStayVisible() throws Exception {
        ActivityInfo info = context.getPackageManager().getActivityInfo(
                new ComponentName(context, KioskHostActivity.class), PackageManager.MATCH_DISABLED_COMPONENTS);
        assertEquals(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE,
                info.softInputMode & WindowManager.LayoutParams.SOFT_INPUT_MASK_ADJUST);
    }

    @Test
    public void aFailedLoadShowsTheFriendlyOfflinePage() {
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = openFirst(launch());
        Shadows.shadowOf(host.webView).getWebViewClient()
                .onReceivedError(host.webView, mainFrame("https://maakav-lemida.com/"), null);
        ShadowLooper.idleMainLooper();

        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
    }

    @Test
    @Config(qualifiers = "iw-w1280dp-h800dp-land")
    public void hebrewIsRightToLeftWithTheFirstTileOnTheRight() {
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = launch();

        assertEquals(View.LAYOUT_DIRECTION_RTL, host.root.getLayoutDirection());
        assertEquals("he", host.language());
        assertEquals("בחרו אתר", host.launcherTitle.getText().toString());
        assertTrue(card(host, 0).getLeft() > card(host, 1).getLeft());
    }

    @Test
    @Config(qualifiers = "iw-w1280dp-h800dp-land")
    public void theKioskLocaleOverridesTheDeviceAndUsesTranslatedLabels() {
        store(TWO, look(KioskPresentation.SiteHeader.AUTO_HIDE, "en", List.of(
                new KioskPresentation.Tile("", "", Map.of("en", "Learning Tracker")))));
        KioskHostActivity host = launch();

        assertEquals(View.LAYOUT_DIRECTION_LTR, host.root.getLayoutDirection());
        assertEquals("en", host.language());
        assertEquals("Choose a website", host.launcherTitle.getText().toString());
        assertTrue(card(host, 0).getLeft() < card(host, 1).getLeft());
        assertEquals("Learning Tracker", card(host, 0).getContentDescription().toString());
        // No translation for the second tile: its own label.
        assertEquals("קידום קריאה", card(host, 1).getContentDescription().toString());
    }

    @Test
    public void withoutALocalPinTheSettingsIconIsNotShown() {
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = launch();

        assertTrue(host.adminIcons.size() >= 4);
        for (android.widget.TextView icon : host.adminIcons) {
            assertEquals(View.GONE, icon.getVisibility());
        }
        // The student still sees the read-only network status.
        assertEquals(View.VISIBLE, host.networkStatus.getVisibility());
    }

    @Test
    @Config(qualifiers = "iw-w1280dp-h800dp-land")
    public void theSettingsIconNextToTheClockAsksForThePinFirst() {
        java.security.Provider keystore = new com.example.lockdowndpc.security.ShellPinProviderCallTest
                .TestKeyStoreProvider();
        java.security.Security.addProvider(keystore);
        try {
            assertTrue(android.provider.Settings.Global.putInt(context.getContentResolver(),
                    android.provider.Settings.Global.BOOT_COUNT, 1));
            assertTrue(com.example.lockdowndpc.policy.ManagementModeStore.selectLocal(context));
            assertTrue(com.example.lockdowndpc.security.AdminPinStore.setInitialPin(context, "123456"));
            store(TWO, KioskPresentation.DEFAULT);
            KioskHostActivity host = launch();

            android.widget.TextView icon = host.adminIcons.get(0);
            assertEquals(View.VISIBLE, icon.getVisibility());
            icon.performClick();
            ShadowLooper.idleMainLooper();

            android.app.Dialog prompt = org.robolectric.shadows.ShadowDialog.getLatestDialog();
            assertTrue(prompt.isShowing());
            assertEquals(View.LAYOUT_DIRECTION_RTL, prompt.getWindow().getDecorView().getLayoutDirection());
            assertTrue((prompt.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0);
            // Nothing is unlocked by opening the prompt.
            assertTrue(!com.example.lockdowndpc.security.AdminSession.isUnlocked());

            store(TWO, KioskPresentation.DEFAULT.withControls(new KioskPresentation.Controls(false, null, null)));
            host.onNewIntent(new android.content.Intent());
            assertEquals(View.GONE, icon.getVisibility());
            assertTrue(!prompt.isShowing());
        } finally {
            java.security.Security.removeProvider(keystore.getName());
            com.example.lockdowndpc.security.AdminSession.lock();
        }
    }

    private void network(boolean up) {
        android.net.ConnectivityManager connectivity = context.getSystemService(android.net.ConnectivityManager.class);
        Shadows.shadowOf(connectivity).setActiveNetworkInfo(up
                ? org.robolectric.shadows.ShadowNetworkInfo.newInstance(android.net.NetworkInfo.DetailedState.CONNECTED,
                        android.net.ConnectivityManager.TYPE_WIFI, 0, true, android.net.NetworkInfo.State.CONNECTED)
                : null);
        if (up) {
            android.net.NetworkCapabilities capabilities =
                    org.robolectric.shadows.ShadowNetworkCapabilities.newInstance();
            Shadows.shadowOf(capabilities).addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
            Shadows.shadowOf(connectivity).setNetworkCapabilities(connectivity.getActiveNetwork(), capabilities);
        }
    }

    @Test
    @Config(qualifiers = "iw-w1280dp-h800dp-land")
    public void startingWithoutANetworkShowsTheHebrewMessageAndRetriesWhenItReturns() {
        network(false);
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = openFirst(launch());

        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
        assertEquals(KioskOfflineState.Reason.NO_NETWORK, host.offlineState.reason());
        assertTrue(texts(host.offlineView).contains("אין חיבור לאינטרנט – קראו למורה"));
        // The header's read-only status says so too.
        host.onNetworkChanged();
        assertTrue(host.networkStatus.getText().toString().contains("אין רשת"));

        network(true);
        host.onNetworkChanged();
        ShadowLooper.idleMainLooper(2, java.util.concurrent.TimeUnit.SECONDS);
        // Reloading: the message stays until the page shows something.
        assertEquals(KioskOfflineState.Phase.LOADING, host.offlineState.phase());
        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
        Shadows.shadowOf(host.webView).getWebViewClient()
                .onPageCommitVisible(host.webView, "https://maakav-lemida.com/");
        assertEquals(View.GONE, host.offlineView.getVisibility());
    }

    @Test
    public void aServerErrorOnTheMainFrameShowsTheMessageButASignInPageDoesNot() {
        network(true);
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = openFirst(launch());
        android.webkit.WebViewClient client = Shadows.shadowOf(host.webView).getWebViewClient();

        client.onReceivedHttpError(host.webView, mainFrame("https://maakav-lemida.com/"),
                new android.webkit.WebResourceResponse("text/html", "utf-8", 401, "Unauthorized", Map.of(), null));
        assertEquals(View.GONE, host.offlineView.getVisibility());
        client.onReceivedHttpError(host.webView, mainFrame("https://maakav-lemida.com/"),
                new android.webkit.WebResourceResponse("text/html", "utf-8", 502, "Bad Gateway", Map.of(), null));
        ShadowLooper.idleMainLooper();
        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
        assertEquals(KioskOfflineState.Reason.HTTP_ERROR, host.offlineState.reason());
        // The WebView's own error page finishing underneath never hides the message.
        client.onPageFinished(host.webView, "https://maakav-lemida.com/");
        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
    }

    @Test
    public void aLoadThatShowsNothingTimesOutToTheMessage() {
        network(true);
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = openFirst(launch());
        assertEquals(KioskOfflineState.Phase.LOADING, host.offlineState.phase());

        ShadowLooper.idleMainLooper(KioskOfflineState.TIMEOUT_MILLIS + 1_000L, java.util.concurrent.TimeUnit.MILLISECONDS);

        assertEquals(View.VISIBLE, host.offlineView.getVisibility());
        assertEquals(KioskOfflineState.Reason.TIMEOUT, host.offlineState.reason());
    }

    @Test
    public void losingTheNetworkUnderAPageRaisesTheBannerAndKeepsThePage() {
        network(true);
        store(TWO, KioskPresentation.DEFAULT);
        KioskHostActivity host = openFirst(launch());
        Shadows.shadowOf(host.webView).getWebViewClient()
                .onPageCommitVisible(host.webView, "https://maakav-lemida.com/");
        assertEquals(KioskOfflineState.Phase.VISIBLE, host.offlineState.phase());

        network(false);
        host.onNetworkChanged();

        assertEquals(View.VISIBLE, host.offlineBanner.getVisibility());
        assertEquals(View.GONE, host.offlineView.getVisibility());
        network(true);
        host.onNetworkChanged();
        assertEquals(View.GONE, host.offlineBanner.getVisibility());
    }

    private static List<String> texts(ViewGroup group) {
        List<String> found = new java.util.ArrayList<>();
        for (int index = 0; index < group.getChildCount(); index++) {
            View child = group.getChildAt(index);
            if (child instanceof android.widget.TextView text) {
                found.add(text.getText().toString());
            }
        }
        return found;
    }

    private static WebResourceRequest mainFrame(String url) {
        return new WebResourceRequest() {
            @Override public Uri getUrl() {
                return Uri.parse(url);
            }

            @Override public boolean isForMainFrame() {
                return true;
            }

            @Override public boolean isRedirect() {
                return false;
            }

            @Override public boolean hasGesture() {
                return false;
            }

            @Override public String getMethod() {
                return "GET";
            }

            @Override public Map<String, String> getRequestHeaders() {
                return Map.of();
            }
        };
    }
}
