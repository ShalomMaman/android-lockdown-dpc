package com.example.lockdowndpc.kiosk;

import android.app.ActivityManager;
import android.app.ActivityOptions;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.http.SslError;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.TextUtils;
import android.text.format.DateFormat;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.PermissionRequest;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.WebBackForwardList;
import android.webkit.WebChromeClient;
import android.webkit.WebHistoryItem;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.classroom.RestingScreen;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.classroom.SchoolHoursScheduler;
import com.example.lockdowndpc.classroom.SessionClear;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AppLabelSanitizer;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The controlled HOME/launcher surface, active only while kiosk is enabled.
 *
 * <p>Responsibilities, in order of importance:
 *
 * <ol>
 *   <li>Never fall through to another launcher or browser. Anything that is not
 *       a healthy kiosk target renders the safe error state below.</li>
 *   <li>Hold lock task for the session, including after a reboot, because the
 *       system launches HOME and the kiosk HOME preference points here.</li>
 *   <li>For single-site, host a WebView whose navigation is confined to the
 *       configured origin by {@link KioskNavigationGuard}.</li>
 *   <li>For multi-site, show a launcher with one large card per configured site
 *       and open the chosen one in the same hardened WebView, confined to the
 *       union of every configured origin. The site header (compact, auto-hiding
 *       or a floating button, see {@link KioskPresentation.SiteHeader}) and the
 *       back gesture at a site's root return to the launcher; neither leaves the
 *       host.</li>
 *   <li>For single-app, launch exactly the configured, validated package, and
 *       stay reachable afterwards: the HOME key comes back here (see
 *       {@link KioskRecoveryPolicy}) and lands on the contained kiosk home, which
 *       is where the administrator gesture lives.</li>
 * </ol>
 *
 * <p>The student surface hides the navigation bar (useless in lock task) and,
 * unless the presentation keeps the read-only status bar, the status bar too.
 * Page dialogs never become system dialogs: alerts show as an in-app notice,
 * permission and location requests are denied.
 *
 * <p>The component is disabled in the manifest and enabled by
 * {@link KioskController} only while kiosk is active.
 */
public final class KioskHostActivity extends AppCompatActivity {

    private static final String TAG = "KioskHost";
    private static final long NOTICE_MILLIS = 4_500L;
    private static final long HEADER_HIDE_MILLIS = 3_000L;
    private static final long FADE_MILLIS = 180L;
    private static final long PAGE_DIALOG_INTERVAL_MILLIS = 3_000L;
    private static final int NO_SITE = -1;

    /**
     * A remote change to a locked kiosk brings this screen forward again; it
     * re-reads the stored sites, as on any return to the foreground.
     */
    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        siteChoiceInitialised = false;
        siteUrl = "";
        render();
    }

    private final AdminEntryGesture adminEntryGesture = new AdminEntryGesture();
    private final int[] rootLocation = new int[2];

    FrameLayout root;
    /** The site surface: the WebView, its progress line, offline page and header. */
    private FrameLayout siteView;
    FrameLayout webContainer;
    ProgressBar progress;
    LinearLayout offlineView;
    private Button offlineHome;
    LinearLayout siteBar;
    private TextView siteTitle;
    private TextView siteHome;
    View headerPill;
    TextView floatingHome;
    WebView webView;
    private ScrollView launcherView;
    TextView launcherTitle;
    private TextView battery;
    /**
     * Network status next to the battery. Read-only, except where
     * {@link KioskAdminControls#openWifiAvailable} turns it into the Wi-Fi button
     * (at all times) or {@link KioskAdminControls#offlineWifiAvailable} into the
     * "Connect to Wi-Fi" button (offline only).
     */
    TextView networkStatus;
    /** The same button on the offline screen; hidden unless it is offered. */
    TextView offlineWifiButton;
    /** Every settings icon on the screen; shown only where {@link KioskAdminControls#available}. */
    final List<TextView> adminIcons = new ArrayList<>();
    KioskAdminSheet adminSheet;
    private ConnectivityManager.NetworkCallback statusCallback;
    LinearLayout tileGrid;
    private LinearLayout errorView;
    private TextView errorMessage;
    private Button errorHome;
    private LinearLayout homeView;
    private TextView homeMessage;
    private TextView notice;
    /** "End lesson" on the tiles screen, and as a small pill over a kiosk with no tiles screen. */
    Button endLesson;
    TextView endLessonPill;
    /** The session reset count the WebView was created under; a newer one drops it. */
    private long webGeneration = -1L;
    /** A reset returns to the tiles, including in a kiosk that normally opens its only site. */
    private boolean sessionTiles;
    private Runnable stopWatchingSessionClear;
    /** Outside school hours: the calm "resting" screen in place of the sites. */
    LinearLayout restView;
    private TextView restNext;
    private boolean renderedResting;
    /** Between onResume and onPause. */
    private boolean resumed;

    /**
     * A kiosk host is resumed on its resting (or safe error) screen, not on
     * sites or app tiles. Read by the school-hours closing, which counts only
     * once this is confirmed ({@link KioskController}).
     */
    private static volatile boolean closedScreenResumed;
    /** A kiosk host is resumed, on any of its screens. */
    private static volatile boolean hostResumed;
    /** How many Device Guard activities are resumed (any screen of this app). */
    private static final java.util.concurrent.atomic.AtomicInteger OWN_RESUMED =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final java.util.concurrent.atomic.AtomicBoolean OWN_WATCHED =
            new java.util.concurrent.atomic.AtomicBoolean();

    /** Whether a kiosk host is resumed on its resting or safe error screen. */
    static boolean closedScreenInFront() {
        return closedScreenResumed;
    }

    /** Whether a kiosk host is resumed, on any of its screens. */
    static boolean hostInFront() {
        return hostResumed;
    }

    /** Whether any Device Guard screen is resumed (watched once a kiosk host exists). */
    static boolean ownScreenInFront() {
        return OWN_RESUMED.get() > 0;
    }

    /** Robolectric shares statics between tests: forget screens left resumed. */
    static void resetScreensForTesting() {
        closedScreenResumed = false;
        hostResumed = false;
        OWN_RESUMED.set(0);
    }

    /** Robolectric: what the closing check reads of the screens in front. */
    static void setScreensForTesting(boolean closedScreen, boolean host, int ownResumed) {
        closedScreenResumed = closedScreen;
        hostResumed = host;
        OWN_RESUMED.set(ownResumed);
    }

    /** The End Lesson confirmation and a page's confirmation, while they may be showing. */
    private AlertDialog endLessonDialog;
    private AlertDialog pageConfirm;
    /** Whether the last render pass drew the closed (resting or safe error) screen. */
    private boolean renderedClosed;

    private boolean closedRendered() {
        return renderedResting || !renderedUsable;
    }

    /**
     * Whether a dialog or another window is over this screen: one of its own
     * dialogs, or anything else that holds the window focus.
     */
    boolean screenCovered() {
        return showing(endLessonDialog) || showing(pageConfirm) || adminSheet.showing() || !hasWindowFocus();
    }

    private static boolean showing(android.app.Dialog dialog) {
        return dialog != null && dialog.isShowing();
    }

    /**
     * Entering the closed state: nothing opened over the sites (the End
     * Lesson confirmation, a page's confirmation, the administrator sheet)
     * stays over the resting screen.
     */
    private void dismissOverlays() {
        for (AlertDialog dialog : new AlertDialog[]{endLessonDialog, pageConfirm}) {
            if (showing(dialog)) {
                // Cancelled, not confirmed: a page's confirmation is answered "no".
                dialog.cancel();
            }
        }
        endLessonDialog = null;
        pageConfirm = null;
        adminSheet.dismiss();
    }

    /**
     * The closed screen counts as shown only while this host is resumed on it
     * with nothing over it; otherwise a pending closing keeps its retry armed.
     */
    private void noteClosedScreen() {
        closedScreenResumed = resumed && closedRendered() && !screenCovered();
    }

    /**
     * A closing waits only for this screen to be confirmed shown: confirm it
     * now (on resume, or when this screen turns to resting) rather than at the
     * retry alarm. Any other problem waits for its retry, so this never loops
     * with the host's start.
     */
    private void confirmClosingIfPending() {
        if (closedScreenResumed
                && KioskController.CLOSE_HOST_UNCONFIRMED.equals(SchoolHoursScheduler.pendingProblem(this))) {
            SchoolHoursScheduler.onChange(this, null);
        }
    }

    private void watchOwnScreens() {
        if (!OWN_WATCHED.compareAndSet(false, true)) {
            return;
        }
        getApplication().registerActivityLifecycleCallbacks(new android.app.Application.ActivityLifecycleCallbacks() {
            @Override public void onActivityResumed(android.app.Activity activity) {
                OWN_RESUMED.incrementAndGet();
            }
            @Override public void onActivityPaused(android.app.Activity activity) {
                OWN_RESUMED.updateAndGet(count -> Math.max(0, count - 1));
            }
            @Override public void onActivityCreated(android.app.Activity activity, Bundle state) {}
            @Override public void onActivityStarted(android.app.Activity activity) {}
            @Override public void onActivityStopped(android.app.Activity activity) {}
            @Override public void onActivitySaveInstanceState(android.app.Activity activity, Bundle state) {}
            @Override public void onActivityDestroyed(android.app.Activity activity) {}
        });
    }

    private KioskIconLoader icons;
    private KioskPresentation presentation = KioskPresentation.DEFAULT;

    /** Where the WebView may navigate: one origin, or the multi-site containment set. */
    private List<KioskOrigin> allowedOrigins = List.of();
    /** {@code kiosk.navigation}: "open" lets the WebView reach any HTTPS address. */
    private KioskNavigation navigation = KioskNavigation.SITES;
    /** Whether {@link KioskWebCompat} runs at document start in this WebView, else on each page start. */
    private boolean webCompatAtDocumentStart;
    private String siteUrl = "";
    /** Set when a load replaced the site; its history is dropped once the page lands. */
    private boolean clearHistoryOnLoad;
    /** The mode the last render pass drew, and whether its configuration was usable. */
    private KioskMode renderedMode = KioskMode.OFF;
    private boolean renderedUsable;
    /** Whether the open site has a way back to the tiles (more than one site). */
    private boolean siteHasHome;
    /** The multi-site tile this host has open, or {@link #NO_SITE} for the launcher. */
    private int openSite = NO_SITE;
    private boolean siteChoiceInitialised;
    /** Whether this host instance has already started its single-app target. */
    private boolean targetLaunched;
    /** The package {@link #targetLaunched} refers to; a new target is launched afresh. */
    private String launchedTarget = "";
    private boolean lockTaskRequested;
    /** Whether the site surface shows content, is loading, or shows the "no internet" message. */
    final KioskOfflineState offlineState = new KioskOfflineState();
    private TextView offlineBody;
    private TextView offlineStatus;
    /** A page is up but the network went away: a small, persistent indicator over it. */
    TextView offlineBanner;
    private FrameLayout singleSiteWifiStrip;
    TextView singleSiteWifiButton;
    /** The configured site the WebView last loaded. */
    private String loadedSite = "";
    private float edgeSwipeStartY = -1f;

    private final BroadcastReceiver batteryReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            showBattery(intent);
        }
    };

    /**
     * Resources in the kiosk language: {@link KioskPresentation#locale()} when
     * the policy sets one, else the app's own (device or console choice). Every
     * string, the layout direction and the clock format come from here.
     */
    private Context strings;
    private String stringsLocale = "";
    private TextView clock;
    private TextView date;

    private String str(int id, Object... args) {
        return args.length == 0 ? strings.getString(id) : strings.getString(id, args);
    }

    /** The kiosk language as a BCP-47 base tag: "he", "en". */
    String language() {
        String tag = strings.getResources().getConfiguration().getLocales().get(0).getLanguage();
        return "iw".equals(tag) ? "he" : tag;
    }

    private Locale kioskLocale() {
        return strings.getResources().getConfiguration().getLocales().get(0);
    }

    private void bindStrings(String override) {
        stringsLocale = override;
        if (override.isEmpty()) {
            strings = this;
            return;
        }
        Configuration configuration = new Configuration(getResources().getConfiguration());
        Locale locale = Locale.forLanguageTag(override);
        configuration.setLocale(locale);
        configuration.setLayoutDirection(locale);
        strings = createConfigurationContext(configuration);
    }

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            updateClock();
            if (renderedResting != (renderedUsable && restingNow())) {
                // School hours began or ended while this screen was showing.
                render();
                noteClosedScreen();
                confirmClosingIfPending();
            }
            if (clock != null) {
                clock.postDelayed(this, 10_000L);
            }
        }
    };

    /** A clock and date in the kiosk language and its 12/24-hour convention. */
    private void updateClock() {
        if (clock == null) {
            return;
        }
        Locale locale = kioskLocale();
        java.util.Date now = new java.util.Date();
        String time = DateFormat.getBestDateTimePattern(locale,
                DateFormat.is24HourFormat(this) ? "Hm" : "hm");
        clock.setText(new java.text.SimpleDateFormat(time, locale).format(now));
        date.setText(new java.text.SimpleDateFormat(
                DateFormat.getBestDateTimePattern(locale, "EEEEdMMMM"), locale).format(now));
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        watchOwnScreens();
        bindStrings(KioskConfigStore.readPresentation(this).locale());
        icons = new KioskIconLoader(getCacheDir());
        buildViews();
        adminSheet = new KioskAdminSheet(this, strings, root.getLayoutDirection(), this::showNotice,
                () -> startActivity(KioskAdminEntry.consoleIntent(this, KioskAdminEntry.SOURCE_KIOSK_SETTINGS)));
        // A paused or stopped host can still hold a live page. Watch until destruction.
        stopWatchingSessionClear = ClassroomStore.watchSessionClearStart(this, this::closeSessionPage);
        SessionResetScheduler.catchUpPending(this);
        // Back is handled through the dispatcher rather than by overriding
        // onBackPressed: at targetSdk 33+ that override is no longer invoked for
        // a back *gesture*. The callback is permanently enabled, so back is
        // always consumed here.
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                boolean siteOpen = webView != null
                        && siteView.getVisibility() == View.VISIBLE
                        && webView.getVisibility() == View.VISIBLE;
                switch (KioskRecoveryPolicy.backAction(
                        renderedMode, siteOpen, siteOpen && !offlineState.offline() && webView.canGoBack())) {
                    case GO_BACK -> goBackWithinOrigin();
                    case SHOW_LAUNCHER -> returnToLauncher();
                    default -> {
                        // Swallowed. Back never leaves the host.
                    }
                }
            }
        });
        // After a reboot the system starts HOME, which is this activity while
        // kiosk is active. Re-asserting here is what returns the device to its
        // configured target without any administrator interaction.
        KioskController.restoreAfterBootOnce(this);
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        hostResumed = true;
        render();
        clock.removeCallbacks(tick);
        tick.run();
        noteClosedScreen();
        confirmClosingIfPending();
        try {
            showBattery(ContextCompat.registerReceiver(this, batteryReceiver,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED));
        } catch (RuntimeException exception) {
            Log.w(TAG, "Battery state unavailable: " + exception.getClass().getSimpleName());
        }
        watchNetworkStatus();
    }

    @Override
    protected void onPause() {
        resumed = false;
        hostResumed = false;
        closedScreenResumed = false;
        clock.removeCallbacks(tick);
        // The sheet never outlives the screen it was opened on, nor its session.
        adminSheet.dismiss();
        stopNetworkStatus();
        // Nothing reloads behind a screen that is off or covered; onResume re-arms.
        stopOfflineTimers();
        try {
            unregisterReceiver(batteryReceiver);
        } catch (RuntimeException ignored) {
            // Not registered.
        }
        // Logins survive a restart or reboot: cookies are written to disk now
        // rather than on the WebView's own schedule.
        if (webView != null) {
            CookieManager.getInstance().flush();
        }
        super.onPause();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            applySystemBars();
        }
        // A dialog or another window came or went: the closing is confirmed
        // only once the closed screen has the focus again.
        noteClosedScreen();
        if (hasFocus) {
            confirmClosingIfPending();
        }
    }

    /** Re-derives the whole screen from stored kiosk state. Safe to call again. */
    private void render() {
        if (ClassroomStore.isSessionClearPending(this)) {
            sessionTiles = true;
        }
        KioskConfigStore.Settings settings = KioskConfigStore.read(this);
        navigation = settings.config().navigation();
        presentation = KioskConfigStore.readPresentation(this);
        updateAdminIcons();
        if (!presentation.locale().equals(stringsLocale)) {
            // The kiosk language changed while this screen existed: rebuild it
            // in the new language and direction.
            recreate();
            return;
        }
        // The hold, or an owed restore with no open window, comes only from an offline
        // administrator window of a remote device, so it is honoured on its own, even
        // when the remote-mode marker cannot be read or the hold was not saved.
        boolean relockHold = com.example.lockdowndpc.policy.AdminRelockFloor.hostMustHold(this);
        if (relockHold && (!KioskConfigStore.isContainmentState(settings.state())
                || Boolean.FALSE.equals(com.example.lockdowndpc.policy.RemotePolicyRuntime.cachedKioskRecovery()))) {
            // The strict local floor after an offline administrator window: the
            // committed kiosk cannot be shown yet, so the host stays contained.
            renderedUsable = false;
            if (!renderedClosed) {
                renderedClosed = true;
                dismissOverlays();
            }
            showError(str(R.string.remote_policy_unavailable));
            enterLockTask();
            return;
        }
        if (!relockHold && (settings.state() == KioskState.OFF || settings.state() == KioskState.ARMED)) {
            // Kiosk was turned off by an authenticated administrator while this
            // screen was in the background. Release and step aside. Never while the
            // relock floor holds the host.
            RestingScreen.restoreTimeout(this);
            renderedResting = false;
            releaseLockTask();
            finish();
            return;
        }
        if (ManagementModeStore.hasCommittedRemoteIntent(this)) {
            // A remote kiosk holds the device only while kiosk-off can run (the gate,
            // a healthy converged journal and a recovery verifier). The answer comes
            // from the policy thread, never waited for on this one.
            Boolean recoverable = com.example.lockdowndpc.policy.RemotePolicyRuntime.cachedKioskRecovery();
            if (recoverable == null) {
                checkRemoteRecovery();
            } else if (!recoverable) {
                releaseLockTask();
                renderedUsable = false;
                if (!renderedClosed) {
                    renderedClosed = true;
                    dismissOverlays();
                }
                showError(str(R.string.remote_policy_unavailable));
                return;
            }
        }

        enterLockTask();

        if (webView != null && webGeneration != ClassroomStore.readSessionGeneration(this)) {
            // The site data was cleared (the nightly reset) while this screen
            // existed: no page from before it may survive in memory.
            dropWebView();
        }

        // App tiles are re-checked here too: an app that became a browser, or
        // was uninstalled, faults the kiosk instead of opening.
        KioskConfigValidator.Validation validation = KioskController.validate(this, settings.config());
        if (!validation.valid()) {
            if (KioskController.reportFault(this, String.join(", ", validation.errors())).allowed()) {
                // Newly faulted: an opening this holds back is reported, and
                // its retry stays armed, rather than waiting for the next change.
                SchoolHoursScheduler.onChange(this, null);
            }
        }
        if (targetLaunched && !settings.config().targetPackage().equals(launchedTarget)) {
            // The pinned app changed: launch the new one instead of the recovery home.
            targetLaunched = false;
        }
        boolean usable = validation.valid() && settings.state() != KioskState.FAULT;
        KioskMode mode = settings.config().mode();
        renderedMode = mode;
        renderedUsable = usable;
        applySystemBars();
        applyWindowBrightness();
        renderedResting = usable && restingNow();
        boolean wasClosed = renderedClosed;
        renderedClosed = closedRendered();
        if (renderedClosed && !wasClosed) {
            dismissOverlays();
        }
        if (renderedResting) {
            // Outside school hours the sites and app tiles are closed and the
            // screen turns off sooner; an administrator PIN opens an override.
            RestingScreen.shortenTimeout(this);
            showRest();
            return;
        }
        RestingScreen.restoreTimeout(this);
        restView.setVisibility(View.GONE);
        switch (KioskRecoveryPolicy.surfaceFor(mode, usable, targetLaunched)) {
            case SITE -> {
                if (sessionTiles) {
                    List<KioskOrigin> origins = validation.allowedOrigins();
                    KioskSite site = new KioskSite(validation.origin().host(), validation.normalizedSiteUrl());
                    showLauncher(new KioskSites.Normalized(List.of(site), origins, List.of(), origins));
                } else {
                    showSite(validation.normalizedSiteUrl(), validation.allowedOrigins(), "", false);
                }
            }
            case SITE_LAUNCHER -> showMultiSite(validation.sites());
            case LAUNCH_TARGET -> launchTarget(settings.config().targetPackage());
            case RECOVERY_HOME -> showKioskHome(settings.config().targetPackage());
            default -> showError(errorTextFor(mode, usable));
        }
    }

    private boolean recoveryCheckRunning;

    /** Asks the policy thread once whether kiosk-off can run, then renders again. */
    private void checkRemoteRecovery() {
        if (recoveryCheckRunning) {
            return;
        }
        recoveryCheckRunning = true;
        Context app = getApplicationContext();
        new Thread(() -> {
            try {
                com.example.lockdowndpc.policy.RemotePolicyRuntime.kioskRecoveryAvailable(app);
            } catch (RuntimeException unavailable) {
                // The cache stays empty; the next render asks again.
            }
            runOnUiThread(() -> {
                recoveryCheckRunning = false;
                if (!isFinishing() && com.example.lockdowndpc.policy.RemotePolicyRuntime.cachedKioskRecovery() != null) {
                    render();
                }
            });
        }).start();
    }

    /**
     * Hides the navigation bar, which has nothing to offer in lock task, and the
     * status bar unless the presentation keeps its read-only clock and battery.
     * A swipe from the edge shows them briefly.
     */
    private void applySystemBars() {
        WindowInsetsControllerCompat bars =
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        bars.setSystemBarsBehavior(WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        bars.hide(WindowInsetsCompat.Type.navigationBars());
        if (presentation.statusBarEnabled(renderedMode)) {
            bars.show(WindowInsetsCompat.Type.statusBars());
        } else {
            bars.hide(WindowInsetsCompat.Type.statusBars());
        }
    }

    private String errorTextFor(KioskMode mode, boolean usable) {
        if (usable) {
            return str(R.string.kiosk_host_not_configured);
        }
        return mode == KioskMode.SINGLE_SITE || mode == KioskMode.MULTI_SITE
                ? str(R.string.kiosk_host_site_unavailable)
                : str(R.string.kiosk_host_target_unavailable);
    }

    /**
     * Counts administrator corner taps without consuming them, on every surface
     * of this activity, and drives the auto-hiding site header: a touch near the
     * top keeps it up, and a swipe down from the top edge brings it back.
     */
    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        if (root != null) {
            root.getLocationInWindow(rootLocation);
            float x = event.getX() - rootLocation[0];
            float y = event.getY() - rootLocation[1];
            if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                boolean rightToLeft = root.getLayoutDirection() == View.LAYOUT_DIRECTION_RTL;
                if (AdminEntryCorner.contains(x, y, root.getWidth(), dp(AdminEntryCorner.SIZE_DP), rightToLeft)) {
                    onAdminCornerTap();
                }
                edgeSwipeStartY = y <= dp(24) ? y : -1f;
                if (autoHideActive() && siteBar.getTranslationY() == 0f && y <= siteBar.getHeight() + dp(16)) {
                    scheduleHeaderHide();
                }
            } else if (event.getActionMasked() == MotionEvent.ACTION_MOVE
                    && edgeSwipeStartY >= 0f && y - edgeSwipeStartY > dp(40) && autoHideActive()) {
                edgeSwipeStartY = -1f;
                showHeader();
            }
        }
        return super.dispatchTouchEvent(event);
    }

    private void onAdminCornerTap() {
        if (!adminEntryGesture.onTap(SystemClock.elapsedRealtime())) {
            return;
        }
        AuditLog.append(this, AuditEvent.KIOSK_ADMIN_ENTRY, str(R.string.audit_kiosk_admin_entry));
        startActivity(KioskAdminEntry.consoleIntent(this, KioskAdminEntry.SOURCE_KIOSK_GESTURE));
    }

    @Override
    protected void onDestroy() {
        closedScreenResumed = false;
        if (stopWatchingSessionClear != null) {
            stopWatchingSessionClear.run();
        }
        stopOfflineTimers();
        if (icons != null) {
            icons.shutdown();
        }
        if (webView != null) {
            webContainer.removeView(webView);
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    // ------------------------------------------------------------------ theme

    private boolean night() {
        return (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
    }

    private int surfaceColor() {
        return night() ? Color.parseColor("#121418") : Color.parseColor("#F4F6FB");
    }

    private int onSurfaceColor() {
        return night() ? Color.parseColor("#E8EAF0") : Color.parseColor("#1B1F2A");
    }

    private int mutedColor() {
        return night() ? Color.parseColor("#A9AFBC") : Color.parseColor("#5A6070");
    }

    private static final int BAR_COLOR = Color.parseColor("#174EA6");

    // ------------------------------------------------------------------ views

    private void buildViews() {
        root = new FrameLayout(this);
        root.setBackgroundColor(surfaceColor());
        // The direction follows the *resolved* strings, not the system locale,
        // so the administrator corner stays on the side the text starts from.
        root.setLayoutDirection(strings.getResources().getBoolean(R.bool.use_rtl_layout)
                ? View.LAYOUT_DIRECTION_RTL
                : View.LAYOUT_DIRECTION_LTR);
        setContentView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        buildSiteView();
        buildLauncher();
        buildErrorView();
        buildHomeView();
        buildRestView();

        notice = new TextView(this);
        notice.setVisibility(View.GONE);
        notice.setGravity(Gravity.CENTER);
        notice.setTextColor(Color.WHITE);
        notice.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f);
        notice.setPaddingRelative(dp(28), dp(16), dp(28), dp(16));
        GradientDrawable bubble = new GradientDrawable();
        bubble.setColor(Color.parseColor("#E6202533"));
        bubble.setCornerRadius(dp(28));
        notice.setBackground(bubble);
        // A blocked link appears in place with no focus change, so a screen
        // reader is told to read it rather than being left silent.
        notice.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        FrameLayout.LayoutParams noticeParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        noticeParams.setMargins(dp(24), dp(24), dp(24), dp(32));
        root.addView(notice, noticeParams);
    }

    private void buildSiteView() {
        siteView = new FrameLayout(this);
        siteView.setVisibility(View.GONE);

        webContainer = new FrameLayout(this);
        siteView.addView(webContainer, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // The corner includes its last coordinate on both axes.
        int cornerInset = dp(AdminEntryCorner.SIZE_DP) + 1;
        singleSiteWifiStrip = new FrameLayout(this);
        singleSiteWifiStrip.setBackgroundColor(BAR_COLOR);
        singleSiteWifiStrip.setVisibility(View.GONE);
        siteView.addView(singleSiteWifiStrip, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, cornerInset, Gravity.TOP));

        singleSiteWifiButton = text(str(R.string.kiosk_open_wifi_entry_online), 16f, Color.WHITE, true);
        singleSiteWifiButton.setGravity(Gravity.CENTER);
        singleSiteWifiButton.setEnabled(false);
        singleSiteWifiButton.setOnClickListener(view -> openOfflineWifi());
        FrameLayout.LayoutParams wifiButton = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.TOP | Gravity.START);
        wifiButton.setMarginStart(cornerInset);
        singleSiteWifiStrip.addView(singleSiteWifiButton, wifiButton);

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        progress.setIndeterminate(false);
        progress.setProgressTintList(ColorStateList.valueOf(Color.parseColor("#4C8DF6")));
        progress.setProgressBackgroundTintList(ColorStateList.valueOf(Color.TRANSPARENT));
        progress.setVisibility(View.GONE);
        siteView.addView(progress, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(4), Gravity.TOP));

        offlineView = new LinearLayout(this);
        offlineView.setOrientation(LinearLayout.VERTICAL);
        offlineView.setGravity(Gravity.CENTER);
        offlineView.setBackgroundColor(surfaceColor());
        offlineView.setPaddingRelative(dp(32), dp(32), dp(32), dp(32));
        offlineView.setVisibility(View.GONE);
        offlineView.setClickable(true);
        TextView offlineGlyph = text(str(R.string.kiosk_glyph_offline), 64f, onSurfaceColor(), false);
        offlineView.addView(offlineGlyph);
        TextView offlineTitle = text(str(R.string.kiosk_offline_title), 30f, onSurfaceColor(), true);
        offlineTitle.setPaddingRelative(0, dp(16), 0, dp(8));
        offlineView.addView(offlineTitle);
        offlineBody = text(str(R.string.kiosk_offline_body), 20f, mutedColor(), false);
        offlineBody.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        offlineBody.setPaddingRelative(0, 0, 0, dp(12));
        offlineView.addView(offlineBody);
        offlineStatus = text("", 18f, mutedColor(), false);
        offlineStatus.setPaddingRelative(0, 0, 0, dp(28));
        offlineView.addView(offlineStatus);
        Button retry = bigButton(str(R.string.kiosk_try_again), BAR_COLOR);
        retry.setOnClickListener(view -> handle(offlineState.retryRequested(hasNetwork())));
        offlineView.addView(retry);
        offlineHome = bigButton(str(R.string.kiosk_sites_home), Color.parseColor("#5A6070"));
        offlineHome.setOnClickListener(view -> returnToLauncher());
        LinearLayout.LayoutParams homeParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        homeParams.topMargin = dp(16);
        offlineView.addView(offlineHome, homeParams);
        offlineView.addView(adminIcon(28f, mutedColor(), true), adminIconParams());
        offlineWifiButton = text(str(R.string.kiosk_battery_line, str(R.string.kiosk_glyph_offline),
                str(R.string.kiosk_offline_wifi_open)), 20f, mutedColor(), false);
        offlineWifiButton.setGravity(Gravity.CENTER);
        offlineWifiButton.setPaddingRelative(dp(16), dp(8), dp(16), dp(8));
        offlineWifiButton.setMinHeight(dp(48));
        offlineWifiButton.setBackground(outline(mutedColor()));
        offlineWifiButton.setVisibility(View.GONE);
        offlineWifiButton.setOnClickListener(view -> openOfflineWifi());
        offlineView.addView(offlineWifiButton, adminIconParams());
        siteView.addView(offlineView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        offlineBanner = text(str(R.string.kiosk_battery_line, str(R.string.kiosk_glyph_offline),
                str(R.string.kiosk_offline_banner)), 16f, Color.WHITE, true);
        offlineBanner.setGravity(Gravity.CENTER);
        offlineBanner.setPaddingRelative(dp(16), dp(8), dp(16), dp(8));
        GradientDrawable bannerShape = new GradientDrawable();
        bannerShape.setColor(Color.parseColor("#E6B3261E"));
        bannerShape.setCornerRadius(dp(20));
        offlineBanner.setBackground(bannerShape);
        offlineBanner.setElevation(dp(8));
        offlineBanner.setVisibility(View.GONE);
        offlineBanner.setOnClickListener(view -> openOfflineWifi());
        offlineBanner.setClickable(false);
        offlineBanner.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        FrameLayout.LayoutParams bannerParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        bannerParams.topMargin = dp(64);
        siteView.addView(offlineBanner, bannerParams);

        siteBar = new LinearLayout(this);
        siteBar.setOrientation(LinearLayout.HORIZONTAL);
        siteBar.setGravity(Gravity.CENTER_VERTICAL);
        siteBar.setBackgroundColor(BAR_COLOR);
        siteBar.setElevation(dp(4));
        siteBar.setVisibility(View.GONE);
        siteTitle = new TextView(this);
        siteTitle.setTextColor(Color.WHITE);
        siteTitle.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        siteTitle.setSingleLine(true);
        siteTitle.setEllipsize(TextUtils.TruncateAt.END);
        siteBar.addView(siteTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        siteBar.addView(adminIcon(20f, Color.WHITE), new LinearLayout.LayoutParams(
                dp(48), ViewGroup.LayoutParams.MATCH_PARENT));
        // The way back to the tiles sits at the end of the bar, away from the
        // administrator corner at the start.
        siteHome = new TextView(this);
        siteHome.setTextColor(Color.WHITE);
        siteHome.setGravity(Gravity.CENTER);
        siteHome.setContentDescription(str(R.string.kiosk_sites_home));
        siteHome.setOnClickListener(view -> returnToLauncher());
        siteBar.addView(siteHome, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));
        siteView.addView(siteBar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP));

        headerPill = new View(this);
        GradientDrawable pill = new GradientDrawable();
        pill.setColor(Color.parseColor("#80174EA6"));
        pill.setCornerRadius(dp(8));
        headerPill.setBackground(pill);
        headerPill.setContentDescription(str(R.string.kiosk_show_header));
        headerPill.setVisibility(View.GONE);
        headerPill.setOnClickListener(view -> showHeader());
        FrameLayout.LayoutParams pillParams = new FrameLayout.LayoutParams(dp(96), dp(14),
                Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        pillParams.topMargin = dp(6);
        siteView.addView(headerPill, pillParams);

        floatingHome = new TextView(this);
        floatingHome.setText(str(R.string.kiosk_glyph_sites));
        floatingHome.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28f);
        floatingHome.setTextColor(Color.WHITE);
        floatingHome.setGravity(Gravity.CENTER);
        floatingHome.setAlpha(0.75f);
        floatingHome.setElevation(dp(6));
        floatingHome.setContentDescription(str(R.string.kiosk_sites_home));
        GradientDrawable round = new GradientDrawable();
        round.setShape(GradientDrawable.OVAL);
        round.setColor(BAR_COLOR);
        floatingHome.setBackground(round);
        floatingHome.setVisibility(View.GONE);
        floatingHome.setOnClickListener(view -> returnToLauncher());
        siteView.addView(floatingHome, new FrameLayout.LayoutParams(dp(64), dp(64)));

        // A kiosk with no tiles screen (one site) has nowhere else for "End lesson".
        endLessonPill = text(str(R.string.kiosk_end_lesson), 14f, Color.WHITE, true);
        endLessonPill.setAlpha(0.8f);
        endLessonPill.setPaddingRelative(dp(14), dp(8), dp(14), dp(8));
        GradientDrawable pillShape = new GradientDrawable();
        pillShape.setColor(Color.parseColor("#CC5A6070"));
        pillShape.setCornerRadius(dp(18));
        endLessonPill.setBackground(pillShape);
        endLessonPill.setVisibility(View.GONE);
        armEndLesson(endLessonPill);
        FrameLayout.LayoutParams endPillParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.START);
        endPillParams.setMargins(dp(16), dp(16), dp(16), dp(16));
        siteView.addView(endLessonPill, endPillParams);

        root.addView(siteView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void buildLauncher() {
        launcherView = new ScrollView(this);
        launcherView.setFillViewport(true);
        launcherView.setVisibility(View.GONE);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPaddingRelative(dp(32), dp(28), dp(32), dp(32));

        // Header: a large clock and the date, in-app so they show even with the
        // status bar hidden, the battery level, then the kiosk title.
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout time = new LinearLayout(this);
        time.setOrientation(LinearLayout.VERTICAL);
        clock = text("", 64f, onSurfaceColor(), false);
        clock.setGravity(Gravity.START);
        clock.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL));
        time.addView(clock);
        date = text("", 22f, mutedColor(), false);
        date.setGravity(Gravity.START);
        time.addView(date);
        updateClock();
        header.addView(time, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        // The settings icon sits next to the clock; it asks for the administrator PIN.
        TextView settings = adminIcon(28f, mutedColor(), true);
        LinearLayout.LayoutParams settingsParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        settingsParams.gravity = Gravity.CENTER_VERTICAL;
        settingsParams.setMarginStart(dp(16));
        header.addView(settings, settingsParams);
        header.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));
        networkStatus = text("", 20f, mutedColor(), false);
        networkStatus.setGravity(Gravity.CENTER);
        networkStatus.setOnClickListener(view -> openOfflineWifi());
        networkStatus.setClickable(false);
        LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statusParams.gravity = Gravity.CENTER_VERTICAL;
        statusParams.setMarginEnd(dp(20));
        header.addView(networkStatus, statusParams);
        battery = text("", 20f, mutedColor(), false);
        battery.setVisibility(View.GONE);
        header.addView(battery, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        content.addView(header, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        launcherTitle = text("", 34f, onSurfaceColor(), true);
        launcherTitle.setGravity(Gravity.CENTER);
        launcherTitle.setPaddingRelative(0, dp(28), 0, dp(24));
        content.addView(launcherTitle, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        tileGrid = new LinearLayout(this);
        tileGrid.setOrientation(LinearLayout.VERTICAL);
        content.addView(tileGrid, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Below the tiles, out of the way: a long press, then a confirmation.
        endLesson = bigButton(str(R.string.kiosk_end_lesson), Color.parseColor("#5A6070"));
        endLesson.setVisibility(View.GONE);
        armEndLesson(endLesson);
        LinearLayout.LayoutParams endParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        endParams.gravity = Gravity.CENTER_HORIZONTAL;
        endParams.topMargin = dp(28);
        content.addView(endLesson, endParams);
        launcherView.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(launcherView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void buildErrorView() {
        int padding = dp(32);
        errorView = new LinearLayout(this);
        errorView.setOrientation(LinearLayout.VERTICAL);
        errorView.setGravity(Gravity.CENTER);
        errorView.setPaddingRelative(padding, padding, padding, padding);
        errorView.addView(text(str(R.string.kiosk_host_error_title), 28f, onSurfaceColor(), true));
        errorMessage = text("", 20f, mutedColor(), false);
        errorMessage.setPaddingRelative(0, dp(12), 0, dp(24));
        errorMessage.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        errorView.addView(errorMessage);
        Button retry = bigButton(str(R.string.kiosk_try_again), BAR_COLOR);
        retry.setOnClickListener(view -> {
            // Forget the loaded address so a retry really loads the site again.
            siteUrl = "";
            render();
        });
        errorView.addView(retry);
        // A failed tile must not strand a student while the other tiles still work.
        errorHome = bigButton(str(R.string.kiosk_sites_home), Color.parseColor("#5A6070"));
        errorHome.setVisibility(View.GONE);
        errorHome.setOnClickListener(view -> returnToLauncher());
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(16);
        errorView.addView(errorHome, params);
        errorView.addView(adminIcon(28f, mutedColor(), true), adminIconParams());
        root.addView(errorView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void buildHomeView() {
        int padding = dp(32);
        homeView = new LinearLayout(this);
        homeView.setOrientation(LinearLayout.VERTICAL);
        homeView.setGravity(Gravity.CENTER);
        homeView.setPaddingRelative(padding, padding, padding, padding);
        homeView.setVisibility(View.GONE);
        homeView.addView(text(str(R.string.kiosk_home_title), 28f, onSurfaceColor(), true));
        homeMessage = text("", 20f, mutedColor(), false);
        homeMessage.setPaddingRelative(0, dp(12), 0, dp(24));
        homeView.addView(homeMessage);
        Button resume = bigButton(str(R.string.kiosk_home_resume), BAR_COLOR);
        resume.setOnClickListener(view -> {
            targetLaunched = false;
            render();
        });
        homeView.addView(resume);
        homeView.addView(adminIcon(28f, mutedColor(), true), adminIconParams());
        root.addView(homeView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void buildRestView() {
        int padding = dp(32);
        restView = new LinearLayout(this);
        restView.setOrientation(LinearLayout.VERTICAL);
        restView.setGravity(Gravity.CENTER);
        restView.setPaddingRelative(padding, padding, padding, padding);
        restView.setBackgroundColor(night() ? Color.parseColor("#0E1420") : Color.parseColor("#E9EEF7"));
        restView.setVisibility(View.GONE);
        restView.setClickable(true);
        restView.addView(text(str(R.string.kiosk_glyph_rest), 72f, onSurfaceColor(), false));
        TextView title = text(str(R.string.kiosk_rest_title), 34f, onSurfaceColor(), true);
        title.setPaddingRelative(0, dp(20), 0, dp(10));
        restView.addView(title);
        restView.addView(text(str(R.string.kiosk_rest_body), 20f, mutedColor(), false));
        restNext = text("", 20f, mutedColor(), false);
        restNext.setPaddingRelative(0, dp(8), 0, dp(36));
        restView.addView(restNext);
        TextView admin = text(str(R.string.kiosk_rest_admin), 16f, mutedColor(), false);
        admin.setPaddingRelative(dp(16), dp(12), dp(16), dp(12));
        admin.setOnClickListener(view -> {
            AuditLog.append(this, AuditEvent.KIOSK_ADMIN_ENTRY, str(R.string.audit_kiosk_admin_entry));
            startActivity(KioskAdminEntry.consoleIntent(this, KioskAdminEntry.SOURCE_KIOSK_REST));
        });
        restView.addView(admin);
        root.addView(restView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    /** Whether a site kiosk rests right now: outside school hours, with no administrator override. */
    private boolean restingNow() {
        return (renderedMode == KioskMode.SINGLE_SITE || renderedMode == KioskMode.MULTI_SITE)
                && RestingScreen.resting(this);
    }

    private void showRest() {
        hideSite();
        launcherView.setVisibility(View.GONE);
        errorView.setVisibility(View.GONE);
        homeView.setVisibility(View.GONE);
        notice.setVisibility(View.GONE);
        SchoolHours hours = ClassroomStore.readSchoolHours(this);
        java.time.ZonedDateTime opening = hours.nextOpening(com.example.lockdowndpc.classroom.SchoolClock.now());
        if (opening == null) {
            restNext.setVisibility(View.GONE);
        } else {
            java.text.SimpleDateFormat format = new java.text.SimpleDateFormat(DateFormat.getBestDateTimePattern(
                    kioskLocale(), DateFormat.is24HourFormat(this) ? "EEEEHm" : "EEEEhm"), kioskLocale());
            format.setTimeZone(java.util.TimeZone.getTimeZone(hours.zone()));
            restNext.setText(str(R.string.kiosk_rest_next, format.format(java.util.Date.from(opening.toInstant()))));
            restNext.setVisibility(View.VISIBLE);
        }
        fadeIn(restView);
    }

    private TextView text(String value, float sp, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        view.setTextColor(color);
        view.setGravity(Gravity.CENTER);
        if (bold) {
            view.setTypeface(Typeface.DEFAULT_BOLD);
        }
        return view;
    }

    private Button bigButton(String label, int color) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextColor(Color.WHITE);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f);
        button.setMinHeight(dp(64));
        button.setMinimumHeight(dp(64));
        button.setMinWidth(dp(220));
        button.setMinimumWidth(dp(220));
        button.setPaddingRelative(dp(32), dp(12), dp(32), dp(12));
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(32));
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), shape, null));
        return button;
    }

    /** A settings icon; hidden until {@link #updateAdminIcons} finds the controls available. */
    private TextView adminIcon(float sp, int color) {
        return adminIcon(sp, color, false);
    }

    /**
     * A settings icon, or with {@code labeled} the icon and its name ("⚙ Kiosk
     * settings"): a bare glyph is easy to miss on a screen an administrator sees
     * rarely. The site bar keeps the bare glyph; it has no room for a label.
     */
    private TextView adminIcon(float sp, int color, boolean labeled) {
        String glyph = str(R.string.kiosk_glyph_admin);
        TextView icon = text(labeled ? str(R.string.kiosk_admin_open_labeled, glyph, str(R.string.kiosk_admin_open)) : glyph,
                labeled ? 20f : sp, color, false);
        icon.setContentDescription(str(R.string.kiosk_admin_open));
        icon.setGravity(Gravity.CENTER);
        if (labeled) {
            icon.setPaddingRelative(dp(16), dp(8), dp(16), dp(8));
            icon.setBackground(outline(color));
        }
        icon.setMinWidth(dp(48));
        icon.setMinHeight(dp(48));
        icon.setVisibility(View.GONE);
        icon.setOnClickListener(view -> openAdminSheet());
        adminIcons.add(icon);
        return icon;
    }

    private LinearLayout.LayoutParams adminIconParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(24);
        return params;
    }

    private void updateAdminIcons() {
        int visibility = KioskAdminControls.available(this, presentation) ? View.VISIBLE : View.GONE;
        for (TextView icon : adminIcons) {
            icon.setVisibility(visibility);
        }
        if (visibility == View.GONE && !adminSheet.offlineShowing() && !adminSheet.openShowing()) {
            adminSheet.dismiss();
        }
        showNetworkStatus();
    }

    /** Asks for the administrator PIN; the sheet opens only after a match. */
    void openAdminSheet() {
        if (KioskAdminControls.available(this, presentation)) {
            adminSheet.askPin();
        }
    }

    /**
     * The Wi-Fi button: the open picker where {@code kiosk.wifiAccess: "open"} offers
     * it, else the reconnect-only sheet where the offline button is offered. Neither
     * asks for a PIN; each checks its own offer again.
     */
    void openOfflineWifi() {
        if (KioskAdminControls.openWifiAvailable(this, presentation)) {
            adminSheet.openOpenWifi();
        } else {
            adminSheet.openOfflineWifi();
        }
    }

    private GradientDrawable outline(int color) {
        GradientDrawable outline = new GradientDrawable();
        outline.setCornerRadius(dp(24));
        outline.setStroke(dp(1), color);
        return outline;
    }

    /**
     * API 26 and 27 have no Device Owner brightness call, so a fixed
     * {@code kiosk.brightness} dims this window instead.
     */
    private void applyWindowBrightness() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return;
        }
        Integer level = presentation.controls().brightness();
        WindowManager.LayoutParams params = getWindow().getAttributes();
        params.screenBrightness = level == null || level < 0
                ? WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
                : Math.max(0.02f, level / (float) KioskPresentation.Controls.MAX_BRIGHTNESS);
        getWindow().setAttributes(params);
    }

    /** Keeps the read-only network status current while this screen is in front. */
    private void watchNetworkStatus() {
        showNetworkStatus();
        if (statusCallback != null) {
            return;
        }
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            return;
        }
        statusCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                root.post(KioskHostActivity.this::onNetworkChanged);
            }

            @Override
            public void onCapabilitiesChanged(Network network, android.net.NetworkCapabilities capabilities) {
                root.post(KioskHostActivity.this::onNetworkChanged);
            }

            @Override
            public void onLost(Network network) {
                root.post(KioskHostActivity.this::onNetworkChanged);
            }
        };
        try {
            connectivity.registerDefaultNetworkCallback(statusCallback);
        } catch (RuntimeException exception) {
            statusCallback = null;
        }
    }

    private void stopNetworkStatus() {
        if (statusCallback == null) {
            return;
        }
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        try {
            if (connectivity != null) {
                connectivity.unregisterNetworkCallback(statusCallback);
            }
        } catch (RuntimeException ignored) {
            // Already gone.
        }
        statusCallback = null;
    }

    /** Whether a default network with internet capability is up now. */
    boolean hasNetwork() {
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        try {
            android.net.NetworkCapabilities capabilities = connectivity == null ? null
                    : connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
            if (capabilities == null) {
                return connectivity != null && connectivity.getActiveNetwork() != null;
            }
            return capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    /** The default network came or went: the status line, the banner and the offline state follow. */
    void onNetworkChanged() {
        if (isDestroyed()) {
            return;
        }
        if (siteView.getVisibility() == View.VISIBLE && offlineState.phase() != KioskOfflineState.Phase.IDLE) {
            if (!hasNetwork()) {
                handle(offlineState.networkLost());
            }
            // Checked again after a short pause: the active network is not always
            // in place yet when the callback runs, and DNS and routes need a moment.
            root.removeCallbacks(networkSettled);
            root.postDelayed(networkSettled, 1_500L);
        }
        showNetworkStatus();
    }

    private final Runnable networkSettled = () -> {
        if (isDestroyed() || siteView.getVisibility() != View.VISIBLE) {
            return;
        }
        handle(hasNetwork() ? offlineState.networkAvailable() : offlineState.networkLost());
        showNetworkStatus();
    };

    private void showNetworkStatus() {
        if (networkStatus == null || adminSheet == null || presentation == null) {
            return;
        }
        // The launcher status and the banner over the page can both offer the same
        // reconnect action as the full-screen offline message. With open Wi-Fi access
        // the launcher status is a Wi-Fi button at all times, online or offline.
        boolean openWifi = KioskAdminControls.openWifiAvailable(this, presentation);
        boolean reconnect = KioskAdminControls.offlineWifiAvailable(this, presentation);
        boolean offered = openWifi || reconnect;
        boolean online = hasNetwork();
        networkStatus.setText(str(R.string.kiosk_battery_line, str(R.string.kiosk_glyph_offline),
                str(openWifi ? (online ? R.string.kiosk_open_wifi_entry_online : R.string.kiosk_offline_wifi_open)
                        : offered ? R.string.kiosk_offline_wifi_open
                        : online ? R.string.kiosk_network_online : R.string.kiosk_network_offline)));
        networkStatus.setClickable(offered);
        networkStatus.setBackground(offered ? outline(mutedColor()) : null);
        int inset = offered ? dp(16) : 0;
        networkStatus.setPaddingRelative(inset, offered ? dp(8) : 0, inset, offered ? dp(8) : 0);
        networkStatus.setMinHeight(offered ? dp(48) : 0);
        singleSiteWifiButton.setEnabled(openWifi);
        offlineWifiButton.setVisibility(offered ? View.VISIBLE : View.GONE);
        offlineBanner.setText(str(R.string.kiosk_battery_line, str(R.string.kiosk_glyph_offline),
                str(offered ? R.string.kiosk_offline_wifi_open : R.string.kiosk_offline_banner)));
        offlineBanner.setClickable(offered);
        offlineBanner.setMinHeight(offered ? dp(48) : 0);
        showOfflineIndicators(online);
        if (!reconnect) {
            adminSheet.closeOffline();
        }
        if (!openWifi) {
            adminSheet.closeOpen();
        }
    }

    /** Shows {@code view} with a short fade. */
    private static void fadeIn(View view) {
        if (view.getVisibility() == View.VISIBLE) {
            return;
        }
        view.setAlpha(0f);
        view.setVisibility(View.VISIBLE);
        view.animate().alpha(1f).setDuration(FADE_MILLIS).start();
    }

    /** Hides the site surface and pauses the page, keeping its session. */
    private void hideSite() {
        if (webView != null && siteView.getVisibility() == View.VISIBLE) {
            webView.onPause();
        }
        if (offlineState.phase() != KioskOfflineState.Phase.OFFLINE) {
            offlineState.stop();
        }
        stopOfflineTimers();
        siteView.removeCallbacks(hideHeader);
        siteView.setVisibility(View.GONE);
    }

    /** Terminal state for this render pass: no target, no site, no fallback. */
    private void showError(String message) {
        hideSite();
        launcherView.setVisibility(View.GONE);
        notice.setVisibility(View.GONE);
        homeView.setVisibility(View.GONE);
        errorMessage.setText(message);
        errorHome.setVisibility(renderedMode == KioskMode.MULTI_SITE && renderedUsable
                ? View.VISIBLE
                : View.GONE);
        fadeIn(errorView);
    }

    /** The contained kiosk home of a single-app kiosk. */
    private void showKioskHome(String packageName) {
        hideSite();
        launcherView.setVisibility(View.GONE);
        notice.setVisibility(View.GONE);
        errorView.setVisibility(View.GONE);
        homeMessage.setText(str(
                R.string.kiosk_home_body, BidiText.bidiIsolated(targetLabel(packageName))));
        fadeIn(homeView);
    }

    private String targetLabel(String packageName) {
        try {
            PackageManager pm = getPackageManager();
            CharSequence label = pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0));
            String sanitized = AppLabelSanitizer.sanitize(label == null ? null : label.toString());
            return sanitized == null || sanitized.isBlank() ? packageName : sanitized;
        } catch (PackageManager.NameNotFoundException | RuntimeException exception) {
            return packageName;
        }
    }

    /** Non-destructive refusal or page message; never replaces the page. */
    private void showNotice(String message) {
        notice.setText(message);
        fadeIn(notice);
        notice.removeCallbacks(hideNotice);
        notice.postDelayed(hideNotice, NOTICE_MILLIS);
    }

    private final Runnable hideNotice = () -> notice.setVisibility(View.GONE);

    private void showBattery(Intent status) {
        if (status == null || battery == null) {
            return;
        }
        int level = status.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = status.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
        if (level < 0 || scale <= 0) {
            return;
        }
        int percent = Math.round(level * 100f / scale);
        int plugged = status.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        battery.setText(str(R.string.kiosk_battery_line, str(plugged != 0 ? R.string.kiosk_glyph_charging : R.string.kiosk_glyph_battery), str(R.string.kiosk_battery, percent)));
        battery.setVisibility(View.VISIBLE);
    }

    // ------------------------------------------------------------- multi site

    /**
     * The multi-site surface: the launcher, or the tile this host has open. A
     * fresh host opens the remembered tile when the presentation asks for it,
     * or the only tile when there is one.
     */
    private void showMultiSite(KioskSites.Normalized sites) {
        if (sites == null || sites.sites().isEmpty()) {
            showError(str(R.string.kiosk_host_site_unavailable));
            return;
        }
        if (sessionTiles) {
            showLauncher(sites);
            return;
        }
        if (!siteChoiceInitialised) {
            siteChoiceInitialised = true;
            int remembered = presentation.rememberLastSite() ? KioskConfigStore.readLastSite(this) : NO_SITE;
            openSite = remembered >= 0 && remembered < sites.sites().size()
                    ? remembered
                    : KioskRecoveryPolicy.initialSiteIndex(sites.sites().size(), sites.apps().size());
        }
        if (openSite < 0 || openSite >= sites.sites().size()) {
            openSite = NO_SITE;
            showLauncher(sites);
            return;
        }
        KioskSite site = sites.sites().get(openSite);
        showSite(site.url(), sites.allowedOrigins(), presentation.label(openSite, site, language()), sites.tileCount() > 1);
    }

    /** One large card per configured site, then per app tile, in a responsive grid. */
    private void showLauncher(KioskSites.Normalized sites) {
        hideSite();
        errorView.setVisibility(View.GONE);
        homeView.setVisibility(View.GONE);
        launcherTitle.setText(presentation.title().isEmpty()
                ? str(sites.apps().isEmpty() ? R.string.kiosk_sites_launcher_title : R.string.kiosk_tiles_launcher_title)
                : BidiText.bidiIsolated(presentation.title()));
        tileGrid.removeAllViews();
        int siteCount = sites.sites().size();
        int count = sites.tileCount();
        float widthDp = getResources().getDisplayMetrics().widthPixels
                / getResources().getDisplayMetrics().density;
        int columns = Math.max(1, Math.min(count, (int) (widthDp / 300f)));
        if (count == 4 && columns == 3) {
            columns = 2;
        } else if (count == 6 && columns >= 4) {
            columns = 3;
        }
        LinearLayout row = null;
        for (int index = 0; index < count; index++) {
            if (index % columns == 0) {
                row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                tileGrid.addView(row, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, dp(240), 1f);
            params.setMargins(dp(12), dp(12), dp(12), dp(12));
            View card = index < siteCount
                    ? createCard(sites.sites().get(index), index, sites.allowedOrigins())
                    : createAppCard(sites.apps().get(index - siteCount), index);
            row.addView(card, params);
        }
        // Keep the last row's cards the same width as the others.
        int remainder = count % columns;
        if (remainder != 0 && row != null) {
            for (int filler = remainder; filler < columns; filler++) {
                View spacer = new View(this);
                LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, dp(240), 1f);
                params.setMargins(dp(12), dp(12), dp(12), dp(12));
                row.addView(spacer, params);
            }
        }
        endLesson.setVisibility(ClassroomStore.readSessionReset(this).button() ? View.VISIBLE : View.GONE);
        fadeIn(launcherView);
    }

    private View createCard(KioskSite site, int index, List<KioskOrigin> allowed) {
        KioskPresentation.Tile tile = presentation.tile(index);
        int color = tile.color().isEmpty()
                ? Color.parseColor(TILE_COLORS[index % TILE_COLORS.length])
                : Color.parseColor(tile.color());
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPaddingRelative(dp(20), dp(20), dp(20), dp(20));
        card.setElevation(dp(6));
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(28));
        card.setBackground(new RippleDrawable(ColorStateList.valueOf(0x40FFFFFF), shape, null));
        card.setClickable(true);
        card.setFocusable(true);
        // The label is administrator-entered and may be Hebrew or Latin.
        card.setContentDescription(presentation.label(index, site, language()));
        card.setOnClickListener(view -> openSite(index));

        FrameLayout badge = new FrameLayout(this);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(Color.parseColor("#F2FFFFFF"));
        badge.setBackground(circle);
        TextView glyph = text(tile.icon().isEmpty() || tile.iconIsUrl()
                ? firstLetter(presentation.label(index, site, language())) : tile.icon(), 44f, color, true);
        badge.addView(glyph, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        ImageView image = new ImageView(this);
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setVisibility(View.GONE);
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        FrameLayout.LayoutParams imageParams = new FrameLayout.LayoutParams(dp(68), dp(68), Gravity.CENTER);
        badge.addView(image, imageParams);
        card.addView(badge, new LinearLayout.LayoutParams(dp(104), dp(104)));
        if (tile.icon().isEmpty() || tile.iconIsUrl()) {
            icons.load(index, site, tile.icon(), allowed, (ignored, bitmap) -> {
                image.setImageBitmap(bitmap);
                image.setVisibility(View.VISIBLE);
                glyph.setVisibility(View.GONE);
            });
        }

        TextView label = text(BidiText.bidiIsolated(presentation.label(index, site, language())), 30f, Color.WHITE, true);
        label.setMaxLines(2);
        label.setEllipsize(TextUtils.TruncateAt.END);
        label.setPaddingRelative(0, dp(18), 0, 0);
        card.addView(label, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return card;
    }

    /**
     * An installed-app tile: the application's own icon, and the administrator's
     * label or else the application's sanitized name.
     */
    private View createAppCard(KioskApp app, int index) {
        int color = Color.parseColor(TILE_COLORS[index % TILE_COLORS.length]);
        String name = app.label().isEmpty() ? targetLabel(app.packageName()) : app.label();
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPaddingRelative(dp(20), dp(20), dp(20), dp(20));
        card.setElevation(dp(6));
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(28));
        card.setBackground(new RippleDrawable(ColorStateList.valueOf(0x40FFFFFF), shape, null));
        card.setClickable(true);
        card.setFocusable(true);
        card.setContentDescription(str(R.string.kiosk_app_tile_description, name));
        card.setOnClickListener(view -> launchAppTile(app.packageName()));

        FrameLayout badge = new FrameLayout(this);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(Color.parseColor("#F2FFFFFF"));
        badge.setBackground(circle);
        ImageView image = new ImageView(this);
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        try {
            image.setImageDrawable(getPackageManager().getApplicationIcon(app.packageName()));
            badge.addView(image, new FrameLayout.LayoutParams(dp(68), dp(68), Gravity.CENTER));
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            TextView glyph = text(firstLetter(name), 44f, color, true);
            badge.addView(glyph, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        card.addView(badge, new LinearLayout.LayoutParams(dp(104), dp(104)));

        TextView label = text(BidiText.bidiIsolated(name), 30f, Color.WHITE, true);
        label.setMaxLines(2);
        label.setEllipsize(TextUtils.TruncateAt.END);
        label.setPaddingRelative(0, dp(18), 0, 0);
        card.addView(label, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return card;
    }

    /**
     * Opens an app tile inside lock task. Re-checked against the stored profile
     * first, so a tile drawn before a change can never open a package that is no
     * longer configured. Lock task itself refuses anything outside the
     * allowlist, which is what stops the app from opening a browser, a store or
     * Settings. HOME (enabled for kiosks with app tiles) and the app finishing
     * both land back on this launcher; nothing relaunches the app on its own.
     * Outside school hours no tile opens, and lock task no longer permits one.
     * Public only so the device-matrix test opens a tile through this same
     * path (including the Android 8.x launch without lock task options).
     */
    public void launchAppTile(String packageName) {
        KioskConfigStore.Settings settings = KioskConfigStore.read(this);
        boolean configured = settings.state() == KioskState.ACTIVE
                && settings.config().mode() == KioskMode.MULTI_SITE
                && settings.config().pinnedPackages().contains(packageName)
                // Browsers, stores and social apps are verified suspended, so the
                // app cannot open one inside its own task.
                && KioskConfigStore.isTileContainmentVerified(this);
        if (!configured || !KioskController.validate(this, settings.config()).valid()) {
            showNotice(str(R.string.kiosk_app_tile_unavailable));
            render();
            return;
        }
        if (KioskSchoolHours.tilesClosed(settings.config().mode(), ClassroomStore.readSchoolHours(this),
                com.example.lockdowndpc.classroom.SchoolClock.now(), ClassroomStore.readOverrideUntil(this))) {
            // A tile drawn just before closing time: the resting screen instead.
            render();
            return;
        }
        Intent launch = getPackageManager().getLaunchIntentForPackage(packageName);
        if (launch == null) {
            showNotice(str(R.string.kiosk_app_tile_unavailable));
            return;
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                ActivityOptions options = ActivityOptions.makeBasic();
                options.setLockTaskEnabled(true);
                startActivity(launch, options.toBundle());
            } else {
                startActivity(launch);
            }
        } catch (RuntimeException exception) {
            Log.e(TAG, "Kiosk app tile launch failed: " + exception.getClass().getSimpleName());
            showNotice(str(R.string.kiosk_app_tile_unavailable));
        }
    }

    private static String firstLetter(String label) {
        if (label == null || label.isEmpty()) {
            return "";
        }
        int codePoint = label.codePointAt(0);
        return new String(Character.toChars(codePoint)).toUpperCase(Locale.ROOT);
    }

    /** Distinct, high-contrast tile colours; white text passes WCAG AA on each. */
    private static final String[] TILE_COLORS = {"#174EA6", "#0B6E4F", "#8E24AA", "#B3261E"};

    private void openSite(int index) {
        if (ClassroomStore.isSessionClearPending(this)) {
            showNotice(str(R.string.kiosk_session_clear_pending));
            return;
        }
        sessionTiles = false;
        siteChoiceInitialised = true;
        openSite = index;
        if (renderedMode == KioskMode.MULTI_SITE && presentation.rememberLastSite()) {
            KioskConfigStore.writeLastSite(this, index);
        }
        render();
    }

    /**
     * Back to the tiles. The WebView, its cookies and its session stay alive, so
     * reopening the same tile resumes where the student was.
     */
    private void returnToLauncher() {
        if (renderedMode != KioskMode.MULTI_SITE) {
            return;
        }
        openSite = NO_SITE;
        if (presentation.rememberLastSite()) {
            KioskConfigStore.writeLastSite(this, NO_SITE);
        }
        render();
    }

    // ------------------------------------------------------------- end lesson

    /**
     * "End lesson" clears the site sign-ins and data for the next student. A tap
     * only explains itself; a long press asks for a confirmation. No PIN: the
     * clear removes data and opens nothing, so the worst a student can do with it
     * is sign everyone out, which the confirmation makes deliberate.
     */
    private void armEndLesson(View view) {
        view.setContentDescription(str(R.string.kiosk_end_lesson_hold));
        view.setOnClickListener(ignored -> showNotice(str(R.string.kiosk_end_lesson_hold)));
        view.setOnLongClickListener(ignored -> {
            confirmEndLesson();
            return true;
        });
    }

    private void confirmEndLesson() {
        if (!ClassroomStore.readSessionReset(this).button()) {
            render();
            return;
        }
        endLessonDialog = new AlertDialog.Builder(this)
                .setTitle(str(R.string.kiosk_end_lesson_confirm_title))
                .setMessage(str(R.string.kiosk_end_lesson_confirm_body))
                .setPositiveButton(str(R.string.kiosk_end_lesson_confirm), (dialog, which) -> endLesson())
                .setNegativeButton(str(R.string.kiosk_end_lesson_cancel), null)
                .show();
    }

    private void endLesson() {
        SessionClear.clear(this, SessionClear.TRIGGER_BUTTON, cleared -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            render();
            showNotice(str(cleared ? R.string.kiosk_end_lesson_done : R.string.classroom_reset_now_failed));
        });
    }

    /** Invoked synchronously before SessionClear touches WebView storage. */
    private void closeSessionPage() {
        sessionTiles = true;
        siteView.setVisibility(View.GONE);
        notice.setText(null);
        notice.setVisibility(View.GONE);
        try {
            dismissOverlays();
            dropWebView();
        } finally {
            render();
        }
    }

    /** Destroys the WebView and forgets the open site; the next render starts clean. */
    private void dropWebView() {
        if (webView != null) {
            webView.stopLoading();
            webContainer.removeView(webView);
            webView.destroy();
            webView = null;
        }
        siteUrl = "";
        clearHistoryOnLoad = false;
        openSite = NO_SITE;
        siteChoiceInitialised = false;
        // The offline message belongs to the page that is gone.
        stopOfflineTimers();
        hideOfflineView();
    }

    // ------------------------------------------------------------ site header

    private boolean autoHideActive() {
        return siteHasHome && siteView.getVisibility() == View.VISIBLE
                && presentation.siteHeader() == KioskPresentation.SiteHeader.AUTO_HIDE;
    }

    /** Lays out the header for the open site: compact bar, auto-hiding bar, or a floating button. */
    private void applySiteHeader(String title) {
        siteView.removeCallbacks(hideHeader);
        siteBar.animate().cancel();
        siteBar.setTranslationY(0f);
        headerPill.setVisibility(View.GONE);
        floatingHome.setVisibility(View.GONE);
        FrameLayout.LayoutParams web = (FrameLayout.LayoutParams) webContainer.getLayoutParams();
        web.topMargin = 0;
        if (!siteHasHome) {
            // One site, or a single-site kiosk: nothing to go back to, so no header at all.
            siteBar.setVisibility(View.GONE);
            webContainer.setLayoutParams(web);
            return;
        }
        siteTitle.setText(BidiText.bidiIsolated(title));
        switch (presentation.siteHeader()) {
            case COMPACT -> {
                styleBar(40, 14f, true);
                siteBar.setVisibility(View.VISIBLE);
                web.topMargin = dp(40);
            }
            case HIDDEN -> {
                siteBar.setVisibility(View.GONE);
                placeFloatingHome();
                floatingHome.setVisibility(View.VISIBLE);
            }
            default -> {
                styleBar(56, 18f, false);
                siteBar.setVisibility(View.VISIBLE);
                scheduleHeaderHide();
            }
        }
        webContainer.setLayoutParams(web);
    }

    private void styleBar(int heightDp, float textSp, boolean iconOnly) {
        ViewGroup.LayoutParams params = siteBar.getLayoutParams();
        params.height = dp(heightDp);
        siteBar.setLayoutParams(params);
        siteBar.setPaddingRelative(dp(16), 0, dp(8), 0);
        siteTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, textSp);
        siteHome.setText(iconOnly ? str(R.string.kiosk_glyph_sites) : str(R.string.kiosk_site_home_label, str(R.string.kiosk_glyph_sites), str(R.string.kiosk_sites_home)));
        siteHome.setTextSize(TypedValue.COMPLEX_UNIT_SP, iconOnly ? 22f : 18f);
        siteHome.setMinWidth(dp(iconOnly ? 48 : 120));
        siteHome.setPaddingRelative(dp(12), 0, dp(12), 0);
    }

    private void placeFloatingHome() {
        FrameLayout.LayoutParams params = (FrameLayout.LayoutParams) floatingHome.getLayoutParams();
        KioskPresentation.Corner corner = presentation.homeButtonCorner();
        boolean top = corner == KioskPresentation.Corner.TOP_START || corner == KioskPresentation.Corner.TOP_END;
        boolean start = corner == KioskPresentation.Corner.TOP_START
                || corner == KioskPresentation.Corner.BOTTOM_START;
        params.gravity = (top ? Gravity.TOP : Gravity.BOTTOM) | (start ? Gravity.START : Gravity.END);
        params.setMargins(dp(20), dp(20), dp(20), dp(20));
        floatingHome.setLayoutParams(params);
    }

    private void scheduleHeaderHide() {
        siteView.removeCallbacks(hideHeader);
        siteView.postDelayed(hideHeader, HEADER_HIDE_MILLIS);
    }

    private final Runnable hideHeader = () -> {
        if (!autoHideActive() || siteBar.getHeight() == 0) {
            return;
        }
        siteBar.animate().translationY(-siteBar.getHeight()).setDuration(220).start();
        fadeIn(headerPill);
    };

    private void showHeader() {
        if (!autoHideActive()) {
            return;
        }
        headerPill.setVisibility(View.GONE);
        siteBar.animate().translationY(0f).setDuration(220).start();
        scheduleHeaderHide();
    }

    // ------------------------------------------------------------ single site

    /**
     * Shows the contained WebView on {@code target}.
     *
     * @param allowed every origin the page may navigate to
     * @param title   the tile label shown in the header, or {@code ""}
     * @param hasHome whether there are other sites to go back to
     */
    private void showSite(String target, List<KioskOrigin> allowed, String title, boolean hasHome) {
        allowedOrigins = List.copyOf(allowed);
        siteHasHome = hasHome;
        errorView.setVisibility(View.GONE);
        homeView.setVisibility(View.GONE);
        launcherView.setVisibility(View.GONE);
        if (webView == null) {
            webGeneration = ClassroomStore.readSessionGeneration(this);
            webView = createHardenedWebView();
            webContainer.addView(webView, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        offlineHome.setVisibility(hasHome ? View.VISIBLE : View.GONE);
        endLessonPill.setVisibility(!hasHome && ClassroomStore.readSessionReset(this).button()
                ? View.VISIBLE : View.GONE);
        fadeIn(siteView);
        applySiteHeader(title);
        webView.setVisibility(View.VISIBLE);
        webView.onResume();
        String current = webView.getUrl();
        if (!target.equals(siteUrl)
                || current == null
                || !guard(current).allowed()) {
            siteUrl = target;
            handle(offlineState.start(hasNetwork()));
        } else if (offlineState.offline()) {
            // Back on a tile that was offline: the message again, and a retry if the network is up.
            KioskOfflineState.Action retry = offlineState.retryRequested(hasNetwork());
            handle(retry == KioskOfflineState.Action.NONE ? KioskOfflineState.Action.SHOW_OFFLINE : retry);
        } else if (offlineState.phase() == KioskOfflineState.Phase.IDLE) {
            if (webView.getProgress() >= 100) {
                // The same page, resumed from the tiles: it is already there.
                offlineState.start(true);
                handle(offlineState.contentVisible());
            } else {
                // Left while it was still loading: load it again, watched.
                handle(offlineState.start(hasNetwork()));
            }
        } else {
            // Resumed while loading: the watchdog is armed again.
            handle(KioskOfflineState.Action.NONE);
        }
    }

    /** The one navigation decision of this WebView: its containment set and its navigation. */
    private KioskNavigationGuard.Verdict guard(String url) {
        return KioskNavigationGuard.evaluate(navigation, allowedOrigins, url);
    }

    /** Back may only select the immediately preceding history item on an allowed origin. */
    private void goBackWithinOrigin() {
        WebBackForwardList history = webView.copyBackForwardList();
        int previousIndex = history == null ? -1 : history.getCurrentIndex() - 1;
        WebHistoryItem previous = previousIndex < 0 ? null : history.getItemAtIndex(previousIndex);
        String previousUrl = previous == null ? null : previous.getUrl();
        if (guard(previousUrl).allowed()) {
            webView.goBack();
            return;
        }
        Log.i(TAG, "Discarded unsafe kiosk history entry");
        resetToConfiguredSite(webView, true);
    }

    /** Stops an escaped navigation, removes its history, and reasserts the configured site. */
    private void resetToConfiguredSite(WebView view, boolean notify) {
        if (view == null || view != webView || siteUrl.isEmpty()) {
            return;
        }
        view.stopLoading();
        view.clearHistory();
        // clearHistory() keeps the current entry; it is dropped once the
        // replacement has loaded.
        clearHistoryOnLoad = true;
        loadedSite = siteUrl;
        view.loadUrl(siteUrl);
        if (notify) {
            showNotice(str(R.string.kiosk_blocked_friendly));
        }
    }

    // ---------------------------------------------------------------- offline

    /** Carries out what {@link KioskOfflineState} decided. */
    void handle(KioskOfflineState.Action action) {
        switch (action) {
            case LOAD -> {
                hideOfflineView();
                resetToConfiguredSite(webView, false);
            }
            case RETRY -> {
                // The message stays until the page shows content, so a retry never
                // uncovers the WebView's error page or a blank surface.
                siteView.removeCallbacks(autoRetry);
                reloadSite();
            }
            case SHOW_OFFLINE -> showOfflineView();
            case HIDE_OFFLINE -> {
                siteView.removeCallbacks(loadTimeout);
                hideOfflineView();
            }
            default -> {
                // Nothing to do.
            }
        }
        if (offlineState.phase() == KioskOfflineState.Phase.LOADING) {
            siteView.removeCallbacks(loadTimeout);
            siteView.postDelayed(loadTimeout, KioskOfflineState.TIMEOUT_MILLIS);
        }
        showOfflineIndicators(hasNetwork());
    }

    private final Runnable loadTimeout = () -> handle(offlineState.timeout());

    private final Runnable autoRetry = new Runnable() {
        @Override
        public void run() {
            handle(offlineState.retryRequested(hasNetwork()));
            if (offlineState.offline()) {
                // Still no network: keep polling as the safety net behind the callback.
                siteView.removeCallbacks(this);
                siteView.postDelayed(this, offlineState.retryDelayMillis());
            }
        }
    };

    /** The full-screen message over the page, never the WebView's own error page. */
    private void showOfflineView() {
        siteView.removeCallbacks(loadTimeout);
        if (webView != null) {
            webView.stopLoading();
        }
        progress.setVisibility(View.GONE);
        boolean noNetwork = offlineState.reason() == KioskOfflineState.Reason.NO_NETWORK;
        offlineBody.setText(str(noNetwork ? R.string.kiosk_offline_body : R.string.kiosk_offline_body_site));
        fadeIn(offlineView);
        siteView.removeCallbacks(autoRetry);
        siteView.postDelayed(autoRetry, offlineState.retryDelayMillis());
    }

    private void hideOfflineView() {
        siteView.removeCallbacks(autoRetry);
        offlineView.setVisibility(View.GONE);
    }

    private void stopOfflineTimers() {
        siteView.removeCallbacks(loadTimeout);
        siteView.removeCallbacks(autoRetry);
        root.removeCallbacks(networkSettled);
    }

    /** The status line on the message and the banner or reconnect button over the page. */
    private void showOfflineIndicators(boolean online) {
        offlineStatus.setText(str(online ? R.string.kiosk_offline_status_retrying
                : R.string.kiosk_offline_status_waiting));
        boolean showBanner = (offlineBanner.isClickable() && (!presentation.openWifi() || !online))
                || (!online && offlineState.phase() == KioskOfflineState.Phase.VISIBLE);
        boolean showPage = siteView.getVisibility() == View.VISIBLE && offlineView.getVisibility() != View.VISIBLE;
        offlineBanner.setVisibility(showPage && showBanner ? View.VISIBLE : View.GONE);

        // A site without a launcher needs its own Wi-Fi entry. Reserve space above the page.
        boolean showWifi = showPage && !siteHasHome && online && singleSiteWifiButton.isEnabled();
        singleSiteWifiStrip.setVisibility(showWifi ? View.VISIBLE : View.GONE);
        int topMargin = showWifi ? singleSiteWifiStrip.getLayoutParams().height : 0;
        if (!siteHasHome) {
            FrameLayout.LayoutParams web = (FrameLayout.LayoutParams) webContainer.getLayoutParams();
            if (web.topMargin != topMargin) {
                web.topMargin = topMargin;
                webContainer.setLayoutParams(web);
            }
        }
        FrameLayout.LayoutParams line = (FrameLayout.LayoutParams) progress.getLayoutParams();
        if (line.topMargin != topMargin) {
            line.topMargin = topMargin;
            progress.setLayoutParams(line);
        }
    }

    private void reloadSite() {
        if (webView == null) {
            siteUrl = "";
            render();
            return;
        }
        String current = webView.getUrl();
        // Only a page this tile loaded is reloaded; after a tile switch while
        // offline the WebView may still hold the previous tile.
        if (current != null && siteUrl.equals(loadedSite) && guard(current).allowed()) {
            webView.reload();
        } else {
            resetToConfiguredSite(webView, false);
        }
    }

    // ---------------------------------------------------------------- WebView

    private WebView createHardenedWebView() {
        WebView view = new WebView(this);
        WebSettings settings = view.getSettings();
        // JavaScript is on because real school portals require it. No
        // JavascriptInterface bridge is ever added.
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setGeolocationEnabled(false);
        settings.setMediaPlaybackRequiresUserGesture(true);
        settings.setSaveFormData(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSafeBrowsingEnabled(true);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);

        boolean debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        WebView.setWebContentsDebuggingEnabled(debuggable);

        // Cookies and storage are never cleared here: a student stays signed in
        // across tiles, app restarts and reboots until the lesson ends (the
        // "End lesson" button or the nightly reset, SessionClear).
        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptCookie(true);
        cookies.setAcceptThirdPartyCookies(view, false);

        view.setWebViewClient(new ContainedWebViewClient());
        view.setWebChromeClient(new QuietChromeClient());
        view.setDownloadListener((url, agent, disposition, mime, length) ->
                showNotice(str(R.string.kiosk_host_download_blocked)));
        view.setLongClickable(false);
        view.setOnLongClickListener(v -> true);
        // Polyfills for an old System WebView (AbortSignal.timeout before 103).
        webCompatAtDocumentStart = KioskWebCompat.install(KioskWebCompat.of(view));
        return view;
    }

    /**
     * Page script never reaches a system dialog: alerts become an in-app notice,
     * a confirmation is an in-app dialog, prompts are declined, and permission
     * and location requests are denied.
     */
    private final class QuietChromeClient extends WebChromeClient {
        @Override
        public boolean onCreateWindow(WebView host, boolean dialog, boolean gesture, android.os.Message resultMsg) {
            // Popups and target=_blank would escape the containment check.
            return false;
        }

        @Override
        public void onProgressChanged(WebView view, int newProgress) {
            if (newProgress >= 100 || offlineState.offline()) {
                progress.setVisibility(View.GONE);
            } else {
                progress.setVisibility(View.VISIBLE);
                progress.setProgress(Math.max(newProgress, 5));
            }
        }

        /** A page may show one dialog or notice per interval; a loop cannot cover the screen. */
        private long lastPageDialog;

        private boolean pageDialogAllowed() {
            long now = SystemClock.elapsedRealtime();
            if (showing(pageConfirm) || now - lastPageDialog < PAGE_DIALOG_INTERVAL_MILLIS) {
                return false;
            }
            lastPageDialog = now;
            return true;
        }

        @Override
        public boolean onJsAlert(WebView view, String url, String message, JsResult result) {
            if (view == webView && pageDialogAllowed()) {
                showNotice(pageMessage(message));
            }
            result.confirm();
            return true;
        }

        @Override
        public boolean onJsConfirm(WebView view, String url, String message, JsResult result) {
            if (view != webView || !pageDialogAllowed()) {
                result.cancel();
                return true;
            }
            if (closedRendered()) {
                // Nothing a page asks for covers the resting screen.
                result.cancel();
                return true;
            }
            pageConfirm = new AlertDialog.Builder(KioskHostActivity.this)
                    .setMessage(pageMessage(message))
                    .setPositiveButton(android.R.string.ok, (dialog, which) -> result.confirm())
                    .setNegativeButton(android.R.string.cancel, (dialog, which) -> result.cancel())
                    .setOnCancelListener(dialog -> result.cancel())
                    .show();
            return true;
        }

        @Override
        public boolean onJsPrompt(WebView view, String url, String message, String defaultValue,
                                  JsPromptResult result) {
            result.cancel();
            return true;
        }

        @Override
        public boolean onJsBeforeUnload(WebView view, String url, String message, JsResult result) {
            result.confirm();
            return true;
        }

        @Override
        public void onPermissionRequest(PermissionRequest request) {
            request.deny();
        }

        @Override
        public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback callback) {
            callback.invoke(origin, false, false);
        }
    }

    /** A page-supplied message, bounded and isolated, for an in-app notice. */
    private String pageMessage(String message) {
        String text = message == null ? "" : message.trim();
        if (text.length() > 240) {
            text = text.substring(0, 240) + str(R.string.kiosk_glyph_ellipsis);
        }
        return BidiText.bidiIsolated(text);
    }

    private final class ContainedWebViewClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return view != webView || blockIfOutsideOrigin(request.getUrl() == null ? "" : request.getUrl().toString());
        }

        @Override
        @SuppressWarnings("deprecation")
        public boolean shouldOverrideUrlLoading(WebView view, String url) {
            return view != webView || blockIfOutsideOrigin(url);
        }

        @Override
        public void onPageStarted(WebView view, String url, Bitmap favicon) {
            enforcePostNavigation(view, url);
            if (view == webView) {
                KioskWebCompat.onPageStarted(KioskWebCompat.of(view), webCompatAtDocumentStart);
                handle(offlineState.pageStarted());
            }
        }

        @Override
        public void doUpdateVisitedHistory(WebView view, String url, boolean isReload) {
            // Covers same-document History API changes, which do not pass
            // through shouldOverrideUrlLoading.
            enforcePostNavigation(view, url);
        }

        @Override
        public void onPageCommitVisible(WebView view, String url) {
            enforcePostNavigation(view, url);
            if (view == webView) {
                handle(offlineState.contentVisible());
            }
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            if (view != webView) {
                return;
            }
            enforcePostNavigation(view, url);
            progress.setVisibility(View.GONE);
            handle(offlineState.pageFinished());
            if (clearHistoryOnLoad
                    && guard(url).allowed()) {
                clearHistoryOnLoad = false;
                view.clearHistory();
            }
            CookieManager.getInstance().flush();
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            // Fail closed: never proceed through a TLS error.
            handler.cancel();
            if (view == webView) {
                showError(str(R.string.kiosk_host_tls));
            }
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request != null && request.isForMainFrame() && view == webView) {
                // A friendly page over the WebView's own error page, with a big
                // retry and an automatic one when the network comes back.
                handle(offlineState.mainFrameError());
            }
        }

        @Override
        public void onReceivedHttpError(WebView view, WebResourceRequest request,
                                        android.webkit.WebResourceResponse response) {
            if (request != null && request.isForMainFrame() && view == webView && response != null) {
                handle(offlineState.mainFrameHttpError(response.getStatusCode()));
            }
        }

        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            // Without this the renderer taking itself down kills the whole
            // process, and this process is HOME while kiosk holds.
            if (view != webView) {
                return true;
            }
            Log.e(TAG, "Kiosk WebView renderer gone; crashed="
                    + (detail != null && detail.didCrash()));
            webContainer.removeView(webView);
            webView.destroy();
            webView = null;
            siteUrl = "";
            showError(str(R.string.kiosk_host_renderer_gone));
            return true;
        }

        private boolean blockIfOutsideOrigin(String url) {
            KioskNavigationGuard.Verdict verdict = guard(url);
            if (verdict.allowed()) {
                return false;
            }
            Log.i(TAG, "Blocked kiosk navigation: " + verdict.reason());
            showNotice(str(R.string.kiosk_blocked_friendly));
            return true;
        }

        /**
         * Re-checks the URL after WebView has accepted a navigation. Android does
         * not promise shouldOverrideUrlLoading for POST requests, server
         * redirects, script assignment, or every history mutation.
         */
        private void enforcePostNavigation(WebView view, String url) {
            KioskNavigationGuard.Verdict verdict = guard(url);
            if (verdict.allowed()) {
                return;
            }
            Log.i(TAG, "Reasserting kiosk site after navigation: " + verdict.reason());
            resetToConfiguredSite(view, true);
        }
    }

    // ------------------------------------------------------------- single app

    /** Starts the pinned target exactly once per host instance. */
    private void launchTarget(String packageName) {
        Intent launch = getPackageManager().getLaunchIntentForPackage(packageName);
        if (launch == null) {
            showError(str(R.string.kiosk_host_target_unavailable));
            return;
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        targetLaunched = true;
        launchedTarget = packageName;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                // API 28+ starts the target directly into lock task.
                ActivityOptions options = ActivityOptions.makeBasic();
                options.setLockTaskEnabled(true);
                startActivity(launch, options.toBundle());
            } else {
                startActivity(launch);
            }
            errorView.setVisibility(View.GONE);
            homeView.setVisibility(View.GONE);
            launcherView.setVisibility(View.GONE);
        } catch (RuntimeException exception) {
            Log.e(TAG, "Kiosk target launch failed", exception);
            targetLaunched = false;
            showError(str(R.string.kiosk_host_target_unavailable));
        }
    }

    // --------------------------------------------------------------- lockTask

    private void enterLockTask() {
        if (lockTaskRequested && isInLockTask()) {
            return;
        }
        try {
            startLockTask();
            lockTaskRequested = true;
        } catch (RuntimeException exception) {
            // Not allowlisted yet (policy apply still in flight) or unsupported.
            Log.e(TAG, "startLockTask failed", exception);
        }
    }

    private void releaseLockTask() {
        if (!isInLockTask()) {
            return;
        }
        try {
            stopLockTask();
        } catch (RuntimeException exception) {
            Log.e(TAG, "stopLockTask failed", exception);
        } finally {
            lockTaskRequested = false;
        }
    }

    private boolean isInLockTask() {
        ActivityManager manager = getSystemService(ActivityManager.class);
        return manager != null
                && manager.getLockTaskModeState() != ActivityManager.LOCK_TASK_MODE_NONE;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
