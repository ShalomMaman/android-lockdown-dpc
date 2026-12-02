package com.example.lockdowndpc.devicematrix;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlarmManager;
import android.app.Instrumentation;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.webkit.WebView;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;

import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.classroom.SchoolClock;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.classroom.SchoolHoursScheduler;
import com.example.lockdowndpc.classroom.SessionResetScheduler;
import com.example.lockdowndpc.kiosk.KioskApp;
import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskHostActivity;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter;
import com.example.lockdowndpc.policy.LockdownPackages;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

/**
 * #174 on a real Android runtime: an app tile in the foreground at closing
 * time is closed, the kiosk host and its resting screen come back to the
 * front, the tile cannot be reopened while closed, and the tiles return when
 * the hours open.
 *
 * <p>The tile is opened through {@link KioskHostActivity#launchAppTile}, the
 * path a student's tap takes, so Android 8.x (API 26-27, plain launch into the
 * allowlisted task) and Android 9+ (lock task launch option) are both covered
 * by the matrix. Time is moved with {@link SchoolClock} and the school-hours
 * alarm's broadcast is delivered by the test instead of waiting for it; the
 * test date is more than a year ahead, so the real alarms it arms never fire
 * during the run.
 */
@RunWith(AndroidJUnit4.class)
public class SchoolHoursTileClosingTest {

    private static final long TIMEOUT_MS = 30_000;
    private static final String SITE = "https://example.com/";
    private static final String HOST_ACTIVITY = "com.example.lockdowndpc.kiosk.KioskHostActivity";
    private static final SchoolHours HOURS = SchoolHours.DEFAULT.withEnabled(true);

    private Instrumentation instrumentation;
    private Context context;
    private DevicePolicyManager dpm;
    private ActivityManager activityManager;
    /** The test APK: an ordinary, launchable package outside Device Guard. */
    private String tile;

    @Before
    public void setUp() {
        instrumentation = InstrumentationRegistry.getInstrumentation();
        context = instrumentation.getTargetContext();
        dpm = context.getSystemService(DevicePolicyManager.class);
        activityManager = context.getSystemService(ActivityManager.class);
        tile = instrumentation.getContext().getPackageName();

        boolean owner = dpm != null && dpm.isDeviceOwnerApp(context.getPackageName());
        String message = "app is not device owner; run: adb shell dpm set-device-owner "
                + context.getPackageName() + "/.admin.LockdownAdminReceiver";
        if ("true".equals(InstrumentationRegistry.getArguments().getString("requireDeviceOwner"))) {
            assertTrue(message, owner);
        } else {
            assumeTrue(message, owner);
        }
        assertTrue("could not select local management", ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        requireFreshWebViewProcess();
    }

    /**
     * The kiosk's tile containment suspends every browser, and on Android 8/9
     * images Chrome is often the WebView provider. Suspending a package
     * force-stops it, and Android kills every process that has loaded its code
     * with it. When an earlier test in this process showed a WebView (the
     * multi-site smoke test does), that is the instrumentation process itself,
     * so the run would end in "Process crashed" rather than a result. The
     * device matrix therefore runs this class in its own instrumentation
     * process ({@code -e isolatedTileTest true}); run with other WebView tests
     * in one process, it is skipped instead.
     */
    private void requireFreshWebViewProcess() {
        PackageInfo provider;
        try {
            provider = WebView.getCurrentWebViewPackage();
        } catch (RuntimeException unknown) {
            return;
        }
        if (provider == null || provider.applicationInfo == null) {
            return;
        }
        String packageName = provider.packageName;
        boolean contained = LockdownPackages.ALWAYS_BLOCKED.contains(packageName)
                || LockdownPackages.KNOWN_BROWSER_AND_SOCIAL.contains(packageName)
                || KioskController.hasBrowserEvidence(context, packageName);
        boolean suspended;
        try {
            suspended = dpm.isPackageSuspended(LockdownAdminReceiver.componentName(context), packageName);
        } catch (PackageManager.NameNotFoundException gone) {
            return;
        }
        if (!contained || suspended || !loadedInThisProcess(provider.applicationInfo.sourceDir)) {
            return;
        }
        String message = "WebView provider " + packageName + " is loaded in this process and the tile"
                + " containment will suspend it (Android kills this process with it); run this class alone:"
                + " am instrument -e class " + getClass().getName() + " -e isolatedTileTest true";
        if ("true".equals(InstrumentationRegistry.getArguments().getString("isolatedTileTest"))) {
            fail(message);
        }
        assumeTrue(message, false);
    }

    private static boolean loadedInThisProcess(String sourceDir) {
        if (sourceDir == null || sourceDir.isEmpty()) {
            return false;
        }
        try (BufferedReader maps = new BufferedReader(new InputStreamReader(
                new java.io.FileInputStream("/proc/self/maps"), StandardCharsets.UTF_8))) {
            for (String line = maps.readLine(); line != null; line = maps.readLine()) {
                if (line.endsWith(sourceDir)) {
                    return true;
                }
            }
        } catch (IOException unreadable) {
            // Unknown: assume not loaded; a crash would still show in the run.
        }
        return false;
    }

    @After
    public void tearDown() {
        SchoolClock.setForTesting(null);
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            return;
        }
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        AuthorizedPolicyWriter.setSchoolHours(context, authority, SchoolHours.DEFAULT);
        if (KioskConfigStore.isActive(context)) {
            KioskController.requestExit(context, authority, null);
        }
        KioskController.requestClear(context, authority, null);
        waitFor("lock task released", () ->
                activityManager.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE);
        AdminSession.lock();
    }

    @Test
    public void anAppTileOpenAtClosingTimeIsClosedAndReturnsAtOpening() {
        ZoneId zone = HOURS.zone();
        // A school day more than a year ahead, followed by another school day.
        LocalDate day = LocalDate.now(zone).plusDays(400);
        while (!HOURS.days().contains(day.getDayOfWeek()) || !HOURS.days().contains(day.plusDays(1).getDayOfWeek())) {
            day = day.plusDays(1);
        }
        Instant beforeClosing = day.atTime(HOURS.end().minusMinutes(1)).atZone(zone).toInstant();
        Instant closing = day.atTime(HOURS.end()).atZone(zone).toInstant();
        Instant opening = day.plusDays(1).atTime(HOURS.start()).atZone(zone).toInstant();
        Instant nextClosing = day.plusDays(1).atTime(HOURS.end()).atZone(zone).toInstant();
        assertEquals(opening, HOURS.nextChange(closing, 0L).toInstant());
        setClock(beforeClosing);

        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull("no local admin authority", authority);
        assertTrue("school hours not saved", AuthorizedPolicyWriter.setSchoolHours(context, authority, HOURS));
        KioskConfig config = KioskConfig.multiSite(List.of(new KioskSite("Site", SITE)), List.of(),
                List.of(new KioskApp("Tile", tile)));
        KioskController.Result configured = KioskController.requestConfigure(context, config, authority, null);
        assertTrue("configure refused: " + configured, configured.allowed());
        KioskController.Result entered = KioskController.requestEnter(context, authority, null);
        assertTrue("enter refused: " + entered, entered.allowed());
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context));
        assertTrue("tile not permitted in school hours (containment verified: "
                        + KioskConfigStore.isTileContainmentVerified(context) + ")",
                dpm.isLockTaskPermitted(tile));
        // The kiosk pass armed the closing from the instant it built the allowlist.
        assertEquals(closing.toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        assertAlarmModeReported();

        context.startActivity(new Intent(Intent.ACTION_MAIN)
                .setClassName(context, HOST_ACTIVITY)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitFor("kiosk host resumed", () -> resumedHost() != null);
        waitFor("lock task mode LOCKED", () ->
                activityManager.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_LOCKED);

        // A student opens the app tile; it is in the foreground at closing time.
        openTile();
        waitFor("app tile in the foreground", () -> foreground(tile));

        setClock(closing);
        deliverSchoolHoursAlarm();
        waitFor("tile removed from lock task", () -> !dpm.isLockTaskPermitted(tile));
        waitFor("tile no longer in the foreground", () -> !foreground(tile));
        waitFor("kiosk host back in front", () -> resumedHost() != null);
        assertEquals(ActivityManager.LOCK_TASK_MODE_LOCKED, activityManager.getLockTaskModeState());
        assertEquals(opening.toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        assertClosingVerified();

        // While closed the tile does not open again.
        openTile();
        SystemClock.sleep(3_000);
        assertFalse("tile reopened while closed", foreground(tile));
        assertNotNull("kiosk host left the front while closed", resumedHost());
        assertFalse(dpm.isLockTaskPermitted(tile));

        setClock(opening);
        deliverSchoolHoursAlarm();
        waitFor("tile permitted again at opening", () -> dpm.isLockTaskPermitted(tile));
        assertEquals(nextClosing.toEpochMilli(), SchoolHoursScheduler.lastArmed(context).triggerMillis());
        assertClosingVerified();
        openTile();
        waitFor("app tile opens again in school hours", () -> foreground(tile));

        // Back to the host before tear-down releases lock task. The tile's own
        // launch may still be settling and can resume on top of a host started
        // too early, so the host is brought forward until it stays in front.
        int[] steady = {0};
        waitFor("kiosk host resumed after the tile", () -> {
            if (resumedHost() != null) {
                return ++steady[0] >= 4;
            }
            steady[0] = 0;
            context.startActivity(new Intent(Intent.ACTION_MAIN)
                    .setClassName(context, HOST_ACTIVITY)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            return false;
        });
    }

    /** The alarm is exact whenever Android permits it, and a fallback is reported. */
    private void assertAlarmModeReported() {
        AlarmManager alarms = context.getSystemService(AlarmManager.class);
        boolean exactPermitted = Build.VERSION.SDK_INT < Build.VERSION_CODES.S || alarms.canScheduleExactAlarms();
        SchoolHoursScheduler.AlarmMode mode = SchoolHoursScheduler.lastArmed(context).mode();
        assertEquals(exactPermitted ? SchoolHoursScheduler.AlarmMode.EXACT : SchoolHoursScheduler.AlarmMode.INEXACT,
                mode);
        List<String> status = KioskController.readBackForStatus(context);
        assertNotNull(status);
        assertEquals(status.toString(), !exactPermitted, status.contains("kiosk-school-hours:alarm-inexact"));
    }

    /**
     * The lock task allowlist reads back as the hours require (no tile while
     * closed, the tile while open) and no closing or opening problem is
     * recorded. A closing counts only once the host is confirmed in front,
     * which its resume reports on the policy thread, so this waits for it.
     */
    private void assertClosingVerified() {
        List<String> last = new ArrayList<>();
        try {
            waitFor("closing or opening verified", () -> {
                List<String> status = KioskController.readBackForStatus(context);
                last.clear();
                if (status == null) {
                    last.add("no status (not device owner)");
                    return false;
                }
                last.addAll(status);
                for (String problem : status) {
                    if (problem.startsWith("kiosk-readback:lock-task-")
                            || problem.startsWith("kiosk-school-hours:")
                            && !problem.startsWith("kiosk-school-hours:alarm-")) {
                        return false;
                    }
                }
                return true;
            });
        } catch (AssertionError timedOut) {
            throw new AssertionError(timedOut.getMessage() + ": " + last, timedOut);
        }
    }

    private void setClock(Instant at) {
        SchoolClock.setForTesting(Clock.fixed(at, HOURS.zone()));
    }

    /** What the school-hours alarm sends when it fires (the receiver is not exported; same app). */
    private void deliverSchoolHoursAlarm() {
        context.sendBroadcast(new Intent(context, SessionResetScheduler.SessionResetReceiver.class)
                .setAction(SchoolHoursScheduler.ACTION_BOUNDARY));
    }

    private void openTile() {
        KioskHostActivity host = resumedHost();
        assertNotNull("kiosk host not in front", host);
        instrumentation.runOnMainSync(() -> host.launchAppTile(tile));
    }

    private KioskHostActivity resumedHost() {
        AtomicReference<KioskHostActivity> found = new AtomicReference<>();
        instrumentation.runOnMainSync(() -> {
            for (Activity activity : ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)) {
                if (activity instanceof KioskHostActivity host) {
                    found.set(host);
                }
            }
        });
        return found.get();
    }

    /**
     * Whether an activity of {@code packageName} is the resumed one, from
     * {@code dumpsys activity activities} ({@code mResumedActivity} on older
     * releases, {@code topResumedActivity} / {@code ResumedActivity} on newer).
     * The tile runs in its own process, out of reach of the lifecycle monitor.
     */
    private boolean foreground(String packageName) {
        String marker = " " + packageName + "/";
        for (String line : shell("dumpsys activity activities")) {
            String trimmed = line.trim();
            if ((trimmed.startsWith("mResumedActivity") || trimmed.startsWith("topResumedActivity")
                    || trimmed.startsWith("ResumedActivity")) && trimmed.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private List<String> shell(String command) {
        ParcelFileDescriptor output = instrumentation.getUiAutomation().executeShellCommand(command);
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ParcelFileDescriptor.AutoCloseInputStream(output), StandardCharsets.UTF_8))) {
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                lines.add(line);
            }
            return lines;
        } catch (IOException unreadable) {
            throw new AssertionError("shell output unreadable: " + command, unreadable);
        }
    }

    private static void waitFor(String what, BooleanSupplier condition) {
        long deadline = SystemClock.elapsedRealtime() + TIMEOUT_MS;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            SystemClock.sleep(250);
        }
        fail("timed out waiting for " + what);
    }
}
