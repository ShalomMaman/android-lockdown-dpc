package com.example.lockdowndpc.devicematrix;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.Instrumentation;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;

import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskNavigationGuard;
import com.example.lockdowndpc.kiosk.KioskOrigin;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Collection;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/**
 * Device-matrix smoke suite for the deployed shape: a two-site student kiosk.
 *
 * <p>Runs on a real Android runtime (CI emulators, API 26 to latest) with this
 * app provisioned as device owner by {@code adb shell dpm set-device-owner}. It
 * drives the same public entry points the console uses: arm a MULTI_SITE
 * profile, enter kiosk, let the kiosk host take lock task, and check that the
 * stored containment set refuses a foreign origin.
 *
 * <p>Without device owner the suite is skipped, unless the instrumentation is
 * run with {@code -e requireDeviceOwner true}, which CI always passes, so a
 * provisioning failure cannot turn into a silently green run.
 */
@RunWith(AndroidJUnit4.class)
public class MultiSiteKioskSmokeTest {

    private static final long TIMEOUT_MS = 30_000;
    private static final String SITE_A = "https://example.com/";
    private static final String SITE_B = "https://example.org/";
    private static final String HOST_ACTIVITY = "com.example.lockdowndpc.kiosk.KioskHostActivity";

    private Instrumentation instrumentation;
    private Context context;
    private DevicePolicyManager dpm;
    private ActivityManager activityManager;

    @Before
    public void setUp() {
        instrumentation = InstrumentationRegistry.getInstrumentation();
        context = instrumentation.getTargetContext();
        dpm = context.getSystemService(DevicePolicyManager.class);
        activityManager = context.getSystemService(ActivityManager.class);

        boolean owner = dpm != null && dpm.isDeviceOwnerApp(context.getPackageName());
        String message = "app is not device owner; run: adb shell dpm set-device-owner "
                + context.getPackageName() + "/.admin.LockdownAdminReceiver";
        if ("true".equals(InstrumentationRegistry.getArguments().getString("requireDeviceOwner"))) {
            assertTrue(message, owner);
        } else {
            assumeTrue(message, owner);
        }

        // A device provisioned over adb has no stored management mode yet. Local
        // PIN management is what the pilot runs; the session stands in for a
        // successful PIN prompt.
        assertTrue("could not select local management", ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
    }

    @After
    public void tearDown() {
        if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
            return;
        }
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        if (KioskConfigStore.isActive(context)) {
            KioskController.requestExit(context, authority, null);
        }
        KioskController.requestClear(context, authority, null);
        // Clearing the lock-task allowlist ends lock task for the host's task.
        waitFor("lock task released", () ->
                activityManager.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_NONE);
        AdminSession.lock();
    }

    @Test
    public void multiSiteKioskHostLaunchesInLockTask() {
        AdminAuthority authority = configureTwoSites();

        KioskController.Result entered = KioskController.requestEnter(context, authority, null);
        assertTrue("enter refused: " + entered, entered.allowed());
        assertEquals(KioskState.ACTIVE, KioskConfigStore.readState(context));
        assertTrue("kiosk host package not lock-task permitted",
                dpm.isLockTaskPermitted(context.getPackageName()));

        Intent host = new Intent(Intent.ACTION_MAIN)
                .setClassName(context, HOST_ACTIVITY)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(host);

        waitFor("kiosk host resumed", () -> resumedActivity(HOST_ACTIVITY));
        waitFor("lock task mode LOCKED", () ->
                activityManager.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_LOCKED);
    }

    @Test
    public void multiSiteKioskRefusesForeignOrigin() {
        configureTwoSites();

        // Arming stores the profile but never locks the device.
        assertEquals(ActivityManager.LOCK_TASK_MODE_NONE, activityManager.getLockTaskModeState());

        // The containment set the kiosk host enforces, read back from storage.
        Collection<KioskOrigin> allowed = KioskController.validate(context).allowedOrigins();
        assertEquals("two configured origins expected: " + allowed, 2, allowed.size());

        assertTrue(KioskNavigationGuard.evaluateAny(allowed, SITE_A + "lesson?id=1").allowed());
        assertTrue(KioskNavigationGuard.evaluateAny(allowed, SITE_B).allowed());

        KioskNavigationGuard.Verdict foreign =
                KioskNavigationGuard.evaluateAny(allowed, "https://blocked.example.net/");
        assertFalse("foreign origin allowed", foreign.allowed());
        assertEquals("external-origin", foreign.reason());

        assertFalse("cleartext variant of an allowed site allowed",
                KioskNavigationGuard.evaluateAny(allowed, "http://example.com/").allowed());
        assertFalse("intent: escape allowed",
                KioskNavigationGuard.evaluateAny(allowed,
                        "intent://example.com/#Intent;scheme=https;end").allowed());
        assertFalse("other port allowed",
                KioskNavigationGuard.evaluateAny(allowed, "https://example.com:8443/").allowed());
    }

    private AdminAuthority configureTwoSites() {
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull("no local admin authority", authority);
        KioskConfig config = KioskConfig.multiSite(
                List.of(new KioskSite("Site A", SITE_A), new KioskSite("Site B", SITE_B)),
                List.of());
        KioskController.Result configured =
                KioskController.requestConfigure(context, config, authority, null);
        assertTrue("configure refused: " + configured, configured.allowed());
        assertEquals(KioskState.ARMED, KioskConfigStore.readState(context));
        assertEquals(KioskMode.MULTI_SITE, KioskConfigStore.readConfig(context).mode());
        return authority;
    }

    private boolean resumedActivity(String className) {
        AtomicBoolean found = new AtomicBoolean(false);
        instrumentation.runOnMainSync(() -> {
            for (Activity activity : ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)) {
                if (activity.getClass().getName().equals(className)) {
                    found.set(true);
                }
            }
        });
        return found.get();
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
