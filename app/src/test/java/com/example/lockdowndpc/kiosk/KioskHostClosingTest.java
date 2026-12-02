package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Dialog;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.view.View;

import com.example.lockdowndpc.classroom.SchoolClock;
import com.example.lockdowndpc.classroom.SchoolHours;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;
import org.robolectric.shadows.ShadowLooper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;

/**
 * #174: the kiosk host's resting screen counts as shown for a school-hours
 * closing only with nothing over it. A dialog open at closing time (the End
 * lesson confirmation) is dismissed, and a window over the resting screen
 * keeps the closing unconfirmed until it is gone.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34, qualifiers = "w1280dp-h800dp-land")
public final class KioskHostClosingTest {
    private static final SchoolHours ON = SchoolHours.DEFAULT.withEnabled(true);
    private static final List<KioskSite> TWO = List.of(
            new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
            new KioskSite("קידום קריאה", "https://kidumlemida.com/"));

    private Context context;

    /** 2026-12-01 is a Tuesday. */
    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(ON.zone()).toInstant();
    }

    private static void clock(String local) {
        SchoolClock.setForTesting(Clock.fixed(at(local), ON.zone()));
    }

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        KioskHostActivity.resetScreensForTesting();
        context.getPackageManager().setComponentEnabledSetting(
                new ComponentName(context, KioskHostActivity.class),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
        clock("2026-12-01T15:59");
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertNotNull(authority);
        assertTrue(AuthorizedPolicyWriter.setSchoolHours(context, authority, ON));
        // A newly provisioned tablet: End lesson is shown (an upgraded one defaults to off).
        assertTrue(AuthorizedPolicyWriter.setSessionReset(context, authority,
                com.example.lockdowndpc.classroom.SessionReset.PROVISIONING_DEFAULT));
        PolicyReconciliationCoordinator.callOnPolicyThread(() -> true);
        AdminSession.lock();
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_mode", "MULTI_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_sites", KioskSites.encodeSites(TWO))
                .commit());
    }

    @After
    public void tearDown() {
        SchoolClock.setForTesting(null);
        AdminSession.lock();
        KioskHostActivity.resetScreensForTesting();
    }

    @Test
    public void closingDismissesTheEndLessonDialogAndConfirmsOnlyAnUncoveredRestingScreen() {
        ActivityController<KioskHostActivity> controller =
                Robolectric.buildActivity(KioskHostActivity.class).setup();
        controller.windowFocusChanged(true);
        KioskHostActivity host = controller.get();
        assertEquals("open: the tiles, not the resting screen", View.GONE, host.restView.getVisibility());
        assertFalse(KioskHostActivity.closedScreenInFront());

        // A teacher long-presses End lesson just before closing: its confirmation is open.
        assertEquals(View.VISIBLE, host.endLesson.getVisibility());
        host.endLesson.performLongClick();
        ShadowLooper.idleMainLooper();
        Dialog confirmation = ShadowDialog.getLatestDialog();
        assertNotNull(confirmation);
        assertTrue(confirmation.isShowing());

        // Closing time: the host's own check turns it to the resting screen.
        clock("2026-12-01T16:00");
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(Duration.ofSeconds(11));
        assertEquals(View.VISIBLE, host.restView.getVisibility());
        assertFalse("the End lesson confirmation stayed over the resting screen", confirmation.isShowing());
        assertFalse(host.screenCovered());
        assertTrue(KioskHostActivity.closedScreenInFront());

        // Something else takes the window over the resting screen: not confirmed.
        controller.windowFocusChanged(false);
        assertTrue(host.screenCovered());
        assertFalse("a covered resting screen confirmed the closing", KioskHostActivity.closedScreenInFront());
        // It goes away: the resting screen is shown again.
        controller.windowFocusChanged(true);
        assertTrue(KioskHostActivity.closedScreenInFront());
    }
}
