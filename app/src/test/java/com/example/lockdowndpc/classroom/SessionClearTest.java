package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

import android.app.AlarmManager;
import android.content.Context;
import android.content.Intent;
import android.os.Looper;
import android.os.SystemClock;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.RoboCookieManager;
import android.webkit.ValueCallback;
import android.webkit.WebStorage;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ClassroomStore;
import com.example.lockdowndpc.policy.ManagementModeStore;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowAlarmManager.ScheduledAlarm;
import org.robolectric.shadows.ShadowSystemClock;

import java.io.File;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32, shadows = {SessionClearTest.TestCookieManager.class,
        SessionClearTest.TestGeolocationPermissions.class, SessionClearTest.TestWebStorage.class})
public class SessionClearTest {
    private final Context context = RuntimeEnvironment.getApplication();
    private static Cookies cookies = new Cookies();
    private static boolean webStorageUnavailable;
    private static boolean webStorageError;

    @Before
    public void resetProvider() {
        cookies = new Cookies();
        webStorageUnavailable = false;
        webStorageError = false;
    }

    @Test
    public void aClearDeletesTheWebViewCacheForgetsTheTileAndIsRecordedOnce() throws Exception {
        File cache = new File(context.getCacheDir(), "WebView/Default/HTTP Cache");
        assertTrue(cache.mkdirs());
        Files.writeString(new File(cache, "entry").toPath(), "page");
        KioskConfigStore.writeLastSite(context, 2);
        long generation = ClassroomStore.readSessionGeneration(context);
        List<Boolean> results = new ArrayList<>();

        SessionClear.clear(context, SessionClear.TRIGGER_BUTTON, results::add);
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(6));

        assertEquals(List.of(true), results);
        assertFalse(new File(context.getCacheDir(), "WebView").exists());
        assertEquals(-1, KioskConfigStore.readLastSite(context));
        assertEquals(generation + 1, ClassroomStore.readSessionGeneration(context));
        assertTrue(ClassroomStore.readLastSessionClear(context) > 0L);
        assertFalse(ClassroomStore.isSessionClearPending(context));
    }

    @Test
    public void aStorageExceptionIsAuditedAndKeepsTheNightlyClearOwed() {
        assertTrue(ManagementModeStore.selectLocal(context));
        ClassroomStore.recordFromProvisioning(context, null);
        webStorageUnavailable = true;
        List<Boolean> results = new ArrayList<>();
        cookies.setCookie("https://example.test", "session=fixture");

        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, results::add);

        assertFailure(results, "web-data");
        assertFalse(cookies.hasCookies());
        assertTrue(SessionResetScheduler.owed(context));
    }

    @Test
    public void aNegativeCookieResultWithCookiesRemainingFailsTheClear() {
        cookies.setCookie("https://example.test", "session=fixture");
        cookies.reportNothingRemoved = true;
        List<Boolean> results = new ArrayList<>();

        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, results::add);

        assertFailure(results, "cookies");
    }

    @Test
    public void anAlreadyEmptyCookieJarCanCompleteTheClear() {
        cookies.reportNothingRemoved = true;
        List<Boolean> results = new ArrayList<>();

        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, results::add);

        assertEquals(List.of(true), results);
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void timeoutFailsOnceAndBootCatchUpCanRetryDespiteALateCookieCallback() {
        assertTrue(ManagementModeStore.selectLocal(context));
        ClassroomStore.recordFromProvisioning(context, null);
        cookies.delayRemoval = true;
        List<Boolean> results = new ArrayList<>();
        List<Boolean> overlapping = new ArrayList<>();

        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, results::add);
        SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, overlapping::add);
        assertTrue(results.isEmpty());
        assertTrue(overlapping.isEmpty());
        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertNotNull(retryAlarm());
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(6));
        cookies.pending.onReceiveValue(true);

        assertFailure(results, "cookies-timeout");
        assertEquals(List.of(false), overlapping);
        assertTrue(SessionResetScheduler.owed(context));
        cookies.delayRemoval = false;
        new SessionResetScheduler.SessionResetReceiver().onReceive(context,
                new Intent(SessionResetScheduler.ACTION_CATCH_UP));
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertFalse(SessionResetScheduler.owed(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void failureRetriesOnTheRunningTabletWithCappedBackoffAndDisarmsOnSuccess() {
        assertEquals(SessionReset.Mode.OFF, ClassroomStore.readSessionReset(context).mode());
        webStorageUnavailable = true;
        SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, null);
        assertTrue(SessionResetScheduler.owed(context));

        for (long minutes : new long[] {2, 4, 8, 15, 15}) {
            ScheduledAlarm retry = retryAlarm();
            assertNotNull(retry);
            assertEquals(AlarmManager.ELAPSED_REALTIME_WAKEUP, retry.getType());
            assertTrue(retry.isAllowWhileIdle());
            assertEquals(SystemClock.elapsedRealtime() + Duration.ofMinutes(minutes).toMillis(),
                    retry.getTriggerAtMs());
            assertEquals(0L, ClassroomStore.readSessionGeneration(context));
            fire(retry);
        }

        webStorageUnavailable = false;
        ScheduledAlarm lastRetry = retryAlarm();
        assertNotNull(lastRetry);
        fire(lastRetry);
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertFalse(SessionResetScheduler.owed(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
        assertNull(retryAlarm());

        deliver(lastRetry);
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void sixFailedRetriesKeepTheSitesClosedAndTheNextNightlyRunSummarizesThem() {
        webStorageUnavailable = true;
        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, null);

        ScheduledAlarm lastRetry = null;
        for (int retry = 0; retry < 6; retry++) {
            lastRetry = retryAlarm();
            assertNotNull(lastRetry);
            fire(lastRetry);
        }

        assertNull(retryAlarm());
        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertEquals(7L, ClassroomStore.readSessionClearAttempt(context));
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());

        ShadowSystemClock.advanceBy(Duration.ofMinutes(15));
        deliver(lastRetry);
        SessionResetScheduler.catchUpPending(context);
        SessionResetScheduler.onSystemEvent(context, Intent.ACTION_MY_PACKAGE_REPLACED);
        shadowOf(Looper.getMainLooper()).idle();

        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertEquals(7L, ClassroomStore.readSessionClearAttempt(context));
        assertNull(retryAlarm());
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());

        new SessionResetScheduler.SessionResetReceiver().onReceive(context,
                new Intent(SessionResetScheduler.ACTION_NIGHTLY));

        assertEquals(1L, ClassroomStore.readSessionClearAttempt(context));
        assertNotNull(retryAlarm());
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code(),
                AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());
        assertTrue(AuditLog.formatted(context).contains(repeatSummary(6)));
    }

    @Test
    public void restartingTheKioskRestoresTheAlarmWithoutShorteningOrExtendingItsDeadline() {
        webStorageUnavailable = true;
        SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, null);
        ScheduledAlarm original = retryAlarm();
        assertNotNull(original);
        long deadline = original.getTriggerAtMs();
        context.getSystemService(AlarmManager.class).cancel(original.operation);
        assertNull(retryAlarm());

        webStorageUnavailable = false;
        ShadowSystemClock.advanceBy(Duration.ofMinutes(1));
        SessionResetScheduler.catchUpPending(context);
        shadowOf(Looper.getMainLooper()).idle();
        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertNotNull(retryAlarm());
        assertEquals(deadline, retryAlarm().getTriggerAtMs());

        ShadowSystemClock.advanceBy(Duration.ofSeconds(59));
        SessionResetScheduler.catchUpPending(context);
        shadowOf(Looper.getMainLooper()).idle();
        assertEquals(1L, ClassroomStore.readSessionClearAttempt(context));
        assertEquals(deadline, retryAlarm().getTriggerAtMs());

        fire(retryAlarm());
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
        assertNull(retryAlarm());
    }

    @Test
    public void endLessonFailuresAndSuccessesUseThePinlessCountersIncludingTheirRetries() {
        AuditLog.append(context, AuditEvent.PIN_SET, "Retained security entry");
        webStorageUnavailable = true;
        for (int click = 0; click < 60; click++) {
            SessionClear.clear(context, SessionClear.TRIGGER_BUTTON, null);
        }
        fire(retryAlarm());

        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertTrue(AuditLog.formatted(context).contains("kiosk.session.clear.failed ×61 (retry-web-data)"));
        assertTrue(sessionAuditCodes().isEmpty());

        webStorageUnavailable = false;
        fire(retryAlarm());
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertTrue(AuditLog.formatted(context).contains("retry-cleared-61-additional-failures"));

        for (int click = 0; click < 60; click++) {
            SessionClear.clear(context, SessionClear.TRIGGER_BUTTON, null);
        }
        assertEquals(List.of(AuditEvent.PIN_SET.code()),
                AuditLog.codes(context).stream().map(AuditLog.CodeEntry::code).toList());
        assertTrue(AuditLog.formatted(context).contains("kiosk.session.cleared ×61 (button-cleared)"));
        assertEquals(61L, ClassroomStore.readSessionGeneration(context));
        assertNull(retryAlarm());
    }

    @Test
    public void successfulManualClearSummarizesFailuresAndResetsTheRetryAndAuditCounters() {
        webStorageUnavailable = true;
        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, null);
        fire(retryAlarm());
        fire(retryAlarm());
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());

        webStorageUnavailable = false;
        List<Boolean> results = new ArrayList<>();
        SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, results::add);

        assertEquals(List.of(true), results);
        assertEquals(0L, ClassroomStore.readSessionClearAttempt(context));
        assertEquals(0L, ClassroomStore.readSessionClearRetryAt(context));
        assertNull(retryAlarm());
        assertTrue(AuditLog.formatted(context).lines().findFirst().orElseThrow().contains(repeatSummary(2)));

        webStorageUnavailable = true;
        SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, null);
        assertEquals(1L, ClassroomStore.readSessionClearAttempt(context));
        assertEquals(SystemClock.elapsedRealtime() + Duration.ofMinutes(2).toMillis(), retryAlarm().getTriggerAtMs());
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code(), AuditEvent.KIOSK_SESSION_CLEARED.code(),
                AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());
        assertFalse(AuditLog.formatted(context).lines().findFirst().orElseThrow().contains(repeatSummary(2)));
    }

    @Test
    public void packageReplacementResumesAnInterruptedClearEvenIfNightlyResetIsOff() {
        assertTrue(ClassroomStore.recordSessionClearStarted(context));
        assertNull(retryAlarm());

        SessionResetScheduler.onSystemEvent(context, Intent.ACTION_MY_PACKAGE_REPLACED);
        shadowOf(Looper.getMainLooper()).idle();

        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void screenStartupChecksForAnInterruptedClearAfterAProcessRestart() {
        SessionResetScheduler.catchUpPending(context);
        shadowOf(Looper.getMainLooper()).idle();
        assertEquals(0L, ClassroomStore.readSessionGeneration(context));

        assertTrue(ClassroomStore.recordSessionClearStarted(context));
        SessionResetScheduler.catchUpPending(context);
        shadowOf(Looper.getMainLooper()).idle();

        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void aStorageErrorReleasesTheAttemptForTheRetry() {
        webStorageError = true;
        List<Boolean> results = new ArrayList<>();

        assertThrows(AssertionError.class,
                () -> SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, results::add));

        assertFailure(results, "unexpected");
        assertNotNull(retryAlarm());
        webStorageError = false;
        fire(retryAlarm());
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    @Test
    public void anErrorInTheAsyncCookieCallbackReleasesTheAttemptForTheRetry() {
        cookies.delayRemoval = true;
        cookies.failFlush = true;
        List<Boolean> results = new ArrayList<>();
        SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE, results::add);

        assertThrows(AssertionError.class, () -> cookies.pending.onReceiveValue(true));

        assertFailure(results, "cookies");
        assertNotNull(retryAlarm());
        cookies.delayRemoval = false;
        cookies.failFlush = false;
        fire(retryAlarm());
        assertFalse(ClassroomStore.isSessionClearPending(context));
        assertEquals(1L, ClassroomStore.readSessionGeneration(context));
    }

    private ScheduledAlarm retryAlarm() {
        List<ScheduledAlarm> retries = shadowOf(context.getSystemService(AlarmManager.class))
                .getScheduledAlarms().stream()
                .filter(alarm -> alarm.operation != null && SessionResetScheduler.ACTION_RETRY.equals(
                        shadowOf(alarm.operation).getSavedIntent().getAction()))
                .toList();
        assertTrue(retries.size() <= 1);
        return retries.isEmpty() ? null : retries.get(0);
    }

    private void fire(ScheduledAlarm alarm) {
        ShadowSystemClock.advanceBy(Duration.ofMillis(alarm.getTriggerAtMs() - SystemClock.elapsedRealtime()));
        shadowOf(context.getSystemService(AlarmManager.class)).fireAlarm(alarm);
        shadowOf(Looper.getMainLooper()).idle();
    }

    private void deliver(ScheduledAlarm alarm) {
        new SessionResetScheduler.SessionResetReceiver().onReceive(context,
                shadowOf(alarm.operation).getSavedIntent());
    }

    private void assertFailure(List<Boolean> results, String reason) {
        assertEquals(List.of(false), results);
        assertTrue(ClassroomStore.isSessionClearPending(context));
        assertEquals(0L, ClassroomStore.readSessionGeneration(context));
        assertEquals(0L, ClassroomStore.readLastSessionClear(context));
        assertEquals(List.of(AuditEvent.KIOSK_SESSION_CLEAR_FAILED.code()), sessionAuditCodes());
        assertTrue(AuditLog.formatted(context).contains(reason));
    }

    private List<String> sessionAuditCodes() {
        return AuditLog.codes(context).stream().map(AuditLog.CodeEntry::code)
                .filter(code -> code.startsWith("kiosk.session.")).toList();
    }

    private String repeatSummary(long count) {
        return context.getString(R.string.audit_kiosk_session_clear_repeats, "", count).trim();
    }

    @Test
    public void aClearRefusesToRunOffTheMainThread() throws Exception {
        Throwable[] thrown = new Throwable[1];
        Thread worker = new Thread(() -> {
            try {
                SessionClear.clear(context, SessionClear.TRIGGER_NIGHTLY, null);
            } catch (Throwable expected) {
                thrown[0] = expected;
            }
        });
        worker.start();
        worker.join();
        assertTrue(thrown[0] instanceof IllegalStateException);
        assertThrows(IllegalStateException.class, () -> {
            throw (IllegalStateException) thrown[0];
        });
    }

    @Implements(CookieManager.class)
    public static class TestCookieManager {
        @Implementation
        protected static CookieManager getInstance() {
            return cookies;
        }
    }

    private static class Cookies extends RoboCookieManager {
        boolean reportNothingRemoved;
        boolean delayRemoval;
        boolean failFlush;
        ValueCallback<Boolean> pending;

        @Override
        public void flush() {
            if (failFlush) {
                throw new AssertionError("test cookie provider error");
            }
            super.flush();
        }

        @Override
        public void removeAllCookies(ValueCallback<Boolean> callback) {
            if (delayRemoval) {
                pending = callback;
            } else if (reportNothingRemoved) {
                callback.onReceiveValue(false);
            } else {
                super.removeAllCookies(callback);
            }
        }
    }

    @Implements(GeolocationPermissions.class)
    public static class TestGeolocationPermissions {
        @Implementation
        protected static GeolocationPermissions getInstance() {
            return Shadow.newInstanceOf(GeolocationPermissions.class);
        }
    }

    @Implements(WebStorage.class)
    public static class TestWebStorage {
        @Implementation
        protected static WebStorage getInstance() {
            if (webStorageError) {
                throw new AssertionError("test storage provider error");
            }
            if (webStorageUnavailable) {
                throw new IllegalStateException("test provider unavailable");
            }
            return Shadow.newInstanceOf(WebStorage.class);
        }
    }
}
