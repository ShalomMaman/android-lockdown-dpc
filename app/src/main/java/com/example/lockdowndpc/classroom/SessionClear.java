package com.example.lockdowndpc.classroom;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.WebStorage;
import android.webkit.WebViewDatabase;

import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.ClassroomStore;

import java.io.File;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Forgets the last student: every cookie (so every site sign-in), web storage
 * (local storage, IndexedDB, service workers), the WebView HTTP cache, saved
 * HTTP authentication and the remembered tile. The kiosk WebView is the only
 * WebView in this app, so this is exactly "the kiosk sites".
 *
 * <p>It only removes data. It opens nothing, grants nothing and changes no
 * policy, which is why the kiosk's "End lesson" button needs a long press and
 * a confirmation rather than the administrator PIN.
 *
 * <p>Runs on the main thread: the WebView storage classes require it.
 */
public final class SessionClear {
    public static final String TRIGGER_BUTTON = "button";
    public static final String TRIGGER_NIGHTLY = "nightly";
    public static final String TRIGGER_CATCH_UP = "catch-up";
    static final String TRIGGER_RETRY = "retry";
    public static final String TRIGGER_CONSOLE = "console";
    /** The PIN-guarded ADB shell bridge ({@code session-clear}). */
    public static final String TRIGGER_SHELL = "shell";

    private static final String TAG = "SessionClear";
    private static final long COOKIE_TIMEOUT_MILLIS = 5_000L;
    /** Main-thread only. Concurrent requests share the result of the clear already underway. */
    private static ClearAttempt active;

    private SessionClear() {}

    /** Closes the live kiosk page, clears its data, and reports success or failure on the main thread. */
    public static void clear(Context context, String trigger, Consumer<Boolean> done) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            throw new IllegalStateException("session-clear-off-main-thread");
        }
        ClearAttempt attempt = active;
        boolean start = attempt == null;
        if (start) {
            attempt = new ClearAttempt(context.getApplicationContext(), trigger);
        }
        if (done != null) {
            attempt.callbacks.add(done);
        }
        if (start) {
            active = attempt;
            boolean dispatched = false;
            try {
                attempt.run();
                dispatched = true;
            } finally {
                if (!dispatched) {
                    attempt.finish("unexpected");
                }
            }
        }
    }

    private static final class ClearAttempt {
        private final Context app;
        private final String trigger;
        private final List<Consumer<Boolean>> callbacks = new ArrayList<>();
        private final Handler main = new Handler(Looper.getMainLooper());
        private final Runnable timeout = () -> finish("cookies-timeout");
        private boolean pinless;

        ClearAttempt(Context app, String trigger) {
            this.app = app;
            this.trigger = trigger;
        }

        void run() {
            boolean retry = TRIGGER_RETRY.equals(trigger) && ClassroomStore.readSessionClearRetryAt(app) != 0L;
            pinless = TRIGGER_BUTTON.equals(trigger) || (retry && ClassroomStore.isSessionClearPinless(app));
            long attempt = retry ? ClassroomStore.readSessionClearAttempt(app) + 1L : 1L;
            long retryAt = SessionResetScheduler.retryDeadline(attempt);
            if (!retry && !pinless) {
                try {
                    AuditLog.startSessionClearRun(app);
                } catch (RuntimeException auditFailed) {
                    Log.w(TAG, "Could not reset the session clear audit");
                }
            }
            // SharedPreferences delivers an on-main write to the live host on this call stack.
            boolean prepared;
            try {
                prepared = tryClear(() -> ClassroomStore.recordSessionClearStarted(app, attempt, retryAt, pinless));
            } finally {
                // If preparing the new mark failed before updating it, the old deadline may be overdue.
                if (ClassroomStore.readSessionClearRetryAt(app) == retryAt) {
                    SessionResetScheduler.schedulePendingRetry(app);
                }
            }
            if (!prepared) {
                finish("prepare");
                return;
            }
            // Try the independent deletions even if one fails.
            boolean cleared = tryClear(() -> {
                WebStorage.getInstance().deleteAllData();
                return true;
            });
            cleared &= tryClear(() -> {
                WebViewDatabase.getInstance(app).clearHttpAuthUsernamePassword();
                return true;
            });
            cleared &= tryClear(() -> {
                GeolocationPermissions.getInstance().clearAll();
                return true;
            });
            cleared &= tryClear(() -> deleteRecursively(new File(app.getCacheDir(), "WebView")));
            cleared &= tryClear(() -> KioskConfigStore.forgetLastSite(app));
            boolean storageCleared = cleared;
            try {
                CookieManager cookies = CookieManager.getInstance();
                boolean hadCookies = cookies.hasCookies();
                main.postDelayed(timeout, COOKIE_TIMEOUT_MILLIS);
                cookies.removeAllCookies(removed -> {
                    if (active != this) {
                        return;
                    }
                    String failure = "cookies";
                    try {
                        boolean cookiesCleared = tryClear(() -> {
                            cookies.flush();
                            // Android also returns false for an already-empty jar.
                            return (Boolean.TRUE.equals(removed) || (Boolean.FALSE.equals(removed) && !hadCookies))
                                    && !cookies.hasCookies();
                        });
                        if (cookiesCleared) {
                            failure = storageCleared ? null : "web-data";
                        }
                    } finally {
                        finish(failure);
                    }
                });
            } catch (RuntimeException unavailable) {
                finish("cookies");
            }
        }

        private void finish(String failure) {
            if (active != this) {
                return;
            }
            boolean cleared = false;
            try {
                main.removeCallbacks(timeout);
                if (failure == null && !tryClear(
                        () -> ClassroomStore.recordSessionCleared(app, Instant.now().toEpochMilli(), trigger))) {
                    failure = "record";
                }
                if (failure == null) {
                    cleared = true;
                    SessionResetScheduler.schedulePendingRetry(app);
                } else {
                    auditFailure(failure);
                }
            } finally {
                active = null;
                for (Consumer<Boolean> callback : callbacks) {
                    try {
                        callback.accept(cleared);
                    } catch (RuntimeException callbackFailed) {
                        Log.w(TAG, "Session clear callback failed: " + callbackFailed.getClass().getSimpleName());
                    }
                }
            }
        }

        private void auditFailure(String failure) {
            try {
                boolean audited = AuditLog.recordSessionClearFailure(app, trigger, failure, pinless);
                if (!audited) {
                    Log.w(TAG, "Could not persist the failed session clear audit: " + failure);
                }
            } catch (RuntimeException auditFailed) {
                Log.w(TAG, "Could not audit the failed session clear: " + failure);
            }
        }
    }

    private static boolean tryClear(BooleanSupplier operation) {
        try {
            return operation.getAsBoolean();
        } catch (RuntimeException unavailable) {
            Log.w(TAG, "Session clear step failed: " + unavailable.getClass().getSimpleName());
            return false;
        }
    }

    private static boolean deleteRecursively(File file) {
        boolean cleared = true;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                cleared &= deleteRecursively(child);
            }
        }
        return (file.delete() || !file.exists()) && cleared;
    }
}
