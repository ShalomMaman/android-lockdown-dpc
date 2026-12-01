package com.example.lockdowndpc.classroom;

import android.content.Context;
import android.os.Looper;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.WebStorage;
import android.webkit.WebViewDatabase;

import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.policy.ClassroomStore;

import java.io.File;
import java.util.concurrent.atomic.AtomicBoolean;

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
    public static final String TRIGGER_CONSOLE = "console";
    /** The PIN-guarded ADB shell bridge ({@code session-clear}). */
    public static final String TRIGGER_SHELL = "shell";

    private static final String TAG = "SessionClear";
    private static final long COOKIE_TIMEOUT_MILLIS = 5_000L;

    private SessionClear() {}

    /** Clears, records the clear, then runs {@code done} once on the main thread. */
    public static void clear(Context context, String trigger, Runnable done) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            throw new IllegalStateException("session-clear-off-main-thread");
        }
        Context app = context.getApplicationContext();
        AtomicBoolean finished = new AtomicBoolean(false);
        Runnable finish = () -> {
            if (finished.compareAndSet(false, true)) {
                ClassroomStore.recordSessionCleared(app, System.currentTimeMillis(), trigger);
                if (done != null) {
                    done.run();
                }
            }
        };
        try {
            WebStorage.getInstance().deleteAllData();
            WebViewDatabase.getInstance(app).clearHttpAuthUsernamePassword();
            GeolocationPermissions.getInstance().clearAll();
        } catch (RuntimeException unavailable) {
            // No WebView provider (being updated, or disabled): nothing of it to clear.
            Log.w(TAG, "WebView storage unavailable: " + unavailable.getClass().getSimpleName());
        }
        deleteRecursively(new File(app.getCacheDir(), "WebView"));
        KioskConfigStore.writeLastSite(app, -1);
        try {
            CookieManager cookies = CookieManager.getInstance();
            cookies.removeAllCookies(removed -> {
                cookies.flush();
                finish.run();
            });
            // A provider that never answers must not keep the caller waiting.
            new android.os.Handler(Looper.getMainLooper()).postDelayed(finish, COOKIE_TIMEOUT_MILLIS);
        } catch (RuntimeException unavailable) {
            Log.w(TAG, "Cookies unavailable: " + unavailable.getClass().getSimpleName());
            finish.run();
        }
    }

    private static void deleteRecursively(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteRecursively(child);
            }
        }
        if (file.exists() && !file.delete()) {
            Log.w(TAG, "Could not delete a WebView cache file");
        }
    }
}
