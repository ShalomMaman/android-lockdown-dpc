package com.example.lockdowndpc.classroom;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

import android.content.Context;
import android.os.Looper;

import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.policy.ClassroomStore;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.io.File;
import java.nio.file.Files;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public class SessionClearTest {
    private final Context context = RuntimeEnvironment.getApplication();

    @Test
    public void aClearDeletesTheWebViewCacheForgetsTheTileAndIsRecordedOnce() throws Exception {
        File cache = new File(context.getCacheDir(), "WebView/Default/HTTP Cache");
        assertTrue(cache.mkdirs());
        Files.writeString(new File(cache, "entry").toPath(), "page");
        KioskConfigStore.writeLastSite(context, 2);
        long generation = ClassroomStore.readSessionGeneration(context);
        AtomicInteger done = new AtomicInteger();

        SessionClear.clear(context, SessionClear.TRIGGER_BUTTON, done::incrementAndGet);
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(6));

        assertEquals(1, done.get());
        assertFalse(new File(context.getCacheDir(), "WebView").exists());
        assertEquals(-1, KioskConfigStore.readLastSite(context));
        assertEquals(generation + 1, ClassroomStore.readSessionGeneration(context));
        assertTrue(ClassroomStore.readLastSessionClear(context) > 0L);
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
}
