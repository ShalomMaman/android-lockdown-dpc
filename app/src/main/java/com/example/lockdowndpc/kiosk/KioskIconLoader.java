package com.example.lockdowndpc.kiosk;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;

/**
 * Tile icons for the multi-site launcher, fetched once and cached on disk.
 *
 * <p>Only HTTPS addresses on an origin the kiosk already allows are fetched,
 * redirects are not followed, responses are capped in size and must decode as
 * an image. A miss is remembered for a day so a site without an icon is not
 * asked again on every render.
 */
final class KioskIconLoader {
    interface Callback {
        void onIcon(int index, Bitmap icon);
    }

    private static final String TAG = "KioskIcons";
    private static final int MAX_BYTES = 512 * 1024;
    private static final int TIMEOUT_MILLIS = 5_000;
    private static final long MISS_RETRY_MILLIS = TimeUnit.DAYS.toMillis(1);

    private final File directory;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    KioskIconLoader(File cacheDirectory) {
        directory = new File(cacheDirectory, "kiosk-icons");
    }

    /** The addresses tried for a site with no configured icon, best first. */
    static List<String> candidatesFor(KioskSite site, String configuredIcon) {
        List<String> candidates = new ArrayList<>();
        if (configuredIcon != null && configuredIcon.regionMatches(true, 0, "https://", 0, 8)) {
            candidates.add(configuredIcon);
            return candidates;
        }
        KioskUrl.Result url = KioskUrl.normalize(site.url());
        if (!url.ok()) {
            return candidates;
        }
        String origin = url.value().origin().value();
        candidates.add(origin + "/apple-touch-icon.png");
        candidates.add(origin + "/apple-touch-icon-precomposed.png");
        candidates.add(origin + "/favicon.ico");
        return candidates;
    }

    void load(int index, List<String> candidates, List<KioskOrigin> allowed, Callback callback) {
        if (candidates.isEmpty()) {
            return;
        }
        List<String> safe = new ArrayList<>();
        for (String candidate : candidates) {
            if (KioskNavigationGuard.evaluateAny(allowed, candidate).allowed()) {
                safe.add(candidate);
            }
        }
        executor.execute(() -> {
            for (String candidate : safe) {
                Bitmap icon = cachedOrFetched(candidate);
                if (icon != null) {
                    main.post(() -> callback.onIcon(index, icon));
                    return;
                }
            }
        });
    }

    void shutdown() {
        executor.shutdownNow();
    }

    private Bitmap cachedOrFetched(String address) {
        String key = sha256(address);
        File png = new File(directory, key + ".png");
        File miss = new File(directory, key + ".miss");
        if (png.isFile()) {
            Bitmap cached = BitmapFactory.decodeFile(png.getPath());
            if (cached != null) {
                return cached;
            }
        }
        if (miss.isFile() && System.currentTimeMillis() - miss.lastModified() < MISS_RETRY_MILLIS) {
            return null;
        }
        Bitmap fetched = fetch(address);
        try {
            if (!directory.isDirectory() && !directory.mkdirs()) {
                return fetched;
            }
            if (fetched == null) {
                try (FileOutputStream out = new FileOutputStream(miss)) {
                    out.write(0);
                }
            } else {
                try (FileOutputStream out = new FileOutputStream(png)) {
                    fetched.compress(Bitmap.CompressFormat.PNG, 100, out);
                }
            }
        } catch (IOException exception) {
            Log.w(TAG, "Icon cache write failed: " + exception.getClass().getSimpleName());
        }
        return fetched;
    }

    private static Bitmap fetch(String address) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(address).openConnection();
            if (!(connection instanceof HttpsURLConnection)) {
                return null;
            }
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(TIMEOUT_MILLIS);
            connection.setReadTimeout(TIMEOUT_MILLIS);
            connection.setUseCaches(false);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return null;
            }
            String type = connection.getContentType();
            if (type != null && !type.startsWith("image/")) {
                return null;
            }
            if (connection.getContentLengthLong() > MAX_BYTES) {
                return null;
            }
            byte[] bytes = readCapped(connection.getInputStream());
            if (bytes == null) {
                return null;
            }
            Bitmap icon = BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
            return icon != null && icon.getWidth() >= 16 && icon.getHeight() >= 16 ? icon : null;
        } catch (IOException | RuntimeException exception) {
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static byte[] readCapped(InputStream input) throws IOException {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > MAX_BYTES) {
                    return null;
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format(java.util.Locale.ROOT, "%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
