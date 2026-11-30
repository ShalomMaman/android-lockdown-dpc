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
            try {
                for (String candidate : safe) {
                    Bitmap icon = cachedOrFetched(candidate);
                    if (icon != null) {
                        main.post(() -> callback.onIcon(index, icon));
                        return;
                    }
                }
            } catch (RuntimeException | OutOfMemoryError failure) {
                // The card keeps its letter avatar.
                Log.w(TAG, "Icon load failed: " + failure.getClass().getSimpleName());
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
            return decodeBounded(bytes);
        } catch (IOException | RuntimeException | OutOfMemoryError exception) {
            // OutOfMemoryError included: an icon must never take the kiosk host down.
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    /** Largest decoded edge for a card icon; the card shows it at about 68 dp. */
    static final int TARGET_EDGE = 256;
    /** Images larger than this are refused before any pixel is allocated. */
    static final long MAX_SOURCE_PIXELS = 16L * 1024 * 1024;

    /**
     * Decodes {@code bytes} without trusting their declared size: the bounds are
     * read first, an oversized image is refused, and the rest is decoded with a
     * power-of-two sample size so the bitmap stays near {@link #TARGET_EDGE}.
     */
    static Bitmap decodeBounded(byte[] bytes) {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(bytes, 0, bytes.length, bounds);
        int sample = sampleSize(bounds.outWidth, bounds.outHeight);
        if (sample <= 0) {
            return null;
        }
        BitmapFactory.Options decode = new BitmapFactory.Options();
        decode.inSampleSize = sample;
        Bitmap icon = BitmapFactory.decodeByteArray(bytes, 0, bytes.length, decode);
        return icon != null && icon.getWidth() >= 16 && icon.getHeight() >= 16 ? icon : null;
    }

    /** The sample size for an image, or 0 when it must not be decoded at all. */
    static int sampleSize(int width, int height) {
        if (width < 16 || height < 16 || (long) width * height > MAX_SOURCE_PIXELS) {
            return 0;
        }
        int sample = 1;
        while (Math.max(width, height) / (sample * 2) >= TARGET_EDGE) {
            sample *= 2;
        }
        return sample;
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
