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
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HttpsURLConnection;

/**
 * Tile icons for the multi-site launcher, fetched once and cached on disk.
 *
 * <p>For a site without a configured icon, the site's own page is read first
 * for the icons it declares ({@code <link rel="apple-touch-icon">},
 * {@code <link rel="icon">}), then the conventional root paths are tried. Many
 * sites (kidumlemida.com among them) serve their icon only at a declared path
 * such as {@code /favicon.png} or {@code /icons/apple-touch-icon.png} and answer
 * 404 at {@code /favicon.ico}.
 *
 * <p>Only HTTPS addresses on an origin the kiosk already allows are fetched,
 * redirects are not followed, responses are capped in size and must decode as
 * an image. A definite miss (every address answered, none with an image) is
 * remembered for a day; a network failure is not, so an icon missed while the
 * classroom was offline is fetched again on the next render.
 */
final class KioskIconLoader {
    interface Callback {
        void onIcon(int index, Bitmap icon);
    }

    private static final String TAG = "KioskIcons";
    private static final int MAX_BYTES = 512 * 1024;
    private static final int MAX_PAGE_BYTES = 256 * 1024;
    private static final int TIMEOUT_MILLIS = 5_000;
    private static final long MISS_RETRY_MILLIS = TimeUnit.DAYS.toMillis(1);
    /** Bounded, so a page of unclosed tags cannot make the scan quadratic. */
    private static final Pattern LINK = Pattern.compile("<link\\b[^<>]{0,2048}>", Pattern.CASE_INSENSITIVE);
    private static final java.util.Map<String, Pattern> ATTRIBUTES = java.util.Map.of(
            "rel", attributePattern("rel"), "href", attributePattern("href"), "type", attributePattern("type"));

    private final File directory;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    KioskIconLoader(File cacheDirectory) {
        directory = new File(cacheDirectory, "kiosk-icons");
    }

    /** The conventional addresses tried after the page's own declarations, best first. */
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

    /**
     * Loads the icon of {@code site}: {@code configuredIcon} when it is an
     * https URL, else what the site declares, else the conventional paths.
     */
    void load(int index, KioskSite site, String configuredIcon, List<KioskOrigin> allowed, Callback callback) {
        boolean configured = configuredIcon != null && configuredIcon.regionMatches(true, 0, "https://", 0, 8);
        executor.execute(() -> {
            try {
                String key = sha256("site:" + (configured ? configuredIcon : site.url()));
                File png = new File(directory, key + ".png");
                File miss = new File(directory, key + ".miss");
                Bitmap cached = png.isFile() ? BitmapFactory.decodeFile(png.getPath()) : null;
                if (cached != null) {
                    main.post(() -> callback.onIcon(index, cached));
                    return;
                }
                if (miss.isFile() && System.currentTimeMillis() - miss.lastModified() < MISS_RETRY_MILLIS) {
                    return;
                }
                LinkedHashSet<String> candidates = new LinkedHashSet<>();
                boolean definite = true;
                if (!configured) {
                    Page page = fetchPage(site.url(), allowed);
                    definite = page.definite;
                    candidates.addAll(declaredIcons(site.url(), page.html));
                }
                candidates.addAll(candidatesFor(site, configuredIcon));
                for (String candidate : candidates) {
                    if (!KioskNavigationGuard.evaluateAny(allowed, candidate).allowed()) {
                        continue;
                    }
                    Fetched fetched = fetch(candidate);
                    if (fetched.icon != null) {
                        remember(png, fetched.icon);
                        main.post(() -> callback.onIcon(index, fetched.icon));
                        return;
                    }
                    definite &= fetched.definite;
                }
                if (definite) {
                    remember(miss, null);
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

    private void remember(File file, Bitmap icon) {
        try {
            if (!directory.isDirectory() && !directory.mkdirs()) {
                return;
            }
            try (FileOutputStream out = new FileOutputStream(file)) {
                if (icon == null) {
                    out.write(0);
                } else {
                    icon.compress(Bitmap.CompressFormat.PNG, 100, out);
                }
            }
        } catch (IOException exception) {
            Log.w(TAG, "Icon cache write failed: " + exception.getClass().getSimpleName());
        }
    }

    /** A fetch result: an icon, or whether the server answered (a miss worth remembering). */
    private record Fetched(Bitmap icon, boolean definite) {}

    private record Page(String html, boolean definite) {}

    private static HttpsURLConnection open(String address) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(address).openConnection();
        if (!(connection instanceof HttpsURLConnection secure)) {
            connection.disconnect();
            return null;
        }
        secure.setInstanceFollowRedirects(false);
        secure.setConnectTimeout(TIMEOUT_MILLIS);
        secure.setReadTimeout(TIMEOUT_MILLIS);
        secure.setUseCaches(false);
        return secure;
    }

    /** The site's start page, only when it is on an allowed origin and answers 200 with HTML. */
    private static Page fetchPage(String address, List<KioskOrigin> allowed) {
        if (!KioskNavigationGuard.evaluateAny(allowed, address).allowed()) {
            return new Page(null, true);
        }
        HttpsURLConnection connection = null;
        try {
            connection = open(address);
            if (connection == null) {
                return new Page(null, true);
            }
            String type = connection.getContentType();
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK
                    || type == null || !type.toLowerCase(Locale.ROOT).startsWith("text/html")) {
                return new Page(null, true);
            }
            byte[] bytes = readCapped(connection.getInputStream(), MAX_PAGE_BYTES, true);
            return new Page(bytes == null ? null : new String(bytes, StandardCharsets.UTF_8), true);
        } catch (IOException | RuntimeException | OutOfMemoryError exception) {
            return new Page(null, false);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static Fetched fetch(String address) {
        HttpsURLConnection connection = null;
        try {
            connection = open(address);
            if (connection == null) {
                return new Fetched(null, true);
            }
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                return new Fetched(null, true);
            }
            String type = connection.getContentType();
            if (type != null && !type.startsWith("image/")) {
                return new Fetched(null, true);
            }
            if (connection.getContentLengthLong() > MAX_BYTES) {
                return new Fetched(null, true);
            }
            byte[] bytes = readCapped(connection.getInputStream(), MAX_BYTES, false);
            return new Fetched(bytes == null ? null : decodeBounded(bytes), true);
        } catch (IOException | RuntimeException | OutOfMemoryError exception) {
            // OutOfMemoryError included: an icon must never take the kiosk host down.
            return new Fetched(null, false);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    /**
     * The icons a page declares in its {@code <link rel="apple-touch-icon">} and
     * {@code <link rel="icon">} tags, resolved against {@code pageUrl}, best
     * first: touch icons (large), then PNG icons, then the rest. SVG is skipped
     * (it does not decode as a bitmap). The caller still drops every address
     * outside the allowed origins.
     */
    static List<String> declaredIcons(String pageUrl, String html) {
        if (html == null || pageUrl == null) {
            return List.of();
        }
        List<String> touch = new ArrayList<>();
        List<String> png = new ArrayList<>();
        List<String> other = new ArrayList<>();
        Matcher links = LINK.matcher(html);
        while (links.find()) {
            String tag = links.group();
            String rel = attribute(tag, "rel");
            String href = attribute(tag, "href");
            if (rel == null || href == null || href.isEmpty()) {
                continue;
            }
            List<String> tokens = List.of(rel.toLowerCase(Locale.ROOT).trim().split("\\s+"));
            boolean isTouch = tokens.contains("apple-touch-icon") || tokens.contains("apple-touch-icon-precomposed");
            if (!isTouch && !tokens.contains("icon")) {
                continue;
            }
            String resolved;
            try {
                resolved = URI.create(pageUrl).resolve(href.replace("&amp;", "&")).toString();
            } catch (IllegalArgumentException invalid) {
                continue;
            }
            String path = resolved.toLowerCase(Locale.ROOT);
            String type = attribute(tag, "type");
            String mime = type == null ? "" : type.toLowerCase(Locale.ROOT);
            if (path.endsWith(".svg") || mime.contains("svg")) {
                continue;
            }
            if (isTouch) {
                touch.add(resolved);
            } else if (path.endsWith(".png") || mime.contains("png")) {
                png.add(resolved);
            } else {
                other.add(resolved);
            }
        }
        LinkedHashSet<String> all = new LinkedHashSet<>(touch);
        all.addAll(png);
        all.addAll(other);
        return List.copyOf(all);
    }

    private static Pattern attributePattern(String name) {
        return Pattern.compile("\\s" + name + "\\s*=\\s*(\"([^\"]*)\"|'([^']*)'|([^\\s>]+))",
                Pattern.CASE_INSENSITIVE);
    }

    private static String attribute(String tag, String name) {
        Matcher matcher = ATTRIBUTES.get(name).matcher(tag);
        if (!matcher.find()) {
            return null;
        }
        for (int group = 2; group <= 4; group++) {
            if (matcher.group(group) != null) {
                return matcher.group(group).trim();
            }
        }
        return null;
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

    /**
     * Reads at most {@code limit} bytes. Past the limit an image is refused
     * ({@code null}); a page is cut, since its icon links are in the head.
     */
    private static byte[] readCapped(InputStream input, int limit, boolean truncate) throws IOException {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (total + read > limit) {
                    if (!truncate) {
                        return null;
                    }
                    out.write(buffer, 0, limit - total);
                    break;
                }
                total += read;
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
