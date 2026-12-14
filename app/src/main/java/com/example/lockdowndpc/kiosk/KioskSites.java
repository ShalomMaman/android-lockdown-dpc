package com.example.lockdowndpc.kiosk;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Normalization, containment and storage encoding of a multi-site kiosk.
 *
 * <p>Pure by design, exactly like {@link KioskUrl}: every rule here is a JVM
 * test. Each site address goes through the same {@link KioskUrl#normalize} rule
 * as a single-site kiosk, so a multi-site kiosk accepts nothing a single-site
 * kiosk would refuse.
 *
 * <p>The containment set is the union of every site's origin and every extra
 * allowed origin, deduplicated in order. Extra origins exist for sign-in flows
 * (an identity provider on another host) and are never shown as tiles.
 */
public final class KioskSites {

    /** Most tiles the launcher shows. Large, few targets are the point for young children. */
    public static final int MAX_SITES = 4;
    /** Most extra allowed origins. Containment that needs more is not containment. */
    public static final int MAX_EXTRA_ORIGINS = 8;
    /** Longest tile label, in code points. */
    public static final int MAX_LABEL_LENGTH = 40;
    /** Most installed-app tiles next to the site tiles. */
    public static final int MAX_APPS = 4;
    /** Most tiles of both kinds on one launcher. */
    public static final int MAX_TILES = 6;
    /** Longest Android package name the platform accepts. */
    static final int MAX_PACKAGE_LENGTH = 255;

    private static final Pattern PACKAGE_NAME = Pattern.compile(
            "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$"
    );

    private static final String UTF_8 = "UTF-8";
    private static final String FIELD_SEPARATOR = " ";
    private static final String ENTRY_SEPARATOR = "\n";

    private KioskSites() {}

    /**
     * A multi-site configuration that passed every rule.
     *
     * @param sites          the tiles, in order, each with a trimmed label and a
     *                       normalized address
     * @param siteOrigins    the origin of each tile, index-aligned with {@code sites}
     * @param extraOrigins   extra allowed origins, deduplicated, in order
     * @param allowedOrigins the containment set: site origins, then extra origins,
     *                       each exactly once
     * @param apps           the installed-app tiles, in order, each package once;
     *                       shape-checked only, the device decides the rest
     *                       ({@link KioskConfigValidator})
     */
    public record Normalized(
            List<KioskSite> sites,
            List<KioskOrigin> siteOrigins,
            List<KioskOrigin> extraOrigins,
            List<KioskOrigin> allowedOrigins,
            List<KioskApp> apps
    ) {
        public Normalized {
            sites = List.copyOf(sites);
            siteOrigins = List.copyOf(siteOrigins);
            extraOrigins = List.copyOf(extraOrigins);
            allowedOrigins = List.copyOf(allowedOrigins);
            apps = apps == null ? List.of() : List.copyOf(apps);
        }

        public Normalized(
                List<KioskSite> sites,
                List<KioskOrigin> siteOrigins,
                List<KioskOrigin> extraOrigins,
                List<KioskOrigin> allowedOrigins
        ) {
            this(sites, siteOrigins, extraOrigins, allowedOrigins, List.of());
        }

        /** The normalized form as a stored configuration, with sites-only navigation. */
        public KioskConfig toConfig() {
            return KioskConfig.multiSite(sites, extraOriginValues(), apps);
        }

        /** The normalized form as a stored configuration with {@code navigation}. */
        public KioskConfig toConfig(KioskNavigation navigation) {
            return toConfig().withNavigation(navigation);
        }

        /** Every tile of the launcher: sites first, then apps. */
        public int tileCount() {
            return sites.size() + apps.size();
        }

        /** Extra origins in their serialized form, as stored and as displayed. */
        public List<String> extraOriginValues() {
            List<String> values = new ArrayList<>();
            for (KioskOrigin origin : extraOrigins) {
                values.add(origin.value());
            }
            return values;
        }
    }

    /** Either a {@link Normalized} configuration or the stable reasons it was refused. */
    public record Result(Normalized value, List<String> errors) {
        public Result {
            errors = List.copyOf(errors);
        }

        public boolean ok() {
            return value != null && errors.isEmpty();
        }
    }

    /**
     * Validates and normalizes a multi-site configuration.
     *
     * <p>Error codes: {@code sites:none}, {@code sites:too-many},
     * {@code sites:label-missing}, {@code sites:label-too-long},
     * {@code sites:label-invalid}, {@code sites:duplicate-url},
     * {@code site:<KioskUrl reason>}, {@code origins:too-many},
     * {@code origin:<KioskUrl reason>} and {@code origin:not-an-origin}. Each code
     * appears at most once.
     */
    public static Result normalize(List<KioskSite> sites, List<String> extraOrigins) {
        return normalize(sites, extraOrigins, List.of());
    }

    /**
     * The same rule with installed-app tiles. Additional error codes:
     * {@code apps:too-many}, {@code tiles:too-many}, {@code apps:label-too-long},
     * {@code apps:label-invalid}, {@code apps:duplicate-package} and
     * {@code app:invalid-package-name}. An app label may be empty: the launcher
     * then shows the application's own name. Only the shape is decided here;
     * whether the package is installed, launchable and not a browser, store,
     * settings or social app is {@link KioskConfigValidator}'s device check.
     */
    public static Result normalize(
            List<KioskSite> sites,
            List<String> extraOrigins,
            List<KioskApp> apps
    ) {
        LinkedHashSet<String> errors = new LinkedHashSet<>();
        List<KioskSite> normalizedSites = new ArrayList<>();
        List<KioskOrigin> siteOrigins = new ArrayList<>();
        LinkedHashSet<String> seenUrls = new LinkedHashSet<>();

        int siteCount = 0;
        if (sites != null) {
            for (KioskSite site : sites) {
                if (site != null) {
                    siteCount++;
                }
            }
        }
        if (siteCount == 0) {
            errors.add("sites:none");
        } else if (siteCount > MAX_SITES) {
            errors.add("sites:too-many");
        } else {
            for (KioskSite site : sites) {
                if (site == null) {
                    continue;
                }
                String labelError = labelError(site.label());
                if (labelError != null) {
                    errors.add(labelError);
                }
                KioskUrl.Result url = KioskUrl.normalize(site.url());
                if (!url.ok()) {
                    errors.add("site:" + url.error());
                    continue;
                }
                if (!seenUrls.add(url.value().url())) {
                    errors.add("sites:duplicate-url");
                    continue;
                }
                normalizedSites.add(new KioskSite(site.label(), url.value().url()));
                siteOrigins.add(url.value().origin());
            }
        }

        List<KioskOrigin> extras = new ArrayList<>();
        List<String> extraCandidates = new ArrayList<>();
        if (extraOrigins != null) {
            for (String candidate : extraOrigins) {
                if (candidate != null && !candidate.trim().isEmpty()) {
                    extraCandidates.add(candidate.trim());
                }
            }
        }
        if (extraCandidates.size() > MAX_EXTRA_ORIGINS) {
            errors.add("origins:too-many");
        } else {
            for (String candidate : extraCandidates) {
                KioskUrl.Result url = KioskUrl.normalize(candidate);
                if (!url.ok()) {
                    errors.add("origin:" + url.error());
                    continue;
                }
                KioskOrigin origin = url.value().origin();
                // An extra origin is exactly that: scheme, host and port. A path,
                // query or fragment would suggest a narrower containment than the
                // origin rule actually enforces, so it is refused, not dropped.
                if (!url.value().url().equals(origin.value() + "/")) {
                    errors.add("origin:not-an-origin");
                    continue;
                }
                if (!extras.contains(origin)) {
                    extras.add(origin);
                }
            }
        }

        List<KioskApp> normalizedApps = normalizeApps(apps, siteCount, errors);

        if (!errors.isEmpty()) {
            return new Result(null, new ArrayList<>(errors));
        }
        LinkedHashSet<KioskOrigin> allowed = new LinkedHashSet<>(siteOrigins);
        allowed.addAll(extras);
        return new Result(
                new Normalized(normalizedSites, siteOrigins, extras, new ArrayList<>(allowed), normalizedApps),
                List.of()
        );
    }

    private static List<KioskApp> normalizeApps(
            List<KioskApp> apps, int siteCount, LinkedHashSet<String> errors) {
        List<KioskApp> candidates = new ArrayList<>();
        if (apps != null) {
            for (KioskApp app : apps) {
                if (app != null) {
                    candidates.add(app);
                }
            }
        }
        if (candidates.size() > MAX_APPS) {
            errors.add("apps:too-many");
            return List.of();
        }
        if (siteCount + candidates.size() > MAX_TILES) {
            errors.add("tiles:too-many");
            return List.of();
        }
        List<KioskApp> normalized = new ArrayList<>();
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (KioskApp app : candidates) {
            if (!app.label().isEmpty()) {
                String labelError = labelError(app.label());
                if (labelError != null) {
                    errors.add(labelError.replace("sites:", "apps:"));
                }
            }
            if (!isPackageName(app.packageName())) {
                errors.add("app:invalid-package-name");
                continue;
            }
            if (!seen.add(app.packageName())) {
                errors.add("apps:duplicate-package");
                continue;
            }
            normalized.add(app);
        }
        return normalized;
    }

    /** Whether {@code value} has the shape of an Android application ID. */
    public static boolean isPackageName(String value) {
        return value != null
                && value.length() <= MAX_PACKAGE_LENGTH
                && PACKAGE_NAME.matcher(value).matches();
    }

    /** The label rule, for other administrator-entered display text: null when acceptable. */
    public static String labelProblem(String label) {
        return labelError(label);
    }

    private static String labelError(String label) {
        if (label == null || label.isEmpty()) {
            return "sites:label-missing";
        }
        if (label.codePointCount(0, label.length()) > MAX_LABEL_LENGTH) {
            return "sites:label-too-long";
        }
        for (int index = 0; index < label.length(); ) {
            int codePoint = label.codePointAt(index);
            // Control characters and explicit bidi embeddings, overrides and
            // isolates would let a label reorder or hide the text around it on
            // the tile screen. Ordinary marks such as U+200F are still allowed.
            if (Character.isISOControl(codePoint)
                    || (codePoint >= 0x202A && codePoint <= 0x202E)
                    || (codePoint >= 0x2066 && codePoint <= 0x2069)) {
                return "sites:label-invalid";
            }
            index += Character.charCount(codePoint);
        }
        return null;
    }

    // ---------------------------------------------------------------- storage

    /**
     * Encodes sites for a single preference value: one site per line, label and
     * address each form-encoded and separated by a space. Form encoding never
     * emits a space or a line feed, so neither separator can be forged by a label.
     */
    public static String encodeSites(List<KioskSite> sites) {
        if (sites == null || sites.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (KioskSite site : sites) {
            if (site == null) {
                continue;
            }
            if (out.length() > 0) {
                out.append(ENTRY_SEPARATOR);
            }
            out.append(encode(site.label())).append(FIELD_SEPARATOR).append(encode(site.url()));
        }
        return out.toString();
    }

    /**
     * Decodes {@link #encodeSites}. A value that is not exactly that shape decodes
     * to no sites at all, so a damaged preference fails closed into a refused
     * configuration rather than into a partial launcher.
     */
    public static List<KioskSite> decodeSites(String stored) {
        if (stored == null || stored.isEmpty()) {
            return List.of();
        }
        List<KioskSite> sites = new ArrayList<>();
        for (String line : stored.split(ENTRY_SEPARATOR, -1)) {
            String[] fields = line.split(FIELD_SEPARATOR, -1);
            if (fields.length != 2) {
                return List.of();
            }
            String label = decode(fields[0]);
            String url = decode(fields[1]);
            if (label == null || url == null) {
                return List.of();
            }
            sites.add(new KioskSite(label, url));
        }
        return sites;
    }

    /** Encodes a list of plain values, one form-encoded value per line. */
    public static String encodeValues(List<String> values) {
        if (values == null || values.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (String value : values) {
            if (value == null) {
                continue;
            }
            if (out.length() > 0) {
                out.append(ENTRY_SEPARATOR);
            }
            out.append(encode(value));
        }
        return out.toString();
    }

    /** Decodes {@link #encodeValues}; a damaged value decodes to an empty list. */
    public static List<String> decodeValues(String stored) {
        if (stored == null || stored.isEmpty()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        for (String line : stored.split(ENTRY_SEPARATOR, -1)) {
            String value = decode(line);
            if (value == null) {
                return List.of();
            }
            values.add(value);
        }
        return values;
    }

    private static String encode(String value) {
        try {
            return URLEncoder.encode(value == null ? "" : value, UTF_8);
        } catch (UnsupportedEncodingException impossible) {
            // UTF-8 is a mandatory charset on every Java and Android runtime.
            throw new IllegalStateException(impossible);
        }
    }

    private static String decode(String value) {
        if (value.indexOf(' ') >= 0 || value.indexOf('\n') >= 0) {
            return null;
        }
        try {
            return URLDecoder.decode(value, UTF_8);
        } catch (UnsupportedEncodingException | IllegalArgumentException malformed) {
            return null;
        }
    }
}
