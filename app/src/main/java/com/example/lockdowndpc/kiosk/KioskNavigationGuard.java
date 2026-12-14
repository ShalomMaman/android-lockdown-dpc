package com.example.lockdowndpc.kiosk;

import java.util.Collection;
import java.util.List;
import java.util.Set;

/**
 * The single decision point for "may the kiosk WebView navigate here?".
 *
 * <p>Pure, so the containment rules are proven off-device. The Android side
 * ({@code KioskHostActivity}) only forwards URLs into {@link #evaluate} and
 * renders the verdict.
 *
 * <p>Scope note: this guards <em>top-level navigation</em>. Sub-resource loads
 * (scripts, fonts, XHR to a CDN) are not restricted here, because real school
 * portals are cross-origin by construction. Single-site kiosk is navigation
 * containment, not a network firewall.
 *
 * <p>With {@link KioskNavigation#OPEN} the origin match is dropped: any
 * {@code https://} address is allowed, in the main frame and in subframes, and
 * every other scheme is refused exactly as before. Lock task still keeps the
 * student inside the kiosk app.
 */
public final class KioskNavigationGuard {

    /** Schemes that always get an explicit, named refusal. */
    private static final Set<String> ESCAPE_SCHEMES = Set.of(
            "intent",
            "android-app",
            "javascript",
            "data",
            "blob",
            "file",
            "content",
            "about",
            "market",
            "tel",
            "sms",
            "smsto",
            "mailto",
            "geo",
            "ftp",
            "ws",
            "wss"
    );

    private KioskNavigationGuard() {}

    public enum Decision {
        ALLOW,
        BLOCK
    }

    public record Verdict(Decision decision, String reason) {
        public boolean allowed() {
            return decision == Decision.ALLOW;
        }

        static Verdict allow() {
            return new Verdict(Decision.ALLOW, "same-origin");
        }

        static Verdict allowOpen() {
            return new Verdict(Decision.ALLOW, "open-navigation");
        }

        static Verdict block(String reason) {
            return new Verdict(Decision.BLOCK, reason);
        }
    }

    public static Verdict evaluate(KioskOrigin origin, String url) {
        return evaluateAny(origin == null ? null : List.of(origin), url);
    }

    /**
     * The same decision against a containment set: a multi-site kiosk allows the
     * union of its sites' origins and its extra allowed origins, and nothing else.
     * Each candidate is still matched as a whole origin, so allowing
     * {@code https://a.example} and {@code https://b.example} allows neither
     * {@code https://example} nor {@code https://a.example:8443}.
     */
    public static Verdict evaluateAny(Collection<KioskOrigin> allowed, String url) {
        return evaluate(KioskNavigation.SITES, allowed, url);
    }

    /**
     * The decision for a kiosk whose navigation is {@code navigation}: the
     * containment set for {@link KioskNavigation#SITES} (and for null), any HTTPS
     * address for {@link KioskNavigation#OPEN}.
     */
    public static Verdict evaluate(KioskNavigation navigation, Collection<KioskOrigin> allowed, String url) {
        boolean open = navigation == KioskNavigation.OPEN;
        if (!open && (allowed == null || allowed.isEmpty())) {
            return Verdict.block("no-origin-configured");
        }
        String scheme = KioskUrl.schemeOf(url);
        if (ESCAPE_SCHEMES.contains(scheme)) {
            return Verdict.block("blocked-scheme:" + scheme);
        }
        if ("http".equals(scheme)) {
            return Verdict.block("insecure-scheme:http");
        }
        if (open) {
            return openVerdict(scheme, url);
        }
        KioskUrl.Result normalized = KioskUrl.normalize(url);
        if (!normalized.ok()) {
            return Verdict.block(normalized.error());
        }
        for (KioskOrigin origin : allowed) {
            if (origin != null && origin.matches(normalized.value())) {
                return Verdict.allow();
            }
        }
        return Verdict.block("external-origin");
    }

    /**
     * Any HTTPS address with a host. Deliberately lighter than
     * {@link KioskUrl#normalize}, which is a rule for configured targets: real
     * pages navigate to long sign-in URLs, to ports and to IP hosts, and an
     * open kiosk must not refuse them. Whitespace, control characters and
     * backslashes are still refused, as the usual parser-confusion carriers.
     */
    private static Verdict openVerdict(String scheme, String url) {
        if (url == null || url.trim().isEmpty()) {
            return Verdict.block("missing-url");
        }
        if (!"https".equals(scheme)) {
            return Verdict.block(scheme.isEmpty() ? "relative-url" : "scheme-not-https");
        }
        String candidate = url.trim();
        for (int index = 0; index < candidate.length(); index++) {
            char character = candidate.charAt(index);
            if (character <= 0x20 || character == 0x7f || (character >= 0x80 && character <= 0x9f)
                    || character == '\\') {
                return Verdict.block("illegal-character");
            }
        }
        // "https:" + "//" + a host: "https:portal" and "https:///path" carry none.
        String rest = candidate.substring(scheme.length() + 1);
        if (!rest.startsWith("//") || rest.length() == 2 || "/?#".indexOf(rest.charAt(2)) >= 0) {
            return Verdict.block("missing-host");
        }
        return Verdict.allowOpen();
    }
}
