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
        if (allowed == null || allowed.isEmpty()) {
            return Verdict.block("no-origin-configured");
        }
        String scheme = KioskUrl.schemeOf(url);
        if (ESCAPE_SCHEMES.contains(scheme)) {
            return Verdict.block("blocked-scheme:" + scheme);
        }
        if ("http".equals(scheme)) {
            return Verdict.block("insecure-scheme:http");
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
}
