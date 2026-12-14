package com.example.lockdowndpc.kiosk;

import android.webkit.WebView;

import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import java.util.Set;

/**
 * Small web-platform polyfills for old System WebViews in the kiosk.
 *
 * <p>Classroom tablets can stay on an old Android System WebView (Tab 7 WiFi,
 * Android 12L: WebView 102). A school site that calls an API added later fails
 * there, for example {@code AbortSignal.timeout} (Chrome 103): the call throws
 * a {@code TypeError} and the site's queries never run. Each polyfill here is
 * feature-detected, so it is a no-op on a WebView that has the API.
 *
 * <p>The script adds no bridge to the app and widens nothing: it only defines a
 * missing standard function inside the page.
 */
public final class KioskWebCompat {

    /** {@code AbortSignal.timeout(ms)} for WebView before 103. */
    public static final String SCRIPT =
            "if(typeof AbortSignal!==\"undefined\"&&typeof AbortSignal.timeout!==\"function\")"
                    + "{AbortSignal.timeout=function(ms){var c=new AbortController();"
                    + "setTimeout(function(){c.abort(typeof DOMException===\"function\""
                    + "?new DOMException(\"signal timed out\",\"TimeoutError\"):undefined)},ms);"
                    + "return c.signal};}";

    /** Every origin: the polyfill is harmless anywhere, and open navigation reaches any HTTPS site. */
    public static final Set<String> ORIGIN_RULES = Set.of("*");

    private KioskWebCompat() {}

    /** The two ways to put a script in a page; the Android side is {@link #of(WebView)}. */
    public interface Target {
        boolean documentStartSupported();

        void addDocumentStartScript(String script, Set<String> originRules);

        void evaluate(String script);
    }

    /**
     * Registers the polyfills to run before any page script.
     *
     * @return true when registered at document start; false when this WebView
     *         cannot, and {@link #onPageStarted} must run them on every page
     */
    public static boolean install(Target target) {
        if (!target.documentStartSupported()) {
            return false;
        }
        try {
            target.addDocumentStartScript(SCRIPT, ORIGIN_RULES);
            return true;
        } catch (RuntimeException unsupported) {
            return false;
        }
    }

    /** The fallback without document-start scripts: as early as WebView lets us, on each page. */
    public static void onPageStarted(Target target, boolean installedAtDocumentStart) {
        if (!installedAtDocumentStart) {
            target.evaluate(SCRIPT);
        }
    }

    public static Target of(WebView view) {
        return new Target() {
            @Override public boolean documentStartSupported() {
                return WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT);
            }

            @Override public void addDocumentStartScript(String script, Set<String> originRules) {
                WebViewCompat.addDocumentStartJavaScript(view, script, originRules);
            }

            @Override public void evaluate(String script) {
                view.evaluateJavascript(script, null);
            }
        };
    }
}
