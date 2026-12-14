package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public final class KioskNavigationGuardTest {

    private static final KioskOrigin ORIGIN =
            new KioskOrigin("https", "portal.school.example", 443);

    private static void blocks(String url, String expectedReason) {
        KioskNavigationGuard.Verdict verdict = KioskNavigationGuard.evaluate(ORIGIN, url);
        assertFalse("expected " + url + " to be blocked", verdict.allowed());
        assertEquals(expectedReason, verdict.reason());
    }

    private static void allows(String url) {
        assertTrue("expected " + url + " to be allowed",
                KioskNavigationGuard.evaluate(ORIGIN, url).allowed());
    }

    @Test
    public void allowsExactOriginRegardlessOfPathQueryOrFragment() {
        allows("https://portal.school.example/");
        allows("https://portal.school.example/grades/2026?term=spring#top");
        allows("HTTPS://PORTAL.SCHOOL.EXAMPLE/login");
    }

    @Test
    public void blocksOtherHostsIncludingSubdomainsAndSuffixTricks() {
        blocks("https://mail.school.example/", "external-origin");
        blocks("https://school.example/", "external-origin");
        blocks("https://portal.school.example.evil.test/", "external-origin");
        blocks("https://evil.test/portal.school.example", "external-origin");
    }

    @Test
    public void postServerScriptAndHistoryDestinationsUseTheSameOriginDecision() {
        // WebView does not consistently call shouldOverrideUrlLoading for these
        // navigation sources. The host's post-navigation callbacks feed their
        // committed URL through this same decision point.
        for (String escaped : new String[]{
                "https://evil.test/post-result",
                "https://evil.test/server-redirect",
                "https://evil.test/script-location",
                "https://evil.test/history-entry"
        }) {
            blocks(escaped, "external-origin");
        }
        allows("https://portal.school.example/post-result");
        allows("https://portal.school.example/history-entry");
    }

    @Test
    public void blocksPortChangesOnTheSameHost() {
        blocks("https://portal.school.example:8443/", "external-origin");
    }

    @Test
    public void blocksMixedContentDowngrade() {
        blocks("http://portal.school.example/", "insecure-scheme:http");
    }

    @Test
    public void blocksAppLaunchAndLocalContentSchemes() {
        blocks("intent://portal.school.example#Intent;scheme=https;end", "blocked-scheme:intent");
        blocks("android-app://com.android.chrome/https/portal.school.example", "blocked-scheme:android-app");
        blocks("market://details?id=org.mozilla.firefox", "blocked-scheme:market");
        blocks("file:///sdcard/Download/page.html", "blocked-scheme:file");
        blocks("content://com.android.providers.downloads/1", "blocked-scheme:content");
        blocks("javascript:document.location='https://evil.test'", "blocked-scheme:javascript");
        blocks("data:text/plain,hello", "blocked-scheme:data");
        blocks("blob:https://portal.school.example/abcd", "blocked-scheme:blob");
        blocks("about:blank", "blocked-scheme:about");
        blocks("tel:+15551234", "blocked-scheme:tel");
    }

    @Test
    public void blocksUnknownCustomSchemes() {
        blocks("myschoolapp://open/grades", "scheme-not-https");
    }

    @Test
    public void blocksCredentialBearingUrlsOnTheConfiguredHost() {
        blocks("https://admin:secret@portal.school.example/", "credentials-in-url");
    }

    @Test
    public void failsClosedWithoutAConfiguredOrigin() {
        KioskNavigationGuard.Verdict verdict =
                KioskNavigationGuard.evaluate(null, "https://portal.school.example/");

        assertFalse(verdict.allowed());
        assertEquals("no-origin-configured", verdict.reason());
    }

    @Test
    public void failsClosedOnGarbage() {
        blocks("", "missing-url");
        blocks(null, "missing-url");
        blocks("https://portal.school.example/a b", "illegal-character");
    }

    // ------------------------------------------------- kiosk.navigation "open"

    private static final java.util.List<KioskOrigin> SITES = java.util.List.of(
            new KioskOrigin("https", "maakav-lemida.com", 443),
            new KioskOrigin("https", "kidumlemida.com", 443));

    private static KioskNavigationGuard.Verdict open(String url) {
        return KioskNavigationGuard.evaluate(KioskNavigation.OPEN, SITES, url);
    }

    private static void openBlocks(String url, String expectedReason) {
        KioskNavigationGuard.Verdict verdict = open(url);
        assertFalse("expected " + url + " to be blocked in open navigation", verdict.allowed());
        assertEquals(expectedReason, verdict.reason());
    }

    @Test
    public void sitesNavigationIsTheDefaultAndKeepsTheContainmentSet() {
        // Null and SITES decide exactly like evaluateAny: the tiles' origins only.
        for (KioskNavigation navigation : new KioskNavigation[]{null, KioskNavigation.SITES}) {
            assertTrue(KioskNavigationGuard.evaluate(navigation, SITES, "https://kidumlemida.com/book/3").allowed());
            KioskNavigationGuard.Verdict external =
                    KioskNavigationGuard.evaluate(navigation, SITES, "https://cdn.reading.example/story");
            assertFalse(external.allowed());
            assertEquals("external-origin", external.reason());
            assertEquals("no-origin-configured",
                    KioskNavigationGuard.evaluate(navigation, java.util.List.of(), "https://kidumlemida.com/").reason());
        }
    }

    @Test
    public void openNavigationAllowsAnyHttpsAddress() {
        for (String url : new String[]{
                "https://kidumlemida.com/book/3",
                "https://cdn.reading.example/story?id=7#p2",
                "https://www.youtube-nocookie.com/embed/abc",
                "https://reading.example:8443/a",
                "https://203.0.113.7/page",
                "https://[2001:db8::1]/page",
                "HTTPS://UPPER.EXAMPLE/",
                // Real sign-in redirects exceed the 2000 characters of a configured target.
                "https://accounts.example/signin?state=" + "a".repeat(4000),
        }) {
            KioskNavigationGuard.Verdict verdict = open(url);
            assertTrue("expected " + url + " to be allowed", verdict.allowed());
            assertEquals("open-navigation", verdict.reason());
        }
    }

    @Test
    public void openNavigationNeedsNoConfiguredOrigin() {
        assertTrue(KioskNavigationGuard.evaluate(KioskNavigation.OPEN, null, "https://any.example/").allowed());
        assertTrue(KioskNavigationGuard.evaluate(KioskNavigation.OPEN, java.util.List.of(), "https://any.example/")
                .allowed());
    }

    @Test
    public void openNavigationStillBlocksEveryNonHttpsScheme() {
        openBlocks("http://kidumlemida.com/", "insecure-scheme:http");
        openBlocks("http://cdn.reading.example/story", "insecure-scheme:http");
        openBlocks("file:///sdcard/Download/page.html", "blocked-scheme:file");
        openBlocks("content://com.android.providers.downloads/1", "blocked-scheme:content");
        openBlocks("intent://kidumlemida.com#Intent;scheme=https;end", "blocked-scheme:intent");
        openBlocks("javascript:document.location='https://evil.test'", "blocked-scheme:javascript");
        openBlocks("data:text/html,<h1>hi</h1>", "blocked-scheme:data");
        openBlocks("blob:https://kidumlemida.com/abcd", "blocked-scheme:blob");
        openBlocks("about:blank", "blocked-scheme:about");
        openBlocks("market://details?id=org.mozilla.firefox", "blocked-scheme:market");
        openBlocks("android-app://com.android.chrome/https/kidumlemida.com", "blocked-scheme:android-app");
        openBlocks("tel:+15551234", "blocked-scheme:tel");
        openBlocks("mailto:teacher@school.example", "blocked-scheme:mailto");
        openBlocks("wss://socket.example/", "blocked-scheme:wss");
        openBlocks("myschoolapp://open/grades", "scheme-not-https");
    }

    @Test
    public void openNavigationFailsClosedOnMalformedAddresses() {
        openBlocks(null, "missing-url");
        openBlocks("", "missing-url");
        openBlocks("   ", "missing-url");
        openBlocks("/relative/path", "relative-url");
        openBlocks("https:portal", "missing-host");
        openBlocks("https://", "missing-host");
        openBlocks("https:///path", "missing-host");
        openBlocks("https://kidumlemida.com/a b", "illegal-character");
        openBlocks("https://good.example\\@evil.test/", "illegal-character");
        openBlocks("https://kidumlemida.com/\u0085", "illegal-character");
    }
}
