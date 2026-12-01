package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.util.List;

/** The icons a site declares, as kidumlemida.com and maakav-lemida.com serve them. */
public class KioskIconLoaderTest {

    @Test
    public void kidumLemidaDeclaresItsIconsAwayFromTheRootFavicon() {
        String head = "<link rel=\"icon\" href=\"/favicon.png\" type=\"image/png\" />"
                + "<link rel=\"manifest\" href=\"/manifest.webmanifest\" />"
                + "<link rel=\"apple-touch-icon\" href=\"/icons/apple-touch-icon.png\" />"
                + "<link rel=\"canonical\" href=\"https://kidumlemida.com/\" />"
                + "<link rel=\"stylesheet\" crossorigin href=\"/assets/index.css\">";
        assertEquals(List.of("https://kidumlemida.com/icons/apple-touch-icon.png",
                        "https://kidumlemida.com/favicon.png"),
                KioskIconLoader.declaredIcons("https://kidumlemida.com/", head));
    }

    @Test
    public void foreignSvgAndMalformedLinksAreKeptOutOrLeftForTheOriginCheck() {
        String head = "<link rel='icon' type='image/png' href='https://storage.googleapis.com/x/icon.png'>"
                + "<LINK REL=\"shortcut icon\" HREF=\"favicon.ico\">"
                + "<link rel=\"icon\" href=\"/logo.svg\">"
                + "<link rel=\"icon\" type=\"image/svg+xml\" href=\"/logo\">"
                + "<link rel=\"icon\" href=\"\">"
                + "<link rel=\"apple-touch-icon-precomposed\" href=\"/t.png?v=1&amp;x=2\">";
        // The foreign one is listed; KioskIconLoader.load drops it with the allowed-origin check.
        assertEquals(List.of("https://maakav-lemida.com/t.png?v=1&x=2",
                        "https://storage.googleapis.com/x/icon.png",
                        "https://maakav-lemida.com/app/favicon.ico"),
                KioskIconLoader.declaredIcons("https://maakav-lemida.com/app/", head));
    }

    @Test
    public void noPageMeansNoDeclaredIcons() {
        assertEquals(List.of(), KioskIconLoader.declaredIcons("https://kidumlemida.com/", null));
        assertEquals(List.of(), KioskIconLoader.declaredIcons("https://kidumlemida.com/", "<html></html>"));
    }
}
