package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

/** The multi-site rules: normalization, the containment set and storage encoding. */
public final class KioskSitesTest {

    private static final KioskSite MAAKAV = new KioskSite("מעקב למידה", "https://maakav-lemida.com");
    private static final KioskSite KIDUM = new KioskSite("קידום קריאה", "https://kidumlemida.com");
    private static final String SUPABASE = "https://kvofzfquirmrvuvmyceu.supabase.co";

    private static List<String> origins(List<KioskOrigin> origins) {
        List<String> values = new ArrayList<>();
        for (KioskOrigin origin : origins) {
            values.add(origin.value());
        }
        return values;
    }

    @Test
    public void theSchoolDeploymentNormalizesToItsTilesAndContainmentSet() {
        KioskSites.Result result = KioskSites.normalize(
                List.of(MAAKAV, KIDUM), List.of(SUPABASE, "https://accounts.google.com/"));

        assertTrue(result.errors().toString(), result.ok());
        assertEquals(List.of(
                new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
                new KioskSite("קידום קריאה", "https://kidumlemida.com/")
        ), result.value().sites());
        assertEquals(List.of(
                "https://maakav-lemida.com",
                "https://kidumlemida.com",
                "https://kvofzfquirmrvuvmyceu.supabase.co",
                "https://accounts.google.com"
        ), origins(result.value().allowedOrigins()));
        assertEquals(List.of(SUPABASE, "https://accounts.google.com"),
                result.value().extraOriginValues());
    }

    @Test
    public void sitesSharingAnOriginAppearOnceInTheContainmentSet() {
        KioskSites.Result result = KioskSites.normalize(List.of(
                new KioskSite("A", "https://portal.school.example/a"),
                new KioskSite("B", "https://portal.school.example/b")
        ), List.of("https://portal.school.example", "https://portal.school.example/"));

        assertTrue(result.errors().toString(), result.ok());
        assertEquals(List.of("https://portal.school.example"),
                origins(result.value().allowedOrigins()));
        assertEquals(2, result.value().sites().size());
    }

    @Test
    public void requiresOneToFourSites() {
        assertEquals(List.of("sites:none"), KioskSites.normalize(List.of(), List.of()).errors());
        assertEquals(List.of("sites:none"), KioskSites.normalize(null, null).errors());
        List<KioskSite> five = new ArrayList<>();
        for (int index = 0; index < 5; index++) {
            five.add(new KioskSite("S" + index, "https://s" + index + ".example.org/"));
        }
        assertEquals(List.of("sites:too-many"), KioskSites.normalize(five, List.of()).errors());
        assertTrue(KioskSites.normalize(five.subList(0, 4), List.of()).ok());
    }

    @Test
    public void refusesEverySiteAddressASingleSiteKioskWouldRefuse() {
        assertEquals(List.of("site:scheme-not-https"), KioskSites.normalize(
                List.of(new KioskSite("A", "http://maakav-lemida.com/")), List.of()).errors());
        assertFalse(KioskSites.normalize(
                List.of(new KioskSite("A", "https://user:pw@maakav-lemida.com/")), List.of()).ok());
        assertFalse(KioskSites.normalize(
                List.of(new KioskSite("A", "javascript:alert(1)")), List.of()).ok());
        assertFalse(KioskSites.normalize(
                List.of(new KioskSite("A", "")), List.of()).ok());
    }

    @Test
    public void duplicateAddressesAreRefusedAfterNormalization() {
        assertEquals(List.of("sites:duplicate-url"), KioskSites.normalize(List.of(
                new KioskSite("A", "https://maakav-lemida.com"),
                new KioskSite("B", "HTTPS://MAAKAV-LEMIDA.COM:443/")
        ), List.of()).errors());
    }

    @Test
    public void labelsAreRequiredBoundedAndFreeOfControlAndBidiOverrides() {
        assertEquals(List.of("sites:label-missing"), KioskSites.normalize(
                List.of(new KioskSite("   ", "https://maakav-lemida.com/")), List.of()).errors());
        assertEquals(List.of("sites:label-too-long"), KioskSites.normalize(
                List.of(new KioskSite("א".repeat(41), "https://maakav-lemida.com/")), List.of()).errors());
        assertTrue(KioskSites.normalize(
                List.of(new KioskSite("א".repeat(40), "https://maakav-lemida.com/")), List.of()).ok());
        assertEquals(List.of("sites:label-invalid"), KioskSites.normalize(
                List.of(new KioskSite("a‮b", "https://maakav-lemida.com/")), List.of()).errors());
        assertEquals(List.of("sites:label-invalid"), KioskSites.normalize(
                List.of(new KioskSite("a\u0007b", "https://maakav-lemida.com/")), List.of()).errors());
    }

    @Test
    public void extraOriginsMustBeBareHttpsOrigins() {
        List<KioskSite> one = List.of(MAAKAV);
        assertEquals(List.of("origin:not-an-origin"),
                KioskSites.normalize(one, List.of("https://accounts.google.com/signin")).errors());
        assertEquals(List.of("origin:not-an-origin"),
                KioskSites.normalize(one, List.of("https://accounts.google.com/?a=b")).errors());
        assertEquals(List.of("origin:scheme-not-https"),
                KioskSites.normalize(one, List.of("http://accounts.google.com")).errors());
        // Blank entries are ignored rather than refused.
        assertTrue(KioskSites.normalize(one, List.of("", "  ")).ok());
    }

    @Test
    public void extraOriginsAreBounded() {
        List<String> nine = new ArrayList<>();
        for (int index = 0; index < 9; index++) {
            nine.add("https://idp" + index + ".example.org");
        }
        assertEquals(List.of("origins:too-many"), KioskSites.normalize(List.of(MAAKAV), nine).errors());
        assertTrue(KioskSites.normalize(List.of(MAAKAV), nine.subList(0, 8)).ok());
    }

    @Test
    public void storageEncodingRoundTripsHebrewAndSeparatorCharacters() {
        List<KioskSite> sites = List.of(
                MAAKAV,
                new KioskSite("a b+c%d", "https://x.example.org/p?q=1 2&r=+"),
                new KioskSite("", "https://y.example.org/")
        );
        assertEquals(sites, KioskSites.decodeSites(KioskSites.encodeSites(sites)));
        List<String> values = List.of(SUPABASE, "https://accounts.google.com");
        assertEquals(values, KioskSites.decodeValues(KioskSites.encodeValues(values)));
        assertEquals("", KioskSites.encodeSites(List.of()));
        assertEquals(List.of(), KioskSites.decodeSites(""));
        assertEquals(List.of(), KioskSites.decodeValues(null));
    }

    @Test
    public void aDamagedStoredValueDecodesToNothingAndFailsClosed() {
        assertEquals(List.of(), KioskSites.decodeSites("only-one-field"));
        assertEquals(List.of(), KioskSites.decodeSites("a b c"));
        assertEquals(List.of(), KioskSites.decodeSites("label https%3A%2F%2Fx.example.org%ZZ"));
        assertEquals(List.of(), KioskSites.decodeValues("bad%Z"));
        assertEquals(List.of("sites:none"), KioskSites.normalize(
                KioskSites.decodeSites("only-one-field"), List.of()).errors());
    }

    @Test
    public void validatorAcceptsMultiSiteAndExposesTheContainmentSet() {
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(
                KioskConfig.multiSite(List.of(MAAKAV, KIDUM), List.of(SUPABASE)), null);

        assertTrue(validation.errors().toString(), validation.valid());
        assertNull(validation.origin());
        assertEquals("", validation.normalizedSiteUrl());
        assertEquals(List.of(
                "https://maakav-lemida.com",
                "https://kidumlemida.com",
                "https://kvofzfquirmrvuvmyceu.supabase.co"
        ), origins(validation.allowedOrigins()));
    }

    @Test
    public void validatorRefusesAMultiSiteWithoutSites() {
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(
                KioskConfig.multiSite(List.of(), List.of(SUPABASE)), null);

        assertFalse(validation.valid());
        assertEquals(List.of("sites:none"), validation.errors());
        assertEquals(List.of(), validation.allowedOrigins());
    }

    @Test
    public void singleSiteValidationStillReportsItsOneOrigin() {
        KioskConfigValidator.Validation validation = KioskConfigValidator.validate(
                KioskConfig.singleSite("https://maakav-lemida.com/login"), null);

        assertTrue(validation.valid());
        assertEquals(List.of("https://maakav-lemida.com"), origins(validation.allowedOrigins()));
    }

    @Test
    public void theLegacyConstructorCarriesNoSites() {
        KioskConfig config = new KioskConfig(KioskMode.SINGLE_SITE, "", "https://a.example.org/");
        assertEquals(List.of(), config.sites());
        assertEquals(List.of(), config.extraOrigins());
        assertTrue(KioskConfig.multiSite(null, null).requiresSites());
    }

    @Test
    public void containmentIsTheUnionOfAllowedOriginsAndNothingElse() {
        List<KioskOrigin> allowed = KioskSites.normalize(
                List.of(MAAKAV, KIDUM), List.of(SUPABASE)).value().allowedOrigins();

        assertTrue(KioskNavigationGuard.evaluateAny(allowed, "https://maakav-lemida.com/login").allowed());
        assertTrue(KioskNavigationGuard.evaluateAny(allowed, "https://kidumlemida.com/books?id=3").allowed());
        assertTrue(KioskNavigationGuard.evaluateAny(
                allowed, "https://kvofzfquirmrvuvmyceu.supabase.co/auth/v1/callback").allowed());

        for (String escaped : new String[]{
                "https://www.google.com/",
                "https://accounts.google.com/o/oauth2/auth",
                "https://supabase.co/",
                "https://other.supabase.co/",
                "https://maakav-lemida.com.evil.test/",
                "https://www.maakav-lemida.com/",
                "https://maakav-lemida.com:8443/",
                "http://kidumlemida.com/",
        }) {
            assertFalse(escaped, KioskNavigationGuard.evaluateAny(allowed, escaped).allowed());
        }
        assertEquals("external-origin",
                KioskNavigationGuard.evaluateAny(allowed, "https://www.google.com/").reason());
        assertEquals("no-origin-configured",
                KioskNavigationGuard.evaluateAny(List.of(), "https://maakav-lemida.com/").reason());
        assertFalse(KioskNavigationGuard.evaluateAny(allowed, "file:///sdcard/x").allowed());
        assertFalse(KioskNavigationGuard.evaluateAny(allowed, "intent://x#Intent;end").allowed());
    }
}
