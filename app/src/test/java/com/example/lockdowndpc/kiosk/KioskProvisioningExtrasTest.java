package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class KioskProvisioningExtrasTest {

    private static KioskProvisioningExtras.Parsed parse(Map<String, Object> extras) {
        return KioskProvisioningExtras.parse(new KioskProvisioningExtras.Source() {
            @Override
            public Set<String> keys() {
                return extras.keySet();
            }

            @Override
            public Object get(String key) {
                return extras.get(key);
            }
        });
    }

    private static Map<String, Object> extras(Object... pairs) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((String) pairs[i], pairs[i + 1]);
        }
        return map;
    }

    private static Map<String, Object> twoSites() {
        return extras(
                "dg.kiosk.v", "1",
                "dg.kiosk.mode", "MULTI_SITE",
                "dg.kiosk.site.1.label", "מתמטיקה",
                "dg.kiosk.site.1.url", "https://math.example.org/class",
                "dg.kiosk.site.2.label", "Reading",
                "dg.kiosk.site.2.url", "https://read.example.org/");
    }

    private static void assertInvalid(String error, Map<String, Object> extras) {
        KioskProvisioningExtras.Parsed parsed = parse(extras);
        assertEquals(KioskProvisioningExtras.Status.INVALID, parsed.status());
        assertEquals(error, parsed.error());
        assertNull(parsed.config());
    }

    @Test
    public void noBundleOrNoKioskKeysMeansNoKioskProfile() {
        assertEquals(KioskProvisioningExtras.Status.ABSENT,
                KioskProvisioningExtras.parse(null).status());
        assertEquals(KioskProvisioningExtras.Status.ABSENT, parse(extras()).status());
        // Other admin extras, including the remote-enrolment ones, are not ours.
        assertEquals(KioskProvisioningExtras.Status.ABSENT,
                parse(extras("dg.remote.v", "1", "school", "north")).status());
    }

    @Test
    public void multiSiteKeepsTileOrderLabelsAndEntersByDefault() {
        KioskProvisioningExtras.Parsed parsed = parse(twoSites());

        assertEquals(KioskProvisioningExtras.Status.PRESENT, parsed.status());
        assertTrue(parsed.enter());
        assertEquals(KioskMode.MULTI_SITE, parsed.config().mode());
        assertEquals(List.of(
                new KioskSite("מתמטיקה", "https://math.example.org/class"),
                new KioskSite("Reading", "https://read.example.org/")), parsed.config().sites());
        assertEquals(List.of(), parsed.config().extraOrigins());
    }

    @Test
    public void multiSiteReadsCommaSeparatedExtraOrigins() {
        Map<String, Object> extras = twoSites();
        extras.put("dg.kiosk.origins", "https://cdn.example.org, https://login.example.org");

        KioskProvisioningExtras.Parsed parsed = parse(extras);

        assertEquals(List.of("https://cdn.example.org", "https://login.example.org"),
                parsed.config().extraOrigins());
    }

    @Test
    public void singleSiteAndSingleAppProfiles() {
        KioskProvisioningExtras.Parsed site = parse(extras(
                "dg.kiosk.v", "1", "dg.kiosk.mode", "single_site",
                "dg.kiosk.url", "https://school.example.org/"));
        assertEquals(KioskMode.SINGLE_SITE, site.config().mode());
        assertEquals("https://school.example.org/", site.config().siteUrl());

        KioskProvisioningExtras.Parsed app = parse(extras(
                "dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_APP",
                "dg.kiosk.app", "com.example.reader", "dg.kiosk.enter", "false"));
        assertEquals(KioskMode.SINGLE_APP, app.config().mode());
        assertEquals("com.example.reader", app.config().targetPackage());
        assertFalse(app.enter());
    }

    @Test
    public void enterAcceptsABooleanOrTheExactStrings() {
        Map<String, Object> extras = twoSites();
        extras.put("dg.kiosk.enter", Boolean.FALSE);
        assertFalse(parse(extras).enter());
        extras.put("dg.kiosk.enter", "true");
        assertTrue(parse(extras).enter());
        extras.put("dg.kiosk.enter", "yes");
        assertInvalid("malformed-enter", extras);
        extras.put("dg.kiosk.enter", 1);
        assertInvalid("malformed-enter", extras);
    }

    @Test
    public void versionIsRequiredAndExact() {
        Map<String, Object> extras = twoSites();
        extras.remove("dg.kiosk.v");
        assertInvalid("unsupported-version", extras);
        extras.put("dg.kiosk.v", "2");
        assertInvalid("unsupported-version", extras);
        extras.put("dg.kiosk.v", 1);
        assertInvalid("unsupported-version", extras);
    }

    @Test
    public void modeMustBeAKioskModeOtherThanOff() {
        assertInvalid("missing-mode", extras("dg.kiosk.v", "1"));
        assertInvalid("unknown-mode", extras("dg.kiosk.v", "1", "dg.kiosk.mode", "BROWSER"));
        assertInvalid("unknown-mode", extras("dg.kiosk.v", "1", "dg.kiosk.mode", "OFF"));
    }

    @Test
    public void eachModeRequiresItsOwnTarget() {
        assertInvalid("missing-url", extras("dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_SITE"));
        assertInvalid("missing-url",
                extras("dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_SITE", "dg.kiosk.url", "  "));
        assertInvalid("missing-app", extras("dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_APP"));
        assertInvalid("missing-sites", extras("dg.kiosk.v", "1", "dg.kiosk.mode", "MULTI_SITE"));
    }

    @Test
    public void unknownAndForeignKeysAreRefusedNotIgnored() {
        Map<String, Object> misspelt = twoSites();
        misspelt.put("dg.kiosk.orgins", "https://cdn.example.org");
        assertInvalid("unexpected-key", misspelt);

        Map<String, Object> foreign = twoSites();
        foreign.put("dg.kiosk.url", "https://other.example.org/");
        assertInvalid("unexpected-key", foreign);

        // A PIN has no key in this grammar, so it can never ride in the QR code.
        Map<String, Object> pin = twoSites();
        pin.put("dg.kiosk.pin", "123456");
        assertInvalid("unexpected-key", pin);
    }

    @Test
    public void sitesMustBeNumberedFromOneWithoutGapsAndBothHalves() {
        Map<String, Object> gap = twoSites();
        gap.put("dg.kiosk.site.4.label", "Gap");
        gap.put("dg.kiosk.site.4.url", "https://gap.example.org/");
        assertInvalid("unexpected-key", gap);

        Map<String, Object> half = twoSites();
        half.remove("dg.kiosk.site.2.url");
        assertInvalid("incomplete-site", half);

        Map<String, Object> zero = extras("dg.kiosk.v", "1", "dg.kiosk.mode", "MULTI_SITE",
                "dg.kiosk.site.0.label", "Zero", "dg.kiosk.site.0.url", "https://zero.example.org/");
        assertInvalid("missing-sites", zero);
    }

    @Test
    public void appTilesAreReadAfterTheSites() {
        Map<String, Object> extras = twoSites();
        extras.put("dg.kiosk.app.1.package", "org.example.reader");
        extras.put("dg.kiosk.app.1.label", "ספרייה");
        extras.put("dg.kiosk.app.2.package", "org.example.math");
        KioskProvisioningExtras.Parsed parsed = parse(extras);
        assertEquals(KioskProvisioningExtras.Status.PRESENT, parsed.status());
        assertEquals(java.util.List.of(new KioskApp("ספרייה", "org.example.reader"),
                new KioskApp("", "org.example.math")), parsed.config().apps());
        assertTrue(KioskConfigValidator.validate(parsed.config(), null).valid());
    }

    @Test
    public void appTileShapeErrorsStopEnrolment() {
        Map<String, Object> labelOnly = twoSites();
        labelOnly.put("dg.kiosk.app.1.label", "x");
        assertInvalid("incomplete-app", labelOnly);

        Map<String, Object> gap = twoSites();
        gap.put("dg.kiosk.app.2.package", "org.example.reader");
        assertInvalid("unexpected-key", gap);

        Map<String, Object> tooMany = twoSites();
        for (int i = 1; i <= KioskSites.MAX_APPS + 1; i++) {
            tooMany.put("dg.kiosk.app." + i + ".package", "org.example.app" + (char) ('a' + i));
        }
        assertInvalid("too-many-apps", tooMany);

        Map<String, Object> onSingleSite = extras("dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_SITE",
                "dg.kiosk.url", "https://school.example.org/", "dg.kiosk.app.1.package", "org.example.reader");
        assertInvalid("unexpected-key", onSingleSite);
    }

    @Test
    public void moreThanTheKioskSiteLimitIsRefused() {
        Map<String, Object> extras = extras("dg.kiosk.v", "1", "dg.kiosk.mode", "MULTI_SITE");
        for (int i = 1; i <= KioskSites.MAX_SITES + 1; i++) {
            extras.put("dg.kiosk.site." + i + ".label", "Site " + i);
            extras.put("dg.kiosk.site." + i + ".url", "https://s" + i + ".example.org/");
        }
        assertInvalid("too-many-sites", extras);
    }

    @Test
    public void valuesMustBeBoundedStrings() {
        Map<String, Object> number = twoSites();
        number.put("dg.kiosk.site.1.url", 42);
        assertInvalid("incomplete-site", number);

        Map<String, Object> huge = extras("dg.kiosk.v", "1", "dg.kiosk.mode", "SINGLE_SITE",
                "dg.kiosk.url", "https://school.example.org/" + "a".repeat(600));
        assertInvalid("missing-url", huge);

        Map<String, Object> emptyOrigin = twoSites();
        emptyOrigin.put("dg.kiosk.origins", "https://cdn.example.org,,");
        assertInvalid("empty-origin", emptyOrigin);

        Map<String, Object> originNumber = twoSites();
        originNumber.put("dg.kiosk.origins", 7);
        assertInvalid("malformed-value", originNumber);
    }

    @Test
    public void parsedProfilesStillGoThroughTheConsoleValidator() {
        // The parser checks shape only. An http:// tile parses, and the same
        // validator the console uses rejects it before anything is stored.
        Map<String, Object> extras = twoSites();
        extras.put("dg.kiosk.site.2.url", "http://read.example.org/");
        KioskProvisioningExtras.Parsed parsed = parse(extras);
        assertEquals(KioskProvisioningExtras.Status.PRESENT, parsed.status());
        assertFalse(KioskConfigValidator.validate(parsed.config(), null).valid());
        assertTrue(KioskConfigValidator.validate(parse(twoSites()).config(), null).valid());
    }
}
