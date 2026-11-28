package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.policy.BuiltInBlockExemptions;
import com.example.lockdowndpc.policy.LockdownPackages;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

/** The eligibility rule the console picker and the controller both apply. */
public final class KioskAppCatalogTest {

    private static KioskAppCatalog.Candidate healthy(String packageName, String label) {
        return new KioskAppCatalog.Candidate(packageName, label, true, true, true, false, false);
    }

    @Test
    public void acceptsAnInstalledEnabledLaunchableThirdPartyApp() {
        assertTrue(KioskAppCatalog.isSelectable(healthy("com.example.reader", "Reader")));
    }

    @Test
    public void rejectsDeviceGuardItself() {
        assertFalse(KioskAppCatalog.isSelectable(new KioskAppCatalog.Candidate(
                "com.example.lockdowndpc", "Maakeh", true, true, true, true, false)));
    }

    @Test
    public void rejectsEveryKnownKioskEscapeSurface() {
        // This is the case a picker built on "installed and launchable" alone
        // gets wrong: a documents picker or a file manager passes every device
        // check and is exactly the way out of a kiosk.
        for (String packageName : LockdownPackages.KIOSK_ESCAPE_SURFACES) {
            assertTrue(
                    packageName + " must never be a kiosk target",
                    KioskAppCatalog.isProtectedFromKiosk(packageName)
            );
            assertFalse(
                    packageName + " must not be selectable",
                    KioskAppCatalog.isSelectable(healthy(packageName, "Files"))
            );
        }
    }

    @Test
    public void rejectsEveryAlwaysBlockedBrowserAndAppStore() {
        for (String packageName : LockdownPackages.ALWAYS_BLOCKED) {
            assertTrue(packageName, KioskAppCatalog.isProtectedFromKiosk(packageName));
            assertFalse(packageName, KioskAppCatalog.isSelectable(healthy(packageName, "Store")));
        }
    }

    @Test
    public void rejectsEssentialSystemPackagesAndTheManagementTransport() {
        for (String packageName : LockdownPackages.ESSENTIAL_SYSTEM) {
            assertTrue(packageName, KioskAppCatalog.isProtectedFromKiosk(packageName));
        }
        for (String packageName : LockdownPackages.managementPackageNames()) {
            assertTrue(packageName, KioskAppCatalog.isProtectedFromKiosk(packageName));
        }
    }

    @Test
    public void rejectsUninstalledDisabledOrUnlaunchableCandidates() {
        assertFalse(KioskAppCatalog.isSelectable(new KioskAppCatalog.Candidate(
                "com.example.reader", "Reader", false, true, true, false, false)));
        assertFalse(KioskAppCatalog.isSelectable(new KioskAppCatalog.Candidate(
                "com.example.reader", "Reader", true, false, true, false, false)));
        assertFalse(KioskAppCatalog.isSelectable(new KioskAppCatalog.Candidate(
                "com.example.reader", "Reader", true, true, false, false, false)));
    }

    @Test
    public void rejectsAnEmptyOrNullPackageName() {
        assertTrue(KioskAppCatalog.isProtectedFromKiosk(null));
        assertTrue(KioskAppCatalog.isProtectedFromKiosk(""));
        assertFalse(KioskAppCatalog.isSelectable(null));
        assertFalse(KioskAppCatalog.isSelectable(healthy("", "Nameless")));
    }

    @Test
    public void aCataloguedBrowserIsNeverAKioskTarget() {
        // Lock task contains the application, not the web: a browser pinned as
        // the single kiosk app would be an unfiltered browser.
        for (String packageName : LockdownPackages.KNOWN_BROWSER_AND_SOCIAL) {
            if (BuiltInBlockExemptions.isExemptableSocial(packageName)) continue;
            assertTrue(packageName, KioskAppCatalog.isProtectedFromKiosk(packageName));
            assertFalse(packageName, KioskAppCatalog.isSelectable(healthy(packageName, "Browser")));
        }
    }

    @Test
    public void aCandidateWithBrowserEvidenceIsRefused() {
        // Firefox Focus is in no catalogue; the device evidence refuses it.
        assertFalse(KioskAppCatalog.isSelectable(new KioskAppCatalog.Candidate(
                "org.mozilla.focus", "Focus", true, true, true, false, true)));
        assertTrue(KioskAppCatalog.isSelectable(healthy("com.example.reader", "Reader")));
    }

    @Test
    public void selectableFiltersDeduplicatesAndOrdersByLabel() {
        List<KioskAppCatalog.Candidate> candidates = new ArrayList<>(List.of(
                healthy("com.example.zebra", "zebra"),
                healthy("com.android.documentsui", "Files"),
                healthy("com.example.apple", "Apple"),
                healthy("com.example.zebra", "zebra"),
                new KioskAppCatalog.Candidate(
                        "com.example.gone", "Gone", false, true, true, false, false)
        ));

        List<KioskAppCatalog.Candidate> selectable = KioskAppCatalog.selectable(candidates);

        assertEquals(
                List.of("com.example.apple", "com.example.zebra"),
                selectable.stream().map(KioskAppCatalog.Candidate::packageName).toList()
        );
    }

    @Test
    public void selectableToleratesNoInput() {
        assertEquals(List.of(), KioskAppCatalog.selectable(null));
        assertEquals(List.of(), KioskAppCatalog.selectable(List.of()));
    }

    @Test
    public void aBlankLabelFallsBackToThePackageName() {
        assertEquals(
                "com.example.reader",
                new KioskAppCatalog.Candidate(
                        "com.example.reader", "  ", true, true, true, false, false).label()
        );
    }
}
