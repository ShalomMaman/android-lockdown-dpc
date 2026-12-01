package com.example.lockdowndpc.security;

import static org.junit.Assert.assertEquals;

import com.example.lockdowndpc.kiosk.KioskPresentation;
import com.example.lockdowndpc.kiosk.KioskSite;

import org.junit.Test;

import java.util.List;

/** set-multi-site keeps the kiosk administrator controls a policy set. */
public class ShellKioskKeepControlsTest {
    @Test
    public void replacingTheSitesKeepsTheControls() {
        KioskPresentation.Controls controls = new KioskPresentation.Controls(false, 120, 30);
        KioskPresentation stored = KioskPresentation.DEFAULT.withControls(controls);
        List<KioskSite> before = List.of(new KioskSite("a", "https://maakav-lemida.com/"));
        List<KioskSite> after = List.of(new KioskSite("b", "https://kidumlemida.com/"));

        assertEquals(controls, ShellKioskProvider.keepTiles(stored, before, after).controls());
    }
}
