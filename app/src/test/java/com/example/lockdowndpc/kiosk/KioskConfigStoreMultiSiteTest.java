package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.List;

/** Multi-site persistence, and that older stores read back unchanged. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32)
public final class KioskConfigStoreMultiSiteTest {

    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @Test
    public void multiSiteRoundTripsItsTilesAndExtraOrigins() {
        KioskConfig config = KioskConfig.multiSite(List.of(
                new KioskSite("מעקב למידה", "https://maakav-lemida.com/"),
                new KioskSite("קידום קריאה", "https://kidumlemida.com/")
        ), List.of("https://kvofzfquirmrvuvmyceu.supabase.co"));

        assertTrue(KioskConfigStore.writeConfig(context, config, "", KioskState.ARMED));
        KioskConfigStore.Settings settings = KioskConfigStore.read(context);

        assertEquals(KioskState.ARMED, settings.state());
        assertEquals(config, settings.config());
        assertTrue(KioskConfigValidator.validate(settings.config(), null).valid());
    }

    @Test
    public void aSingleSiteStoreWrittenBeforeMultiSiteReadsBackUnchanged() {
        // 0.5.x wrote exactly these keys and nothing for sites.
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .clear()
                .putString("kiosk_mode", "SINGLE_SITE")
                .putString("kiosk_state", "ACTIVE")
                .putString("kiosk_target_package", "")
                .putString("kiosk_site_url", "https://maakav-lemida.com/")
                .commit());
        KioskConfig read = KioskConfigStore.readConfig(context);

        assertEquals(KioskMode.SINGLE_SITE, read.mode());
        assertEquals("https://maakav-lemida.com/", read.siteUrl());
        assertEquals(List.of(), read.sites());
        assertEquals(List.of(), read.extraOrigins());
    }

    @Test
    public void switchingAwayFromMultiSiteDropsItsSites() {
        assertTrue(KioskConfigStore.writeConfig(context, KioskConfig.multiSite(
                List.of(new KioskSite("A", "https://a.example.org/")), List.of()), "", KioskState.ARMED));
        assertTrue(KioskConfigStore.writeConfig(context,
                KioskConfig.singleApp("com.example.reader"), "", KioskState.ARMED));

        KioskConfig read = KioskConfigStore.readConfig(context);
        assertEquals(KioskMode.SINGLE_APP, read.mode());
        assertEquals(List.of(), read.sites());
    }
}
