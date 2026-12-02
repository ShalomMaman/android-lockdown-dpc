package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.provider.Settings;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The owner's setup.deferHides switch in the document and the pass, the family
 * filter host round trip (issue #161, bug 4) and a headless LIGHT setup (bug 6).
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SetupAndLightDocumentTest {
    private final Context context = RuntimeEnvironment.getApplication();

    private LocalPolicyDocument.Checked check(String json) {
        return LocalPolicyDocument.check(context, json.getBytes(StandardCharsets.UTF_8));
    }

    private void setupComplete(boolean complete) {
        // The deferral needs a readable boot count (issue #177); a real device has one.
        Settings.Global.putInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 1);
        Settings.Secure.putInt(context.getContentResolver(), "user_setup_complete", complete ? 1 : 0);
    }

    @Test
    public void deferHidesDefaultsOnAndHoldsOnlyUntilSetupCompletes() {
        assertTrue(SetupPolicyStore.readDeferHides(context));
        setupComplete(false);
        assertTrue(LockdownPolicyController.deferringHides(context));
        setupComplete(true);
        assertFalse(LockdownPolicyController.deferringHides(context));
        setupComplete(false);
        assertTrue(SetupPolicyStore.setDefersHides(context, false));
        assertFalse(LockdownPolicyController.deferringHides(context));
    }

    @Test
    public void deferHidesIsADocumentFieldThatRoundTrips() {
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"setup\":{\"deferHides\":true}"));
        assertNull(check(exported).plan.settings.setupDeferHides);

        LocalPolicyDocument.Checked off = check("{\"schemaVersion\":1,\"setup\":{\"deferHides\":false}}");
        assertTrue(off.errors.toString(), off.getValid());
        assertEquals(Boolean.FALSE, off.plan.settings.setupDeferHides);
        List<String> saved = new ArrayList<>();
        LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(off.plan, null, new NoKiosk() {
            @Override
            public String saveSetupDeferHides(boolean defer, AdminAuthority authority) {
                saved.add("defer=" + defer);
                return null;
            }
        });
        assertTrue(outcome.code(), outcome.ok());
        assertEquals(List.of("setup:saved"), outcome.steps());
        assertEquals(List.of("defer=false"), saved);
        assertEquals(List.of("doc-field-unknown:/setup/hideLater"),
                check("{\"schemaVersion\":1,\"setup\":{\"hideLater\":true}}").errors);
    }

    @Test
    public void aFamilyFilterWithAHostRoundTrips() {
        assertTrue(FamilyFilterStore.write(context,
                new FamilyFilter.Settings(true, FamilyFilter.FAMILY_FILTER_HOST)));
        String exported = LocalPolicyDocument.export(context);
        assertTrue(exported, exported.contains("\"host\":\"" + FamilyFilter.FAMILY_FILTER_HOST + "\""));
        LocalPolicyDocument.Checked checked = check(exported);
        assertTrue(checked.errors.toString(), checked.getValid());
        assertEquals(FamilyFilter.FAMILY_FILTER_HOST, checked.plan.filter.familyDns.host());
    }

    @Test
    public void lightTurnsProtectionOnWithoutAnAppSelection() {
        assertFalse(AllowedAppsStore.isAllowlistConfigured(context));
        assertEquals(List.of("protection:apps-required"),
                check("{\"schemaVersion\":1,\"protection\":\"on\"}").errors);
        LocalPolicyDocument.Checked light = check("{\"schemaVersion\":1,\"profile\":\"light\","
                + "\"filter\":{\"familyDns\":{\"enabled\":true}},\"protection\":\"on\"}");
        assertTrue(light.errors.toString(), light.getValid());
        assertEquals(Boolean.TRUE, light.plan.settings.protection);
        assertTrue(LightProfileStore.write(context, true));
        assertTrue(FamilyFilterStore.write(context, new FamilyFilter.Settings(true, FamilyFilter.DEFAULT_HOST)));
        LocalPolicyDocument.Checked stored = check("{\"schemaVersion\":1,\"protection\":\"on\"}");
        assertTrue(stored.errors.toString(), stored.getValid());
        // Leaving LIGHT with protection on needs the app selection standard protection uses.
        assertTrue(check("{\"schemaVersion\":1,\"profile\":\"standard\",\"protection\":\"on\"}").errors
                .contains("profile:standard-needs-apps"));
    }

    /** A device with no kiosk calls; the steps under test override what they need. */
    private static class NoKiosk implements LocalPolicyApplier.Device {
        @Override public com.example.lockdowndpc.kiosk.KioskConfigStore.Settings readKiosk() {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskPresentation readPresentation() {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result configure(
                com.example.lockdowndpc.kiosk.KioskConfig config,
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, boolean keepLocked,
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result present(
                com.example.lockdowndpc.kiosk.KioskPresentation presentation, AdminAuthority authority,
                java.util.function.Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result clear(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result enter(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }

        @Override public com.example.lockdowndpc.kiosk.KioskController.Result exit(
                AdminAuthority authority, java.util.function.Consumer<Boolean> done) {
            throw new UnsupportedOperationException();
        }
    }
}
