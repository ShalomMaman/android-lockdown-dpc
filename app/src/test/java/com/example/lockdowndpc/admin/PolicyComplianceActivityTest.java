package com.example.lockdowndpc.admin;

import static android.app.Activity.RESULT_CANCELED;
import static android.app.Activity.RESULT_OK;
import static android.app.admin.DevicePolicyManager.ACTION_ADMIN_POLICY_COMPLIANCE;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

import android.app.Application;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Looper;
import android.os.PersistableBundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskProvisioningSeed;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.ManagementMode;
import com.example.lockdowndpc.policy.ManagementModeStore;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator.ProvisioningResult;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadows.ShadowLog;

import java.util.List;
import java.util.function.Consumer;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 32, qualifiers = "iw-rIL-ldrtl", shadows = PolicyComplianceActivityTest.PolicyPass.class)
public final class PolicyComplianceActivityTest {
    @Before
    public void setUp() {
        PolicyPass.completion = null;
        PolicyPass.failToStart = false;
        PolicyPass.starts = 0;
        Context context = RuntimeEnvironment.getApplication();
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        assertTrue(shadowOf(dpm).setDeviceOwner(LockdownAdminReceiver.componentName(context)));
    }

    @Test
    public void failedPassShowsAllDistinctCodesAndWaitsForFinish() {
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            List<String> errors = List.of(
                    "link-filter-target-unverified:https",
                    "system-policy:private_dns:failed:not-in-force",
                    "browser-suspension-unverified",
                    "package-policy-state-mismatch:com.example.browser",
                    "kiosk-lock-task-release-unverified",
                    "system-policy:factory_reset:failed:not-in-force",
                    "link-filter-target-unverified:http",
                    "system-policy:private_dns:failed:read-denied");
            PolicyPass.completion.accept(new ProvisioningResult(false, errors));
            shadowOf(Looper.getMainLooper()).idle();

            assertFalse(activity.isFinishing());
            assertFalse(PolicyComplianceActivity.isComplianceDone(activity));
            assertEquals(View.LAYOUT_DIRECTION_RTL,
                    activity.findViewById(R.id.provisioning_failure_root).getLayoutDirection());
            activity.getOnBackPressedDispatcher().onBackPressed();
            assertFalse(activity.isFinishing());
            assertEquals(String.join("\n",
                    "link-filter-target-unverified:https",
                    "system-policy:private_dns",
                    "browser-suspension-unverified",
                    "package-policy-state-mismatch:com.example.browser",
                    "kiosk-lock-task-release-unverified",
                    "system-policy:factory_reset",
                    "link-filter-target-unverified:http"),
                    text(activity, R.id.provisioning_failure_steps));
            assertEquals("קוד תקלה", text(activity, R.id.provisioning_failure_reference_label));
            String reference = text(activity, R.id.provisioning_failure_reference);
            assertTrue(reference.matches("MQ-[0-9A-F]{8}"));
            assertEquals(View.TEXT_DIRECTION_LTR,
                    activity.findViewById(R.id.provisioning_failure_reference).getTextDirection());
            var logs = ShadowLog.getLogsForTag("MaakehProvisioning");
            assertEquals(errors.size(), logs.size());
            for (int i = 0; i < errors.size(); i++) {
                var log = logs.get(i);
                assertEquals(Log.ERROR, log.type);
                assertTrue(log.msg.endsWith(" " + errors.get(i)));
                assertEquals(reference, log.msg.split(" ", 2)[0]);
            }

            controller.recreate();
            activity = controller.get();
            assertEquals(reference, text(activity, R.id.provisioning_failure_reference));
            assertEquals(1, PolicyPass.starts);
            assertFalse(activity.isFinishing());
            Button finish = activity.findViewById(R.id.provisioning_failure_finish);
            assertSame(activity.findViewById(R.id.provisioning_failure_scroll).getParent(),
                    finish.getParent());
            assertEquals("סיום", finish.getText().toString());
            finish.performClick();

            assertTrue(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    @Test
    public void verifiedPassReturnsOkImmediatelyWithoutFailureScreen() {
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            assertNotNull(PolicyPass.completion);
            PolicyPass.completion.accept(new ProvisioningResult(true, List.of()));
            shadowOf(Looper.getMainLooper()).idle();

            assertTrue(activity.isFinishing());
            assertTrue(PolicyComplianceActivity.isComplianceDone(activity));
            assertEquals(RESULT_OK, shadowOf(activity).getResultCode());
            assertNull(activity.findViewById(R.id.provisioning_failure_root));
        }
    }

    @Test
    public void qrKioskProfileIsStoredActiveBeforeTheVerifiedPassRuns() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.kiosk.v", "1");
        extras.putString("dg.kiosk.mode", "MULTI_SITE");
        extras.putString("dg.kiosk.site.1.label", "מתמטיקה");
        extras.putString("dg.kiosk.site.1.url", "https://math.example.org/class");
        extras.putString("dg.kiosk.site.2.label", "Reading");
        extras.putString("dg.kiosk.site.2.url", "https://read.example.org/");
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertEquals(1, PolicyPass.starts);
            var settings = KioskConfigStore.read(activity);
            assertEquals(KioskState.ACTIVE, settings.state());
            assertEquals(KioskMode.MULTI_SITE, settings.config().mode());
            assertEquals("מתמטיקה", settings.config().sites().get(0).label());
            assertEquals(2, settings.config().sites().size());

            PolicyPass.completion.accept(new ProvisioningResult(true, List.of()));
            shadowOf(Looper.getMainLooper()).idle();
            assertEquals(RESULT_OK, shadowOf(activity).getResultCode());
        }
        // A second compliance request never re-seeds or overwrites the profile.
        assertEquals(KioskProvisioningSeed.Outcome.SKIPPED, KioskProvisioningSeed.seedFrom(
                RuntimeEnvironment.getApplication(), request).outcome());
    }

    private static String policyExtra(String json) {
        return java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    @Test
    public void qrPolicyDocumentConfiguresKioskControlsWindowAndWaitingFrpBeforeThePass() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.policy", policyExtra("{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"MULTI_SITE\","
                + "\"sites\":[{\"label\":\"מעקב למידה\",\"url\":\"https://maakav-lemida.com\"},"
                + "{\"label\":\"קידום קריאה\",\"url\":\"https://kidumlemida.com\",\"color\":\"#0B6E4F\"}],"
                + "\"allowedOrigins\":[\"https://kvofzfquirmrvuvmyceu.supabase.co\"],\"locked\":true},"
                + "\"systemControls\":{\"usb_file_transfer\":true},\"systemUpdateWindow\":\"01:00-03:00\","
                + "\"frp\":{\"accounts\":[\"123456789\"]}}"));
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertEquals(1, PolicyPass.starts);
            var settings = KioskConfigStore.read(activity);
            assertEquals(KioskState.ACTIVE, settings.state());
            assertEquals(List.of("https://kvofzfquirmrvuvmyceu.supabase.co"), settings.config().extraOrigins());
            assertEquals("#0B6E4F", KioskConfigStore.readPresentation(activity).tile(1).color());
            assertTrue(com.example.lockdowndpc.policy.SystemPolicyStore.explicitChoices(activity)
                    .get(com.example.lockdowndpc.policy.SystemPolicyControl.USB_FILE_TRANSFER));
            assertEquals("01:00-03:00",
                    com.example.lockdowndpc.policy.SystemUpdateWindowStore.readWindow(activity).text());
            assertEquals(List.of("123456789"),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readAccounts(activity));
            // As with --frp-account: QR accounts wait for the owner's confirmation.
            assertFalse(com.example.lockdowndpc.policy.FactoryResetProtectionStore.isConfirmed(activity));
            PolicyPass.completion.accept(new ProvisioningResult(true, List.of()));
            shadowOf(Looper.getMainLooper()).idle();
            assertEquals(RESULT_OK, shadowOf(activity).getResultCode());
        }
        assertEquals(KioskProvisioningSeed.Outcome.SKIPPED, com.example.lockdowndpc.policy.LocalPolicySeed
                .seedFrom(RuntimeEnvironment.getApplication(), request).outcome());
    }

    @Test
    public void qrPolicyDocumentThatFailsTheConsoleRulesStopsSetupWithItsCode() {
        for (String[] bad : new String[][]{
                {"{\"schemaVersion\":1,\"kiosk\":{\"mode\":\"SINGLE_SITE\",\"siteUrl\":\"http://x.example.org/\"}}",
                        "policy-provisioning-invalid:"},
                {"{\"schemaVersion\":1,\"schedule\":{\"enabled\":true}}", "policy-provisioning-unsupported:schedule"},
                {"not base64!", "policy-provisioning-extras-invalid:base64"},
        }) {
            PersistableBundle extras = new PersistableBundle();
            extras.putString("dg.policy", bad[0].startsWith("{") ? policyExtra(bad[0]) : bad[0]);
            Intent request = request().putExtra(
                    DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
            try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
                var activity = controller.get();
                assertEquals(bad[1], 0, PolicyPass.starts);
                assertTrue(text(activity, R.id.provisioning_failure_steps),
                        text(activity, R.id.provisioning_failure_steps).startsWith(bad[1]));
                assertEquals(KioskState.OFF, KioskConfigStore.readState(activity));
            }
        }
    }

    @Test
    public void aPolicyDocumentAndKioskExtrasTogetherAreRefused() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.policy", policyExtra("{\"schemaVersion\":1}"));
        extras.putString("dg.kiosk.v", "1");
        assertEquals("policy-provisioning-extras-invalid:kiosk-twice", com.example.lockdowndpc.policy.LocalPolicySeed
                .seedFrom(RuntimeEnvironment.getApplication(), request().putExtra(
                        DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)).code());
        PersistableBundle wrongType = new PersistableBundle();
        wrongType.putInt("dg.policy", 1);
        assertEquals("policy-provisioning-extras-invalid:type", com.example.lockdowndpc.policy.LocalPolicySeed
                .seedFrom(RuntimeEnvironment.getApplication(), request().putExtra(
                        DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, wrongType)).code());
    }

    @Test
    public void malformedQrKioskProfileStopsSetupWithItsCodeAndNoPass() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.kiosk.v", "1");
        extras.putString("dg.kiosk.mode", "SINGLE_SITE");
        extras.putString("dg.kiosk.url", "https://school.example.org/");
        extras.putString("dg.kiosk.pin", "123456");
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertEquals(0, PolicyPass.starts);
            assertEquals("kiosk-provisioning-extras-invalid:unexpected-key",
                    text(activity, R.id.provisioning_failure_steps));
            assertEquals(KioskState.OFF, KioskConfigStore.readState(activity));
            activity.findViewById(R.id.provisioning_failure_finish).performClick();
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    @Test
    public void aQrAppTileThatIsNotInstalledStopsSetupBeforeAnythingIsStored() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.kiosk.v", "1");
        extras.putString("dg.kiosk.mode", "MULTI_SITE");
        extras.putString("dg.kiosk.site.1.label", "Reading");
        extras.putString("dg.kiosk.site.1.url", "https://read.example.org/");
        extras.putString("dg.kiosk.app.1.package", "org.example.notinstalled");
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertEquals(0, PolicyPass.starts);
            assertEquals("kiosk-provisioning-config-invalid:app:not-installed",
                    text(activity, R.id.provisioning_failure_steps));
            assertEquals(KioskState.OFF, KioskConfigStore.readState(activity));
        }
    }

    @Test
    public void unusableQrKioskProfileIsRefusedByTheConsoleValidator() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.kiosk.v", "1");
        extras.putString("dg.kiosk.mode", "SINGLE_SITE");
        extras.putString("dg.kiosk.url", "http://school.example.org/");
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertEquals(0, PolicyPass.starts);
            assertTrue(text(activity, R.id.provisioning_failure_steps)
                    .startsWith("kiosk-provisioning-config-invalid"));
            assertEquals(KioskState.OFF, KioskConfigStore.readState(activity));
        }
    }

    @Test
    public void passThatThrowsShowsCrashCodeAndWaitsForFinish() {
        PolicyPass.failToStart = true;
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            shadowOf(Looper.getMainLooper()).idle();

            assertEquals("policy-pass-crashed:IllegalStateException",
                    text(activity, R.id.provisioning_failure_steps));
            assertFalse(activity.isFinishing());
            activity.findViewById(R.id.provisioning_failure_finish).performClick();
            assertTrue(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    @Test
    @Config(application = FailingProvisioningPreferences.class)
    public void markComplianceDoneThrowShowsFailureAndReturnsCanceled() {
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            var app = (FailingProvisioningPreferences) activity.getApplication();
            assertNotNull(PolicyPass.completion);
            app.failProvisioningPreferences = true;
            try {
                PolicyPass.completion.accept(new ProvisioningResult(true, List.of()));
            } finally {
                app.failProvisioningPreferences = false;
            }
            shadowOf(Looper.getMainLooper()).idle();

            assertEquals("policy-pass-crashed:SecurityException",
                    text(activity, R.id.provisioning_failure_steps));
            assertFalse(PolicyComplianceActivity.isComplianceDone(activity));
            assertFalse(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
            activity.findViewById(R.id.provisioning_failure_finish).performClick();
            assertTrue(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    /** The platform always sends the admin-extras key, with a null value when the QR has none (f7488a5). */
    @Test
    public void nullAdminExtrasEnterLocalComplianceAndReturnOk() {
        Intent request = request().putExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, (PersistableBundle) null);
        assertTrue(request.hasExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE));
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertNotNull("the local pass must start", PolicyPass.completion);
            assertEquals(ManagementMode.LOCAL_PIN, ManagementModeStore.read(activity));
            PolicyPass.completion.accept(new ProvisioningResult(true, List.of()));
            shadowOf(Looper.getMainLooper()).idle();

            assertTrue(activity.isFinishing());
            assertEquals(RESULT_OK, shadowOf(activity).getResultCode());
        }
    }

    /** The code that names the package still winning link resolution reaches the screen whole. */
    @Test
    public void linkFailureShowsTheWinningPackage() {
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            PolicyPass.completion.accept(new ProvisioningResult(false, List.of(
                    "link-filter-target-unverified:http:com.mi.globalbrowser",
                    "link-filter-target-unverified:https:none",
                    "link-filter-target-unverified:https:bad value!")));
            shadowOf(Looper.getMainLooper()).idle();

            assertEquals(String.join("\n",
                    "link-filter-target-unverified:http:com.mi.globalbrowser",
                    "link-filter-target-unverified:https:none",
                    "link-filter-target-unverified:https"),
                    text(activity, R.id.provisioning_failure_steps));
            assertFalse(activity.isFinishing());
        }
    }

    /** A refused remote configuration is shown with its code, never a silent cancel. */
    @Test
    public void refusedRemoteConfigurationShowsItsCodeBeforeCancelling() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.remote.unknown", "anything");
        Intent request = request().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request).setup()) {
            var activity = controller.get();
            assertNull(PolicyPass.completion);
            assertEquals("remote-enrolment-config-refused", text(activity, R.id.provisioning_failure_steps));
            assertTrue(text(activity, R.id.provisioning_failure_reference).matches("MQ-[0-9A-F]{8}"));
            assertEquals(View.LAYOUT_DIRECTION_RTL,
                    activity.findViewById(R.id.provisioning_failure_root).getLayoutDirection());
            assertFalse(activity.isFinishing());
            activity.findViewById(R.id.provisioning_failure_finish).performClick();
            assertTrue(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    /** A device already committed to remote management cannot take the local baseline; the code says so. */
    @Test
    public void refusedLocalModeShowsItsCode() {
        Context context = RuntimeEnvironment.getApplication();
        assertTrue(context.createDeviceProtectedStorageContext()
                .getSharedPreferences("remote_intent", Context.MODE_PRIVATE)
                .edit().putBoolean("remoteIntent", true).commit());
        assertFalse(ManagementModeStore.read(context).usesLocalPolicy());
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            assertNull(PolicyPass.completion);
            assertEquals("local-mode-refused", text(activity, R.id.provisioning_failure_steps));
            assertFalse(activity.isFinishing());
            activity.findViewById(R.id.provisioning_failure_finish).performClick();
            assertTrue(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    /** Android allows package names far longer than 128 characters; the code keeps them whole. */
    @Test
    public void longWinningPackageNameIsNotTruncated() {
        String longPackage = "com." + "a".repeat(215);
        assertEquals(219, longPackage.length());
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            PolicyPass.completion.accept(new ProvisioningResult(false, List.of(
                    "link-filter-target-unverified:https:" + longPackage,
                    "link-handler-visible:" + longPackage,
                    "link-handler-kept-browser:" + longPackage)));
            shadowOf(Looper.getMainLooper()).idle();
            assertEquals(String.join("\n",
                    "link-filter-target-unverified:https:" + longPackage,
                    "link-handler-visible:" + longPackage,
                    "link-handler-kept-browser:" + longPackage),
                    text(activity, R.id.provisioning_failure_steps));
        }
    }

    /** Without device ownership the wizard is cancelled only after the code is on screen. */
    @Test
    public void missingDeviceOwnershipShowsItsCode() {
        Context context = RuntimeEnvironment.getApplication();
        assertTrue(shadowOf(context.getSystemService(DevicePolicyManager.class))
                .setDeviceOwner(new android.content.ComponentName("org.example.other", "org.example.other.Admin")));
        assertFalse(context.getSystemService(DevicePolicyManager.class).isDeviceOwnerApp(context.getPackageName()));
        try (var controller = Robolectric.buildActivity(PolicyComplianceActivity.class, request()).setup()) {
            var activity = controller.get();
            assertNull(PolicyPass.completion);
            assertEquals("device-owner-required", text(activity, R.id.provisioning_failure_steps));
            assertFalse(activity.isFinishing());
            assertEquals(RESULT_CANCELED, shadowOf(activity).getResultCode());
        }
    }

    private static Intent request() {
        return new Intent(RuntimeEnvironment.getApplication(), PolicyComplianceActivity.class)
                .setAction(ACTION_ADMIN_POLICY_COMPLIANCE);
    }

    private static String text(PolicyComplianceActivity activity, int id) {
        TextView view = activity.findViewById(id);
        return view.getText().toString();
    }

    public static class FailingProvisioningPreferences extends Application {
        boolean failProvisioningPreferences;

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            if (failProvisioningPreferences && "provisioning".equals(name)) {
                throw new SecurityException("Provisioning preferences unavailable");
            }
            return super.getSharedPreferences(name, mode);
        }
    }

    @Implements(PolicyReconciliationCoordinator.class)
    public static class PolicyPass {
        static Consumer<ProvisioningResult> completion;
        static boolean failToStart;
        static int starts;

        @Implementation
        protected static void reconcileForProvisioningWithDiagnostics(
                Context context, Consumer<ProvisioningResult> callback
        ) {
            starts++;
            if (failToStart) {
                throw new IllegalStateException("Policy queue unavailable");
            }
            completion = callback;
        }
    }
}
