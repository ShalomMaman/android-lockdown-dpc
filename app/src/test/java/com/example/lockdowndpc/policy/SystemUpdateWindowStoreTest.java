package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.admin.LockdownAdminReceiver;
import com.example.lockdowndpc.security.AdminSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SystemUpdateWindowStoreTest {
    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @After
    public void lock() {
        AdminSession.lock();
    }

    @Test
    public void nothingConfiguredMeansTheDefault() {
        assertEquals(SystemUpdateWindow.DEFAULT, SystemUpdateWindowStore.readWindow(context));
        assertEquals(SystemUpdateWindow.Outcome.NOT_APPLIED, SystemUpdateWindowStore.readLastOutcome(context));
    }

    @Test
    public void provisioningExtraSetsTheWindow() {
        SystemUpdateWindowStore.recordProvisioningValue(context, "01:30-03:30");
        assertEquals("01:30-03:30", SystemUpdateWindowStore.readWindow(context).text());
    }

    @Test
    public void invalidProvisioningExtraKeepsTheDefaultAndIsAudited() {
        SystemUpdateWindowStore.recordProvisioningValue(context, "tonight");
        assertEquals(SystemUpdateWindow.DEFAULT, SystemUpdateWindowStore.readWindow(context));
        assertTrue(AuditLog.formatted(context)
                .contains(context.getString(R.string.audit_update_window_provisioning_invalid)));
    }

    @Test
    public void aCorruptRecordReadsAsTheDefault() {
        assertTrue(context.getSharedPreferences("system_update_window", Context.MODE_PRIVATE)
                .edit().putString("window", "garbage").commit());
        assertEquals(SystemUpdateWindow.DEFAULT, SystemUpdateWindowStore.readWindow(context));
    }

    @Test
    public void onlyALiveLocalSessionMayChangeTheWindow() {
        SystemUpdateWindow.Window late = SystemUpdateWindow.parse("22:00-23:00");
        assertFalse(AuthorizedPolicyWriter.setSystemUpdateWindow(context, null, late));
        assertEquals(SystemUpdateWindow.DEFAULT, SystemUpdateWindowStore.readWindow(context));

        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertTrue(AuthorizedPolicyWriter.setSystemUpdateWindow(context, authority, late));
        assertEquals(late, SystemUpdateWindowStore.readWindow(context));
    }

    @Test
    public void passAppliesTheWindowOnTheDeviceOwnerApi() {
        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        ComponentName admin = LockdownAdminReceiver.componentName(context);
        SystemUpdateWindow.Result result = SystemUpdateWindowStore.reconcile(context, dpm, admin);
        assertEquals(SystemUpdateWindow.Outcome.APPLIED, result.outcome());
        assertEquals(120, dpm.getSystemUpdatePolicy().getInstallWindowStart());
        assertEquals(240, dpm.getSystemUpdatePolicy().getInstallWindowEnd());
        assertEquals(SystemUpdateWindow.Outcome.APPLIED, SystemUpdateWindowStore.readLastOutcome(context));
    }

    @Test
    public void aFailedPassIsRecordedAndAuditedInTheCurrentLanguage() {
        SystemUpdateWindowStore.reconcile(context, new SystemUpdateWindow.Gateway() {
            @Override public void write(SystemUpdateWindow.Window window) {
                throw new SecurityException();
            }

            @Override public SystemUpdateWindow.Observed read() {
                return null;
            }
        });
        assertEquals(SystemUpdateWindow.Outcome.FAILED, SystemUpdateWindowStore.readLastOutcome(context));
        assertTrue(AuditLog.formatted(context).contains("securityexception"));
    }
}
