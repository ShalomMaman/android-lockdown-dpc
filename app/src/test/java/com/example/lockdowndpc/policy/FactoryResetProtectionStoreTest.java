package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.res.Configuration;

import com.example.lockdowndpc.R;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** Every FRP path through the store: provisioning, a local writer, each pass outcome and the localized text. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class FactoryResetProtectionStoreTest {
    private Context context;

    private static final class Device implements FactoryResetProtection.Gateway {
        FactoryResetProtection.Observed stored;
        RuntimeException failure;
        final List<List<String>> writes = new ArrayList<>();

        @Override public void write(List<String> accounts) {
            if (failure != null) throw failure;
            writes.add(accounts);
            stored = accounts == null ? null : new FactoryResetProtection.Observed(true, accounts);
        }

        @Override public FactoryResetProtection.Observed read() {
            return stored;
        }
    }

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    private Context inLocale(String tag) {
        Configuration configuration = new Configuration(context.getResources().getConfiguration());
        configuration.setLocale(Locale.forLanguageTag(tag));
        return context.createConfigurationContext(configuration);
    }

    @Test
    public void provisioningExtraIsStoredSorted() {
        FactoryResetProtectionStore.recordProvisioningValue(context, "222,111");
        assertEquals(List.of("111", "222"), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void invalidProvisioningExtraIsIgnoredAndAudited() {
        FactoryResetProtectionStore.recordProvisioningValue(context, "owner@example.com");
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
        assertTrue(AuditLog.formatted(context).contains(context.getString(R.string.audit_frp_provisioning_invalid)));
    }

    @Test
    public void blankProvisioningExtraChangesNothing() {
        FactoryResetProtectionStore.recordProvisioningValue(context, "  ");
        FactoryResetProtectionStore.recordProvisioningValue(context, null);
        assertEquals(List.of(), FactoryResetProtectionStore.readAccounts(context));
    }

    @Test
    public void passAppliesRecordsAndThenClearsWhatItApplied() {
        Device device = new Device();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111")));
        FactoryResetProtection.Result applied = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, applied.outcome());
        assertTrue(FactoryResetProtectionStore.wasAppliedOnDevice(context));
        assertEquals(FactoryResetProtection.Outcome.APPLIED, FactoryResetProtectionStore.readLastOutcome(context));

        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of()));
        FactoryResetProtection.Result cleared = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals(FactoryResetProtection.Outcome.CLEARED, cleared.outcome());
        assertFalse(FactoryResetProtectionStore.wasAppliedOnDevice(context));
        assertNull(device.stored);
    }

    @Test
    public void nothingConfiguredNeverTouchesTheDevice() {
        Device device = new Device();
        FactoryResetProtectionStore.reconcile(context, 34, device);
        assertTrue(device.writes.isEmpty());
        assertEquals(FactoryResetProtection.Outcome.NOT_CONFIGURED, FactoryResetProtectionStore.readLastOutcome(context));
    }

    @Test
    public void aRefusedWriteIsRecordedAsFailedAndFaults() {
        Device device = new Device();
        device.failure = new SecurityException();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111")));
        FactoryResetProtection.Result result = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertTrue(result.faultsProtection());
        assertEquals(FactoryResetProtection.Outcome.FAILED, FactoryResetProtectionStore.readLastOutcome(context));
    }

    @Test
    public void unreadableStoredAccountsFailClosedWithoutClearing() {
        assertTrue(context.getSharedPreferences("factory_reset_protection", Context.MODE_PRIVATE)
                .edit().putString("accounts", "not-a-number").commit());
        Device device = new Device();
        FactoryResetProtection.Result result = FactoryResetProtectionStore.reconcile(context, 34, device);
        assertEquals("stored-accounts-unreadable", result.detail());
        assertTrue(result.faultsProtection());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void statusTextIsLocalizedInEnglishAndHebrew() {
        Device device = new Device();
        assertTrue(FactoryResetProtectionStore.setAccounts(context, List.of("111", "222")));
        FactoryResetProtectionStore.reconcile(context, 34, device);

        String english = FactoryResetProtectionStore.readStatusText(inLocale("en"));
        String hebrew = FactoryResetProtectionStore.readStatusText(inLocale("iw"));
        assertTrue(english, english.startsWith("On.") && english.contains("2"));
        assertTrue(hebrew, hebrew.startsWith("פעילה") && hebrew.contains("2"));
    }

    @Test
    public void failedDetailCodeIsIsolatedInsideHebrewText() {
        String hebrew = FactoryResetProtectionLabels.statusText(inLocale("iw"),
                FactoryResetProtection.Outcome.FAILED, 0, "readback-mismatch");
        assertTrue(hebrew, hebrew.contains("⁦readback-mismatch⁩"));
    }

    @Test
    public void everyOutcomeHasTextInBothLanguages() {
        for (FactoryResetProtection.Outcome outcome : FactoryResetProtection.Outcome.values()) {
            for (String tag : List.of("en", "iw")) {
                String text = FactoryResetProtectionLabels.statusText(inLocale(tag), outcome, 1, "x");
                assertFalse(outcome + " " + tag, text.isBlank());
            }
            assertFalse(FactoryResetProtectionLabels.statusText(inLocale("en"), outcome, 1, "x")
                    .equals(FactoryResetProtectionLabels.statusText(inLocale("iw"), outcome, 1, "x")));
        }
    }
}
