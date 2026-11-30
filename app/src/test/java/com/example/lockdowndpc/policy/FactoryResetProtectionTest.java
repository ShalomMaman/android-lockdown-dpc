package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

public class FactoryResetProtectionTest {
    private static final int API_30 = 30;

    /** Records writes and plays back what the device would report. */
    private static final class FakeGateway implements FactoryResetProtection.Gateway {
        final List<List<String>> writes = new ArrayList<>();
        FactoryResetProtection.Observed stored;
        RuntimeException failure;
        boolean dropAccounts;

        @Override public void write(List<String> accounts) {
            if (failure != null) throw failure;
            writes.add(accounts);
            stored = accounts == null ? null
                    : new FactoryResetProtection.Observed(true, dropAccounts ? List.of() : accounts);
        }

        @Override public FactoryResetProtection.Observed read() {
            return stored;
        }
    }

    @Test
    public void parsesSortsAndDeduplicatesAccountIds() {
        assertEquals(List.of("111", "222"), FactoryResetProtection.parseAccounts(" 222, 111\n222 "));
        assertEquals(List.of(), FactoryResetProtection.parseAccounts("  "));
        assertEquals(List.of(), FactoryResetProtection.parseAccounts(null));
    }

    @Test
    public void refusesAnythingButNumericAccountIds() {
        assertThrows(IllegalArgumentException.class, () -> FactoryResetProtection.parseAccounts("owner@example.com"));
        assertThrows(IllegalArgumentException.class, () -> FactoryResetProtection.parseAccounts("12a"));
        assertThrows(IllegalArgumentException.class,
                () -> FactoryResetProtection.parseAccounts("1".repeat(33)));
        StringBuilder eleven = new StringBuilder();
        for (int i = 1; i <= 11; i++) eleven.append(i).append(',');
        assertThrows(IllegalArgumentException.class, () -> FactoryResetProtection.parseAccounts(eleven.toString()));
    }

    @Test
    public void nothingConfiguredLeavesTheDeviceAlone() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result = FactoryResetProtection.reconcile(API_30, List.of(), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.NOT_CONFIGURED, result.outcome());
        assertTrue(gateway.writes.isEmpty());
        assertFalse(result.faultsProtection());
    }

    @Test
    public void appliesAndReadsBackTheOwnerAccounts() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result =
                FactoryResetProtection.reconcile(API_30, List.of("111", "222"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, result.outcome());
        assertTrue(result.appliedOnDevice());
        assertEquals(List.of(List.of("111", "222")), gateway.writes);
    }

    @Test
    public void readBackMismatchFaultsProtection() {
        FakeGateway gateway = new FakeGateway();
        gateway.dropAccounts = true;
        FactoryResetProtection.Result result = FactoryResetProtection.reconcile(API_30, List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, result.outcome());
        assertEquals("readback-mismatch", result.detail());
        assertTrue(result.faultsProtection());
    }

    @Test
    public void removingTheListClearsOnlyWhatThisAppApplied() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.reconcile(API_30, List.of("111"), false, gateway);
        FactoryResetProtection.Result cleared = FactoryResetProtection.reconcile(API_30, List.of(), true, gateway);
        assertEquals(FactoryResetProtection.Outcome.CLEARED, cleared.outcome());
        assertFalse(cleared.appliedOnDevice());
        assertNull(gateway.stored);
    }

    @Test
    public void olderAndroidAndMissingSupportAreReportedNotFatal() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result old = FactoryResetProtection.reconcile(29, List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.UNSUPPORTED, old.outcome());
        assertFalse(old.faultsProtection());
        assertTrue(gateway.writes.isEmpty());

        gateway.failure = new UnsupportedOperationException();
        FactoryResetProtection.Result noBlock = FactoryResetProtection.reconcile(API_30, List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.UNSUPPORTED, noBlock.outcome());
        assertFalse(noBlock.faultsProtection());
    }

    @Test
    public void aRefusedWriteFaultsProtection() {
        FakeGateway gateway = new FakeGateway();
        gateway.failure = new SecurityException("not owner");
        FactoryResetProtection.Result result = FactoryResetProtection.reconcile(API_30, List.of("111"), true, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, result.outcome());
        assertEquals("securityexception", result.detail());
        assertTrue(result.appliedOnDevice());
    }
}
