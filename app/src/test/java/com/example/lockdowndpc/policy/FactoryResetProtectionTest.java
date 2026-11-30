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
        RuntimeException writeFailure;
        /** The write lands, and then the call throws anyway. */
        boolean throwAfterLanding;
        RuntimeException readFailure;
        int readsBeforeFailure = Integer.MAX_VALUE;
        boolean dropAccounts;
        int reads;

        @Override public void write(List<String> accounts) {
            if (writeFailure != null && !throwAfterLanding) throw writeFailure;
            writes.add(accounts);
            stored = accounts == null ? null
                    : new FactoryResetProtection.Observed(true, dropAccounts ? List.of() : accounts);
            if (writeFailure != null) throw writeFailure;
        }

        @Override public FactoryResetProtection.Observed read() {
            if (readFailure != null && reads++ >= readsBeforeFailure) throw readFailure;
            return stored;
        }
    }

    private static FactoryResetProtection.Result run(List<String> accounts, boolean applied, FakeGateway gateway) {
        return FactoryResetProtection.reconcile(API_30, accounts, true, applied, gateway, () -> true);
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
    public void unconfirmedAccountsAreNeverWritten() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result = FactoryResetProtection.reconcile(
                API_30, List.of("111"), false, false, gateway, () -> true);
        assertEquals(FactoryResetProtection.Outcome.AWAITING_CONFIRMATION, result.outcome());
        assertEquals("111", result.detail());
        assertTrue(gateway.writes.isEmpty());
        assertFalse(result.faultsProtection());
    }

    @Test
    public void nothingConfiguredLeavesTheDeviceAlone() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result = run(List.of(), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.NOT_CONFIGURED, result.outcome());
        assertTrue(gateway.writes.isEmpty());
        assertEquals(0, gateway.reads);
    }

    @Test
    public void appliesAndReadsBackTheOwnerAccounts() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result = run(List.of("111", "222"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, result.outcome());
        assertTrue(result.appliedOnDevice());
        assertEquals(List.of("111", "222"), result.onDevice());
        assertEquals(List.of(List.of("111", "222")), gateway.writes);
    }

    @Test
    public void aMatchingDeviceIsNotWrittenAgain() {
        FakeGateway gateway = new FakeGateway();
        gateway.stored = new FactoryResetProtection.Observed(true, List.of("222", "111"));
        FactoryResetProtection.Result result = run(List.of("111", "222"), true, gateway);
        assertEquals(FactoryResetProtection.Outcome.APPLIED, result.outcome());
        assertTrue(gateway.writes.isEmpty());
    }

    @Test
    public void aDisabledPolicyWithTheRightAccountsIsRewritten() {
        FakeGateway gateway = new FakeGateway();
        gateway.stored = new FactoryResetProtection.Observed(false, List.of("111"));
        run(List.of("111"), true, gateway);
        assertEquals(1, gateway.writes.size());
    }

    @Test
    public void readBackMismatchFaultsAndCountsAsApplied() {
        FakeGateway gateway = new FakeGateway();
        gateway.dropAccounts = true;
        FactoryResetProtection.Result result = run(List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, result.outcome());
        assertEquals("readback-mismatch", result.detail());
        assertTrue(result.faultsProtection());
        assertTrue(result.appliedOnDevice());
    }

    /** Review finding: a write that lands and then a read that throws must still count as applied. */
    @Test
    public void writeSucceedsThenReadThrowsCountsAsApplied() {
        FakeGateway gateway = new FakeGateway();
        gateway.readFailure = new IllegalStateException();
        gateway.readsBeforeFailure = 1;
        FactoryResetProtection.Result result = run(List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, result.outcome());
        assertEquals("readback-illegalstateexception", result.detail());
        assertTrue(result.appliedOnDevice());
        assertNull(result.onDevice());
    }

    /** Review finding: a write that throws after landing, then a clear, must remove it. */
    @Test
    public void aClearAfterAFailedFirstApplyStillRemovesThePolicy() {
        FakeGateway gateway = new FakeGateway();
        gateway.writeFailure = new SecurityException();
        gateway.throwAfterLanding = true;
        FactoryResetProtection.Result first = run(List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, first.outcome());
        assertTrue(first.appliedOnDevice());

        gateway.writeFailure = null;
        FactoryResetProtection.Result cleared = run(List.of(), first.appliedOnDevice(), gateway);
        assertEquals(FactoryResetProtection.Outcome.CLEARED, cleared.outcome());
        assertNull(gateway.stored);
        assertNull(gateway.writes.get(gateway.writes.size() - 1));
    }

    @Test
    public void clearingADeviceThatHasNoPolicyWritesNothing() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result cleared = run(List.of(), true, gateway);
        assertEquals(FactoryResetProtection.Outcome.CLEARED, cleared.outcome());
        assertFalse(cleared.appliedOnDevice());
        assertTrue(gateway.writes.isEmpty());
    }

    @Test
    public void noWriteWithoutADurableAttemptRecord() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result result = FactoryResetProtection.reconcile(
                API_30, List.of("111"), true, false, gateway, () -> false);
        assertEquals("record-write-failed", result.detail());
        assertTrue(result.faultsProtection());
        assertFalse(result.appliedOnDevice());
        assertTrue(gateway.writes.isEmpty());
    }

    @Test
    public void olderAndroidAndMissingSupportAreReportedNotFatal() {
        FakeGateway gateway = new FakeGateway();
        FactoryResetProtection.Result old = FactoryResetProtection.reconcile(
                29, List.of("111"), true, false, gateway, () -> true);
        assertEquals(FactoryResetProtection.Outcome.UNSUPPORTED, old.outcome());
        assertFalse(old.faultsProtection());
        assertTrue(gateway.writes.isEmpty());

        gateway.readFailure = new UnsupportedOperationException();
        gateway.readsBeforeFailure = 0;
        FactoryResetProtection.Result noBlock = run(List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.UNSUPPORTED, noBlock.outcome());
        assertFalse(noBlock.faultsProtection());
    }

    @Test
    public void aRefusedWriteFaultsAndCountsAsApplied() {
        FakeGateway gateway = new FakeGateway();
        gateway.writeFailure = new SecurityException("not owner");
        FactoryResetProtection.Result result = run(List.of("111"), false, gateway);
        assertEquals(FactoryResetProtection.Outcome.FAILED, result.outcome());
        assertEquals("securityexception", result.detail());
        assertTrue(result.appliedOnDevice());
    }

    @Test
    public void aFailedFirstReadFaultsWithoutWriting() {
        FakeGateway gateway = new FakeGateway();
        gateway.readFailure = new IllegalStateException();
        gateway.readsBeforeFailure = 0;
        FactoryResetProtection.Result result = run(List.of("111"), false, gateway);
        assertEquals("read-illegalstateexception", result.detail());
        assertFalse(result.appliedOnDevice());
        assertTrue(gateway.writes.isEmpty());
    }
}
