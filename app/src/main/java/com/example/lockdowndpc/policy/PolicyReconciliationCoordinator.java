package com.example.lockdowndpc.policy;

import android.content.Context;
import android.util.Log;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/** Serializes background reconciliation requests from DPC lifecycle events. */
public final class PolicyReconciliationCoordinator {
    private static final String TAG = "PolicyReconciliation";
    static final String THREAD_NAME = "lockdown-policy-reconciliation";
    /** Reason recorded for the pass the setup wizard requests during provisioning. */
    public static final String PROVISIONING_COMPLIANCE_REASON = "provisioning-compliance";
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor(
            new ReconciliationThreadFactory()
    );

    private PolicyReconciliationCoordinator() {}

    /**
     * Runs policy work on the one thread that is allowed to drive
     * {@code DevicePolicyManager}.
     *
     * <p>Exposed so maintenance-mode passes queue behind reconciliation instead
     * of racing it. Two threads writing the same user restrictions is how a
     * device ends up in a state neither of them believes it is in: a restore that
     * interleaves with a reconciliation pass could read back the other's write
     * and report a verified result for a policy it did not apply.
     */
    public static void runOnPolicyThread(Runnable work) {
        EXECUTOR.execute(work);
    }

    /**
     * Runs result-bearing device-policy work on the one policy thread and waits
     * for its verified result.
     *
     * <p>Console actions need a result to render, but using an arbitrary IO
     * dispatcher lets them interleave with maintenance expiry and lifecycle
     * reconciliation. That can make a restore verify and clear its debt just
     * before the console re-applies a stale relaxation. This method preserves
     * the synchronous result contract while putting every writer in the same
     * FIFO queue. Re-entrant calls from the policy thread run directly to avoid
     * self-deadlock.
     */
    /** Whether the caller is the single thread that serializes policy work. */
    public static boolean isPolicyThread() {
        return Thread.currentThread() == ReconciliationThreadFactory.policyThread;
    }

    public static <T> T callOnPolicyThread(Supplier<T> work) {
        return callOnPolicyThread(work, 0L);
    }

    /** Thrown by a bounded {@link #callOnPolicyThread(Supplier, long)} whose work did not finish in time. */
    public static final class PolicyThreadTimeoutException extends RuntimeException {
        PolicyThreadTimeoutException() {
            super("Policy thread did not finish in time");
        }
    }

    /**
     * Like {@link #callOnPolicyThread(Supplier)}, but waits at most {@code timeoutMillis}
     * (0 waits forever). On timeout, work that has not started is cancelled and never runs;
     * work already running finishes on the policy thread, and its result is dropped.
     */
    public static <T> T callOnPolicyThread(Supplier<T> work, long timeoutMillis) {
        if (Thread.currentThread() == ReconciliationThreadFactory.policyThread) {
            return work.get();
        }
        FutureTask<T> task = new FutureTask<>(work::get);
        EXECUTOR.execute(task);
        try {
            if (timeoutMillis <= 0L) {
                return task.get();
            }
            try {
                return task.get(timeoutMillis, TimeUnit.MILLISECONDS);
            } catch (TimeoutException timeout) {
                task.cancel(false);
                throw new PolicyThreadTimeoutException();
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for policy work", exception);
        } catch (ExecutionException exception) {
            Throwable cause = exception.getCause();
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Policy work failed", cause);
        }
    }

    /**
     * Re-applies the complete policy when protection has been requested.
     *
     * <p>A complete inventory pass is intentional: package broadcasts can be
     * coalesced or missed while the process is under memory pressure. Scanning
     * current state makes every callback idempotent and repairs earlier gaps.
     */
    public static void reconcileAsync(
            Context context,
            String reason,
            Runnable completion
    ) {
        reconcileAsyncVerified(context, reason, verified -> {
            if (completion != null) {
                completion.run();
            }
        });
    }

    /** Reconciles and reports whether the complete policy pass was verified. */
    public static void reconcileAsyncVerified(
            Context context,
            String reason,
            Consumer<Boolean> completion
    ) {
        reconcileAsyncVerified(context, reason, completion, null);
    }

    static void reconcileAsyncVerified(
            Context context, String reason, Consumer<Boolean> completion, Runnable onCrash
    ) {
        Context appContext = context.getApplicationContext();
        submit(() -> runGuardedVerified(
                () -> true,
                () -> {
                    if (!ManagementModeStore.read(appContext).usesLocalPolicy()) {
                        return RemotePolicyApplier.reconcile(appContext, reason);
                    }
                    if (!AllowedAppsStore.isProtectionEnabled(appContext)) {
                        if (HomeFilterController.needsReconciliation(appContext)) {
                            LockdownPolicyController.pause(appContext);
                        }
                        if (KioskController.RECONCILE_REASON.equals(reason)) {
                            // Kiosk is enforced while filtering is paused, so its
                            // change is verified on its own evidence.
                            return pausedKioskChangeVerified(
                                    () -> !KioskConfigStore.requiresContainment(appContext)
                                            && KioskConfigStore.wasEscapeSurfaceHidingApplied(appContext),
                                    () -> LockdownPolicyController.pause(appContext).applied(),
                                    errors -> KioskController.verifyWhilePaused(appContext, errors));
                        }
                        Log.i(TAG, "Skipping reconciliation while protection is paused: " + reason);
                        return false;
                    }
                    // A pass that held hides back is not verified: the same answer
                    // recordResult stores (DEFERRED), from the same pass result.
                    return applyAndRecord(appContext, reason).verified();
                },
                exception -> {
                    if (onCrash != null) {
                        onCrash.run();
                    }
                    recordCrash(appContext, reason, exception);
                },
                completion
        ));
    }

    /**
     * The verdict on a kiosk change while managed filtering is paused.
     *
     * <p>A kiosk that has just stopped containing the device may have left its
     * escape surfaces hidden from an earlier protected pass; the pause pass is
     * what shows them again, and the change is verified only when it did. The
     * kiosk device state itself is always read back against the stored profile.
     */
    static boolean pausedKioskChangeVerified(
            BooleanSupplier escapeSurfacesNeedRelease,
            BooleanSupplier releaseEscapeSurfaces,
            Predicate<List<String>> kioskReadback
    ) {
        boolean released = !escapeSurfacesNeedRelease.getAsBoolean() || releaseEscapeSurfaces.getAsBoolean();
        boolean matched = kioskReadback.test(new ArrayList<>());
        return released && matched;
    }

    /**
     * Applies the baseline for {@code ADMIN_POLICY_COMPLIANCE} and reports
     * whether the complete pass was verified.
     *
     * <p>Unlike {@link #reconcileAsyncVerified}, this pass is not skipped while
     * protection is off. A freshly provisioned device has never stored a
     * protection state, so the coordinator's gate would skip the only pass that
     * protects it before the wizard hands the device to its user.
     * {@link LockdownPolicyController#apply} records protection as enabled when
     * it starts, exactly as an administrator-initiated apply does. Recording,
     * crash handling and the policy thread are shared with every other pass.
     */
    public static void reconcileForProvisioning(Context context, Consumer<Boolean> completion) {
        reconcileForProvisioningWithDiagnostics(context, result -> completion.accept(result.verified()));
    }

    /** Reports the verification and diagnostics from the same pass to the setup activity. */
    public static void reconcileForProvisioningWithDiagnostics(
            Context context, Consumer<ProvisioningResult> completion
    ) {
        Context appContext = context.getApplicationContext();
        submit(provisioningPass(
                () -> {
                    LockdownPolicyController.PolicyResult result =
                            applyAndRecord(appContext, PROVISIONING_COMPLIANCE_REASON);
                    if (result.applied()) {
                        return new ProvisioningResult(true, List.of());
                    }
                    String webViewMissing = appContext.getString(R.string.policy_reason_webview_missing);
                    return new ProvisioningResult(false, result.errors().stream()
                            .map(error -> error.equals(webViewMissing)
                                    ? "webview-provider-missing" : error)
                            .collect(Collectors.toList()));
                },
                exception -> recordCrash(appContext, PROVISIONING_COMPLIANCE_REASON, exception),
                completion));
    }

    /** The outcome and errors captured from this pass before the policy thread moves on. */
    public record ProvisioningResult(boolean verified, List<String> errors) {
        // Explicit canonical constructor: Android lint's VersionChecks crashes on a
        // compact record constructor (it has no parameter list in PSI).
        public ProvisioningResult(boolean verified, List<String> errors) {
            if (verified && !errors.isEmpty()) {
                throw new IllegalArgumentException("Verified provisioning must be error-free");
            }
            this.verified = verified;
            this.errors = !verified && errors.isEmpty() ? List.of("policy-pass-unverified")
                    : List.copyOf(errors);
        }

        public static ProvisioningResult crashed(RuntimeException exception) {
            return new ProvisioningResult(false,
                    List.of("policy-pass-crashed:" + exception.getClass().getSimpleName()));
        }
    }

    /** Runs without the normal protection gate and reports even if recording a crash throws. */
    static Runnable provisioningPass(
            Supplier<ProvisioningResult> work,
            Consumer<RuntimeException> crashHandler,
            Consumer<ProvisioningResult> completion
    ) {
        return () -> {
            ProvisioningResult result = new ProvisioningResult(false, List.of());
            try {
                result = work.get();
            } catch (RuntimeException exception) {
                result = ProvisioningResult.crashed(exception);
                try {
                    crashHandler.accept(exception);
                } catch (RuntimeException recordingFailure) {
                    result = new ProvisioningResult(false, List.of(result.errors().get(0),
                            "policy-crash-record-unverified:"
                                    + recordingFailure.getClass().getSimpleName()));
                }
            } finally {
                completion.accept(result);
            }
        };
    }

    private static LockdownPolicyController.PolicyResult applyAndRecord(
            Context appContext, String reason
    ) {
        LockdownPolicyController.PolicyResult result = ManagementModeStore.read(appContext).usesLocalPolicy()
                ? LockdownPolicyController.apply(appContext)
                : RemotePolicyApplier.apply(appContext);
        recordResult(appContext, reason, result);
        return result;
    }

    static boolean recordResult(
            Context appContext, String reason, LockdownPolicyController.PolicyResult result
    ) {
        // Recorded, not just logged: an unattended pass is the only
        // evidence a device has that it is still enforcing what it
        // was told to, and the health report reads it back.
        //
        // A pass that read back clean while holding hides back for setup is
        // recorded as DEFERRED, never VERIFIED: what it deferred is not in force.
        // The deferral is read from the pass result itself, not from a separate
        // preference, so the stored outcome and the returned verification agree.
        // Provisioning success (result.applied()) is unchanged.
        boolean deferred = result.applied() && result.hidesDeferred();
        ReconciliationRecord.Outcome outcome = !result.applied()
                ? ReconciliationRecord.Outcome.FAILED
                : deferred ? ReconciliationRecord.Outcome.DEFERRED : ReconciliationRecord.Outcome.VERIFIED;
        ReconciliationRecord.record(
                appContext,
                outcome,
                reason,
                !result.applied() ? summarize(result)
                        : deferred ? SetupPolicyStore.HIDES_DEFERRED_FLAG : "");
        if (deferred) {
            Log.i(TAG, "Reconciliation applied with hides deferred for setup: " + reason);
        } else if (result.applied()) {
            Log.i(TAG, "Reconciliation verified: " + reason);
        } else {
            Log.e(TAG, "Reconciliation failed: " + reason);
        }
        return result.verified();
    }

    /** Records a pass that threw instead of returning a result. */
    private static void recordCrash(Context appContext, String reason, RuntimeException exception) {
        String message = "Reconciliation crashed (" + reason + "): "
                + exception.getClass().getSimpleName();
        ReconciliationRecord.record(
                appContext,
                ReconciliationRecord.Outcome.CRASHED,
                reason,
                exception.getClass().getSimpleName());
        if (ManagementModeStore.read(appContext).usesLocalPolicy()) {
            AllowedAppsStore.markApplyFailed(appContext, message);
        }
        AuditLog.append(appContext, AuditEvent.RECONCILIATION_CRASHED, message);
        Log.e(TAG, message, exception);
    }

    /** Records an asynchronous Android failure only for active local protection. */
    public static void recordPlatformFailure(Context context, String error) {
        if (ManagementModeStore.read(context).usesLocalPolicy()
                && AllowedAppsStore.isProtectionEnabled(context)) {
            AllowedAppsStore.markApplyFailed(context, error);
            AuditLog.append(context, AuditEvent.POLICY_RESULT_FAILED, error);
        }
    }

    /** The failure summary, as machine tokens rather than prose. */
    private static String summarize(LockdownPolicyController.PolicyResult result) {
        return String.join(",", result.errors());
    }

    /**
     * Restores managed packages after a lifecycle event while protection is paused.
     *
     * <p>Like {@link #reconcileAsync}, this runs on the shared policy executor.
     * {@link LockdownPolicyController#pause} enumerates every installed package
     * and performs many {@code DevicePolicyManager} calls, which must never
     * happen on the broadcast thread.
     */
    public static void pauseAsync(
            Context context,
            String reason,
            Runnable completion
    ) {
        pauseAsync(context, reason, completion, null);
    }

    static void pauseAsync(Context context, String reason, Runnable completion, Runnable onCrash) {
        Context appContext = context.getApplicationContext();
        submit(() -> runGuarded(
                () -> {
                    if (!ManagementModeStore.read(appContext).usesLocalPolicy()) {
                        RemotePolicyApplier.reconcile(appContext, reason);
                        return false;
                    }
                    if (AllowedAppsStore.isProtectionEnabled(appContext)) {
                        Log.i(TAG, "Skipping pause reconciliation while protection is active: "
                                + reason);
                        return false;
                    }
                    return true;
                },
                () -> {
                    LockdownPolicyController.PolicyResult result =
                            LockdownPolicyController.pause(appContext);
                    if (result.applied()) {
                        Log.i(TAG, "Pause reconciliation verified: " + reason);
                    } else {
                        Log.e(TAG, "Pause reconciliation failed: " + reason);
                    }
                },
                exception -> {
                    if (onCrash != null) {
                        onCrash.run();
                    }
                    String message = "Pause reconciliation crashed (" + reason + "): "
                            + exception.getClass().getSimpleName();
                    if (ManagementModeStore.read(appContext).usesLocalPolicy()) {
                        AllowedAppsStore.markPauseFailed(appContext, message);
                    }
                    AuditLog.append(appContext, AuditEvent.PAUSE_RECONCILIATION_CRASHED, message);
                    Log.e(TAG, message, exception);
                },
                completion
        ));
    }

    /**
     * Re-asserts an already-active kiosk after a reboot or an app update.
     *
     * <p>Runs on the same single policy thread as every other reconciliation, so
     * a broadcast receiver never performs lock-task, HOME-preference or package
     * work inline. {@code KioskController.restoreAfterBootOnce} is
     * one-directional and unauthenticated by design: it can only re-assert a
     * state that was persisted as {@code ACTIVE}, so this can never turn kiosk
     * on, off, or into a different profile — a reboot is neither a way in nor a
     * way out.
     *
     * <p>Queued <em>before</em> the ordinary apply/pause pass so lock task and
     * the kiosk HOME preference are back in place before the package sweep runs.
     * The full policy pass {@code restoreAfterBootOnce} queues for itself lands
     * after both, which is harmless because every pass is idempotent.
     */
    public static void restoreKioskAsync(Context context, String reason) {
        Context appContext = context.getApplicationContext();
        submit(() -> runGuarded(
                () -> KioskConfigStore.readState(appContext) == KioskState.ACTIVE,
                () -> {
                    KioskController.Result result =
                            KioskController.restoreAfterBootOnce(appContext);
                    if (result.allowed()) {
                        Log.i(TAG, "Kiosk restored (" + reason + "): " + result.reason());
                    } else {
                        Log.e(TAG, "Kiosk restore refused (" + reason + "): " + result.reason());
                    }
                },
                exception -> {
                    String message = "Kiosk restore crashed (" + reason + "): "
                            + exception.getClass().getSimpleName();
                    AuditLog.append(appContext, AuditEvent.KIOSK_RESTORE_CRASHED, message);
                    Log.e(TAG, message, exception);
                },
                null
        ));
    }

    /** Queues work on the single policy thread, preserving submission order. */
    static void submit(Runnable task) {
        EXECUTOR.execute(task);
    }

    /**
     * Runs reconciliation work with the guarantees every caller depends on: the
     * work is skipped when the current protection state no longer matches, a
     * crash is recorded instead of killing the queue silently, and
     * {@code completion} always runs so a broadcast's {@code PendingResult} is
     * finished exactly once.
     */
    static void runGuarded(
            BooleanSupplier shouldRun,
            Runnable work,
            Consumer<RuntimeException> crashHandler,
            Runnable completion
    ) {
        try {
            if (shouldRun.getAsBoolean()) {
                work.run();
            }
        } catch (RuntimeException exception) {
            crashHandler.accept(exception);
        } finally {
            if (completion != null) {
                completion.run();
            }
        }
    }

    /** Result-bearing counterpart for callers that distinguish completion from success. */
    static void runGuardedVerified(
            BooleanSupplier shouldRun,
            Supplier<Boolean> work,
            Consumer<RuntimeException> crashHandler,
            Consumer<Boolean> completion
    ) {
        boolean verified = false;
        try {
            verified = shouldRun.getAsBoolean() && Boolean.TRUE.equals(work.get());
        } catch (RuntimeException exception) {
            crashHandler.accept(exception);
        } finally {
            if (completion != null) {
                completion.accept(verified);
            }
        }
    }

    private static final class ReconciliationThreadFactory implements ThreadFactory {
        private static volatile Thread policyThread;

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, THREAD_NAME);
            thread.setDaemon(false);
            policyThread = thread;
            return thread;
        }
    }
}
