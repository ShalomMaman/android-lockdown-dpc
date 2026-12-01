package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.content.Context;

import java.util.function.Supplier;

import com.example.lockdowndpc.security.AdminPinStore;
import com.example.lockdowndpc.security.AdminSession;

/** An administrator capability, checked again when the policy write executes. */
public sealed interface AdminAuthority permits AdminAuthority.LocalSession, AdminAuthority.PolicyPass,
        AdminAuthority.CommittedPolicy, AdminAuthority.ShellPin {
    static AdminAuthority localSession(Context context) {
        if (ManagementModeStore.read(context) != ManagementMode.LOCAL_PIN) {
            return null;
        }
        long session = AdminSession.activeGeneration();
        return session == 0 ? null : new LocalSession(session);
    }

    static boolean permitsLocal(Context context, AdminAuthority authority) {
        return authority instanceof LocalSession local
                && ManagementModeStore.read(context) == ManagementMode.LOCAL_PIN
                && AdminSession.activeGeneration() == local.generation;
    }

    /**
     * Whether {@code authority} may change the kiosk: an open console session, or
     * a shell command that proved the administrator PIN in this call.
     */
    static boolean permitsKiosk(Context context, AdminAuthority authority) {
        return permitsLocalOrShell(context, authority);
    }

    /**
     * The settings a {@link LocalPolicyDocument} carries (every console setting
     * but the PIN and the recovery code) may be changed by an open console session
     * or by a PIN-proven shell call.
     */
    static boolean permitsLocalOrShell(Context context, AdminAuthority authority) {
        return permitsLocal(context, authority) || ShellPin.permits(context, authority);
    }

    /**
     * One ADB shell command that has just proved the administrator PIN.
     *
     * <p>Issued only from a PIN verification that matched without a recovery
     * grant, and only in local PIN management. It opens no console session and
     * permits only the writes a {@link LocalPolicyDocument} carries (see
     * {@link #permitsLocalOrShell}), on the issuing thread, or on the policy thread
     * while it runs work handed to it by {@link #onPolicyThread}, until it is
     * closed. The shell provider closes it before its call returns.
     */
    final class ShellPin implements AdminAuthority, AutoCloseable {
        private final Context context;
        private final Thread thread = Thread.currentThread();
        private volatile boolean active = true;
        /** The policy thread while it runs work this call handed it, else null. */
        private volatile Thread delegate;

        private ShellPin(Context context) {
            this.context = context;
        }

        /** Returns null unless {@code verification} is a plain PIN match. */
        public static ShellPin fromVerifiedPin(Context context, AdminPinStore.Verification verification) {
            if (context == null || verification == null
                    || verification.status() != AdminPinStore.Status.SUCCESS
                    || verification.recoveryGrant() != null
                    || ManagementModeStore.read(context) != ManagementMode.LOCAL_PIN) {
                return null;
            }
            return new ShellPin(appContext(context));
        }

        static boolean permits(Context context, AdminAuthority authority) {
            return authority instanceof ShellPin shell && shell.active
                    && (shell.thread == Thread.currentThread() || shell.delegate == Thread.currentThread())
                    && shell.context == appContext(context)
                    && ManagementModeStore.read(context) == ManagementMode.LOCAL_PIN;
        }

        private static Context appContext(Context context) {
            Context app = context.getApplicationContext();
            return app == null ? context : app;
        }

        /**
         * Runs {@code work} on the serialized policy thread with this authority, for
         * the controllers that write there (home filter, schedule, exemptions). The
         * issuing thread blocks until it returns, so the authority is still used by
         * one thread at a time, and the policy thread loses it when the work ends.
         */
        public <T> T onPolicyThread(Supplier<T> work) {
            if (!active || thread != Thread.currentThread()) {
                throw new SecurityException("A shell authority runs work only from its own call");
            }
            return PolicyReconciliationCoordinator.callOnPolicyThread(() -> {
                Thread previous = delegate;
                delegate = Thread.currentThread();
                try {
                    return work.get();
                } finally {
                    delegate = previous;
                }
            });
        }

        @Override public void close() {
            active = false;
            delegate = null;
        }
    }

    // Baseline, committed-policy and recovery authorities need their respective
    // enrollment or journal proofs before they can be issued.
    final class LocalSession implements AdminAuthority {
        private final long generation;

        private LocalSession(long generation) {
            this.generation = generation;
        }
    }

    /**
     * Issued on the policy thread for the duration of a journal projection or pass.
     *
     * <p>The generation is never supplied by the caller. It is read from the
     * journal that the runtime registered, and the authority stops permitting
     * as soon as that journal names another generation.
     */
    final class CommittedPolicy implements AdminAuthority, AutoCloseable {
        private static volatile Supplier<String> journalGeneration = () -> null;

        private final Context context;
        private final Thread thread = Thread.currentThread();
        private final String generation;
        private boolean active = true;

        private CommittedPolicy(Context context, String generation) {
            this.context = context;
            this.generation = generation;
        }

        /** Registered by the owner of the journal: the hash of its current target generation, or null. */
        static void bindJournal(Supplier<String> currentGeneration) {
            journalGeneration = currentGeneration == null ? () -> null : currentGeneration;
        }

        static CommittedPolicy forProjection(Context context) {
            return new CommittedPolicy(context, currentGeneration());
        }

        static boolean permits(Context context, AdminAuthority authority) {
            return authority instanceof CommittedPolicy policy && policy.active
                    && policy.generation != null
                    && policy.context == context && policy.thread == Thread.currentThread()
                    && PolicyReconciliationCoordinator.isPolicyThread()
                    && RemoteEnrolmentGate.permits()
                    && policy.generation.equals(currentGeneration())
                    && ManagementModeStore.hasCommittedRemoteIntent(context)
                    && !ManagementModeStore.read(context).usesLocalPolicy();
        }

        private static String currentGeneration() {
            try {
                return journalGeneration.get();
            } catch (RuntimeException unreadable) {
                return null;
            }
        }

        /** The generation hash this authority was issued for, or null when the journal holds none. */
        String generation() {
            return generation;
        }

        @Override public void close() {
            active = false;
        }
    }

    /** Grants only enforcement bookkeeping to a Device Owner policy pass. */
    final class PolicyPass implements AdminAuthority {
        private final Context context;

        private PolicyPass(Context context) {
            this.context = context;
        }

        static PolicyPass forDeviceOwner(Context context) {
            DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
            return dpm != null && dpm.isDeviceOwnerApp(context.getPackageName())
                    ? new PolicyPass(context) : null;
        }

        static boolean permits(Context context, AdminAuthority authority) {
            return authority instanceof PolicyPass pass && pass.context == context;
        }
    }
}
