package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.app.admin.FactoryResetProtectionPolicy;
import android.content.ComponentName;
import android.os.Build;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;

/**
 * Factory reset protection (FRP) bound to the owner's accounts.
 *
 * <p>{@code DISALLOW_FACTORY_RESET} closes the reset in Settings. A reset from
 * recovery mode cannot be blocked by a device owner. FRP is what makes that reset
 * useless: after it, setup asks for one of the accounts named here, so a student
 * who wipes a tablet from recovery gets a device that will not finish setup.
 * Without an explicit list, FRP falls back to whatever Google account was on the
 * device. A kiosk tablet has none, because {@code DISALLOW_MODIFY_ACCOUNTS} blocks
 * adding one, so the fallback protects nothing.
 *
 * <p>The accounts are Google account IDs (the numeric {@code people/<id>} of the
 * People API), not e-mail addresses or credentials. They are not secret, and
 * nothing here signs in to anything.
 *
 * <p>The API is {@link DevicePolicyManager#setFactoryResetProtectionPolicy}, Android
 * 11 (API 30) and later. Older releases report {@link Outcome#UNSUPPORTED}. This
 * class is the pure decision plus a thin {@link Gateway}, so a JVM test drives
 * every branch without a device.
 */
public final class FactoryResetProtection {
    /** Android 11, where the device owner FRP policy API starts. */
    public static final int MIN_SDK = Build.VERSION_CODES.R;
    /** A generous bound. Real deployments name one owner and maybe one deputy. */
    public static final int MAX_ACCOUNTS = 10;

    private FactoryResetProtection() {}

    public enum Outcome {
        /** No accounts configured and nothing of ours on the device. */
        NOT_CONFIGURED,
        /**
         * Accounts arrived (for example in the QR payload) but no administrator has
         * confirmed them yet. Nothing is written: a single mistyped digit would
         * otherwise lock the owner out after the next recovery reset.
         */
        AWAITING_CONFIRMATION,
        /** The configured accounts are on the device and were read back. */
        APPLIED,
        /** A previously applied policy was removed and the removal read back. */
        CLEARED,
        /** This release or this device has no device owner FRP policy. */
        UNSUPPORTED,
        /** A read or write threw, the read-back did not match, or the record could not be saved. */
        FAILED
    }

    /**
     * @param appliedOnDevice whether a policy of ours may be on the device. True after
     *                        any attempted write, because a write that threw may still
     *                        have landed. A later clear then still removes it.
     * @param onDevice        the accounts read back from the device, or {@code null}
     *                        when they could not be read
     */
    public record Result(Outcome outcome, String detail, boolean appliedOnDevice, List<String> onDevice) {
        public Result(Outcome outcome, String detail, boolean appliedOnDevice) {
            this(outcome, detail, appliedOnDevice, null);
        }

        /** Whether this result must keep the policy pass from reporting verified. */
        public boolean faultsProtection() {
            return outcome == Outcome.FAILED;
        }
    }

    /** What FRP looks like on the device. {@code null} means no policy is set. */
    public record Observed(boolean enabled, List<String> accounts) {}

    /** The platform seam. */
    public interface Gateway {
        /** Writes the policy, or clears it when {@code accounts} is {@code null}. */
        void write(List<String> accounts);

        /** Reads the policy back. {@code null} when none is set. */
        Observed read();
    }

    /**
     * Parses an owner-supplied list: account IDs separated by commas or whitespace.
     * The result is sorted and has no duplicates.
     *
     * @throws IllegalArgumentException for an ID that is not 1 to 32 digits, or for
     *                                  more than {@link #MAX_ACCOUNTS} IDs
     */
    public static List<String> parseAccounts(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        ArrayList<String> ids = new ArrayList<>();
        for (String part : raw.trim().split("[,\\s]+")) {
            if (!part.isEmpty()) {
                ids.add(part);
            }
        }
        return normalize(ids);
    }

    /** Validates, sorts and de-duplicates. */
    public static List<String> normalize(List<String> accounts) {
        if (accounts == null) {
            return List.of();
        }
        TreeSet<String> sorted = new TreeSet<>();
        for (String account : accounts) {
            String id = account == null ? "" : account.trim();
            if (!id.matches("[0-9]{1,32}")) {
                throw new IllegalArgumentException("A factory reset protection account must be a numeric Google account ID");
            }
            sorted.add(id);
        }
        if (sorted.size() > MAX_ACCOUNTS) {
            throw new IllegalArgumentException("At most " + MAX_ACCOUNTS + " factory reset protection accounts");
        }
        return Collections.unmodifiableList(new ArrayList<>(sorted));
    }

    /**
     * One reconciliation. It reads the device first and writes only when the device
     * differs, so a pass that finds the policy in place writes nothing.
     *
     * <ul>
     *   <li>Unconfirmed accounts are never written ({@link Outcome#AWAITING_CONFIRMATION}).</li>
     *   <li>An empty list on a device where this app never applied FRP is left alone,
     *   so an upgrade does not touch whatever FRP the device already has.</li>
     *   <li>Before any write, {@code recordAttempt} must durably record that a policy
     *   of ours may be on the device. If it cannot, nothing is written. After the
     *   write, the result reports {@code appliedOnDevice}, whatever happened, so a
     *   later clear always removes it.</li>
     * </ul>
     *
     * @param accounts          the configured, normalized accounts
     * @param confirmed         whether an administrator confirmed exactly these accounts
     * @param previouslyApplied whether a policy of ours may already be on the device
     * @param recordAttempt     durably records "applied" before a write; false aborts it
     */
    public static Result reconcile(int sdk, List<String> accounts, boolean confirmed, boolean previouslyApplied,
                                   Gateway gateway, BooleanSupplier recordAttempt) {
        List<String> wanted = accounts == null ? List.of() : accounts;
        if (!wanted.isEmpty() && !confirmed) {
            return new Result(Outcome.AWAITING_CONFIRMATION, String.join(",", wanted), previouslyApplied);
        }
        if (wanted.isEmpty() && !previouslyApplied) {
            return new Result(Outcome.NOT_CONFIGURED, "", false);
        }
        if (sdk < MIN_SDK) {
            return new Result(Outcome.UNSUPPORTED, "sdk-" + sdk, previouslyApplied);
        }
        Observed before;
        try {
            before = gateway.read();
        } catch (UnsupportedOperationException unsupported) {
            // The device has no persistent data block to hold FRP.
            return new Result(Outcome.UNSUPPORTED, "no-frp-support", previouslyApplied);
        } catch (RuntimeException failure) {
            return new Result(Outcome.FAILED, "read-" + name(failure), previouslyApplied);
        }
        if (wanted.isEmpty() ? before == null : matches(before, wanted)) {
            return wanted.isEmpty()
                    ? new Result(Outcome.CLEARED, "", false, List.of())
                    : new Result(Outcome.APPLIED, wanted.size() + "-accounts", true, accountsOf(before));
        }
        if (!recordAttempt.getAsBoolean()) {
            return new Result(Outcome.FAILED, "record-write-failed", previouslyApplied, accountsOf(before));
        }
        try {
            gateway.write(wanted.isEmpty() ? null : wanted);
        } catch (UnsupportedOperationException unsupported) {
            return new Result(Outcome.UNSUPPORTED, "no-frp-support", true);
        } catch (RuntimeException failure) {
            return new Result(Outcome.FAILED, name(failure), true);
        }
        Observed after;
        try {
            after = gateway.read();
        } catch (RuntimeException failure) {
            return new Result(Outcome.FAILED, "readback-" + name(failure), true);
        }
        if (wanted.isEmpty()) {
            return after == null
                    ? new Result(Outcome.CLEARED, "", false, List.of())
                    : new Result(Outcome.FAILED, "clear-readback-mismatch", true, accountsOf(after));
        }
        return matches(after, wanted)
                ? new Result(Outcome.APPLIED, wanted.size() + "-accounts", true, accountsOf(after))
                : new Result(Outcome.FAILED, "readback-mismatch", true, accountsOf(after));
    }

    private static boolean matches(Observed observed, List<String> wanted) {
        return observed != null && observed.enabled()
                && new TreeSet<>(observed.accounts()).equals(new TreeSet<>(wanted));
    }

    /** The accounts that actually protect the device: none when FRP is off or unset. */
    private static List<String> accountsOf(Observed observed) {
        if (observed == null || !observed.enabled()) {
            return List.of();
        }
        return Collections.unmodifiableList(new ArrayList<>(new TreeSet<>(observed.accounts())));
    }

    private static String name(RuntimeException failure) {
        return failure.getClass().getSimpleName().toLowerCase(Locale.ROOT);
    }

    /**
     * The real platform gateway. It can be constructed on any release. Each call
     * throws {@link UnsupportedOperationException} below Android 11, which
     * {@link #reconcile} reports as {@link Outcome#UNSUPPORTED}.
     */
    public static Gateway android(DevicePolicyManager dpm, ComponentName admin) {
        return new Gateway() {
            @Override
            public void write(List<String> accounts) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) throw new UnsupportedOperationException();
                FactoryResetProtectionPolicy policy = accounts == null ? null
                        : new FactoryResetProtectionPolicy.Builder()
                                .setFactoryResetProtectionAccounts(new ArrayList<>(accounts))
                                .setFactoryResetProtectionEnabled(true)
                                .build();
                dpm.setFactoryResetProtectionPolicy(admin, policy);
            }

            @Override
            public Observed read() {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) throw new UnsupportedOperationException();
                FactoryResetProtectionPolicy policy = dpm.getFactoryResetProtectionPolicy(admin);
                if (policy == null) {
                    return null;
                }
                return new Observed(policy.isFactoryResetProtectionEnabled(),
                        List.copyOf(policy.getFactoryResetProtectionAccounts()));
            }
        };
    }
}
