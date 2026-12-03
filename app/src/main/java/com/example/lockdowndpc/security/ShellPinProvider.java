package com.example.lockdowndpc.security;

import android.annotation.SuppressLint;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;

import com.example.lockdowndpc.R;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;

import java.io.FileNotFoundException;
import java.util.Set;

/**
 * Shell-only {@link ContentProvider} that allows setup automation over ADB to
 * set, verify, or replace the local administrator PIN without UI interaction.
 *
 * <p>Only callers running as {@link Process#SHELL_UID} (UID 2000) are accepted;
 * every other UID, including {@code root} (UID 0), is refused on entry.
 *
 * <p>The shell path is deliberately narrower than the on-device prompt:
 * <ul>
 *   <li>{@code verify} and {@code replace} draw on their own small attempt budget
 *   ({@link ShellPinGuard#SHELL_ATTEMPT_LIMIT}) in addition to the shared
 *   lockout. When it is spent, the shell answers {@code shell-locked} without
 *   comparing anything until the administrator unlocks on the device.</li>
 *   <li>A recovery code is generated and returned only when the caller asks
 *   for it with the {@code reveal-recovery} boolean extra, so routine calls
 *   never print a secret to the terminal or to automation logs.</li>
 *   <li>{@code disable} turns the bridge off after provisioning. {@code enable}
 *   turns it back on only while an administrator session is open on the
 *   device.</li>
 * </ul>
 */
public final class ShellPinProvider extends ContentProvider {
    static final int SHELL_UID = 2000;

    static final String METHOD_SET_INITIAL = "set-initial";
    static final String METHOD_VERIFY = "verify";
    static final String METHOD_REPLACE = "replace";
    static final String METHOD_DISABLE = "disable";
    static final String METHOD_ENABLE = "enable";

    static final String EXTRA_PIN = "pin";
    static final String EXTRA_CURRENT = "current";
    static final String EXTRA_REVEAL_RECOVERY = "reveal-recovery";

    static final String KEY_STATUS = "status";
    static final String KEY_RECOVERY = "recovery";
    static final String KEY_REMAINING_MILLIS = "remainingMillis";
    static final String KEY_CODE = "code";

    static final String STATUS_REFUSED_CALLER = "refused-caller";
    static final String STATUS_PIN_EXISTS = "pin-exists";
    static final String STATUS_INVALID_PIN = "invalid-pin";
    static final String STATUS_OK = "ok";
    static final String STATUS_REFUSED = "refused";
    static final String STATUS_MATCH = "match";
    static final String STATUS_MISMATCH = "mismatch";
    static final String STATUS_LOCKED = "locked";
    static final String STATUS_NOT_CONFIGURED = "not-configured";
    static final String STATUS_PIN_SAVED_RECOVERY_FAILED = "pin-saved-recovery-failed";
    static final String STATUS_ERROR = "error";
    static final String STATUS_SHELL_LOCKED = "shell-locked";
    static final String STATUS_DISABLED = "disabled";
    static final String STATUS_CONSOLE_SESSION_REQUIRED = "console-session-required";

    private static final Set<String> ALLOWED_SECURITY_ERROR_CODES = Set.of(
            "admin-pin-save-failed",
            "recovery-code-mode-refused",
            "recovery-pin-reset-pending",
            "recovery-code-save-failed",
            "recovery-code-create-failed"
    );

    private final ShellPinTransfer pinTransfer;

    public ShellPinProvider() {
        this(new ShellPinTransfer());
    }

    ShellPinProvider(ShellPinTransfer pinTransfer) {
        this.pinTransfer = pinTransfer;
    }

    /** Neither {@code verify} nor {@code replaceWithCurrent} may leave a recovery grant live. */
    interface PinStore {
        boolean hasPin();

        boolean setInitialPin(String pin);

        AdminPinStore.Verification verify(String pin);

        AdminPinStore.ReplaceResult replaceWithCurrent(String currentPin, String newPin);

        String rotateRecoveryCode();

        default void recordAudit(boolean replaced) {}

        /** Charges one shell PIN comparison against the shell-only budget. */
        default ShellPinGuard.Charge chargeShellAttempt() {
            return ShellPinGuard.Charge.CHARGED;
        }

        default void clearShellAttempts() {}

        /** Gives back a charge for an attempt that compared nothing. */
        default void refundShellAttempt() {}

        default boolean isBridgeDisabled() {
            return false;
        }

        /** Returns true only when the new state is stored. */
        default boolean setBridgeDisabled(boolean disabled) {
            return true;
        }

        /** Whether an administrator session is currently open on the device. */
        default boolean isConsoleSessionOpen() {
            return false;
        }
    }

    record Result(String status, String recovery, Long remainingMillis, String code) {
        static Result statusOnly(String status) {
            return new Result(status, null, null, null);
        }

        static Result ok(String recovery) {
            return new Result(STATUS_OK, recovery, null, null);
        }

        static Result locked(long remainingMillis) {
            return new Result(STATUS_LOCKED, null, remainingMillis, null);
        }

        static Result pinSavedRecoveryFailed(String code) {
            return new Result(STATUS_PIN_SAVED_RECOVERY_FAILED, null, null, code);
        }

        static Result error(String code) {
            return new Result(STATUS_ERROR, null, null, code);
        }
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        return pinTransfer.open(Binder.getCallingUid(), uri, mode);
    }

    @Override
    @SuppressLint("InlinedApi")
    public Bundle call(String method, String arg, Bundle extras) {
        if (Binder.getCallingUid() != Process.SHELL_UID) {
            return statusBundle(STATUS_REFUSED_CALLER);
        }
        try {
            boolean legacyPin = extras != null && (extras.containsKey(EXTRA_PIN) || extras.containsKey(EXTRA_CURRENT));
            String nonce = extras == null ? null : extras.getString(ShellPinTransfer.EXTRA_NONCE);
            boolean replace = METHOD_REPLACE.equals(method);
            ShellPinTransfer.Credentials credentials = pinTransfer.consume(legacyPin ? null : method, nonce, replace);
            if (legacyPin) {
                return statusBundle(ShellPinTransfer.STATUS_STDIN_REQUIRED);
            }
            Context context = getContext();
            if (context == null) {
                return errorBundle("context-unavailable");
            }
            Context appContext = context.getApplicationContext();
            if (appContext == null) {
                appContext = context;
            }
            boolean revealRecovery = extras != null && extras.getBoolean(EXTRA_REVEAL_RECOVERY, false);
            if (credentials == null && (replace || METHOD_SET_INITIAL.equals(method) || METHOD_VERIFY.equals(method)
                    || (extras != null && extras.containsKey(ShellPinTransfer.EXTRA_NONCE)))) {
                return statusBundle(STATUS_INVALID_PIN);
            }
            Result result = handleCall(
                    Binder.getCallingUid(),
                    method,
                    credentials == null ? null : credentials.current(),
                    credentials == null ? null : credentials.pin(),
                    revealRecovery,
                    new AndroidPinStore(appContext)
            );
            return toBundle(result);
        } catch (RuntimeException exception) {
            return errorBundle(safeErrorCode(exception));
        }
    }

    /** Same as the full form without revealing a recovery code. */
    static Result handleCall(
            int callingUid,
            String method,
            String currentPin,
            String pin,
            PinStore store
    ) {
        return handleCall(callingUid, method, currentPin, pin, false, store);
    }

    static Result handleCall(
            int callingUid,
            String method,
            String currentPin,
            String pin,
            boolean revealRecovery,
            PinStore store
    ) {
        if (callingUid != SHELL_UID) {
            return Result.statusOnly(STATUS_REFUSED_CALLER);
        }
        if (store == null) {
            return Result.error("store-unavailable");
        }
        if (method == null) {
            return Result.error("unknown-method");
        }
        try {
            boolean known = switch (method) {
                case METHOD_SET_INITIAL, METHOD_VERIFY, METHOD_REPLACE, METHOD_DISABLE, METHOD_ENABLE -> true;
                default -> false;
            };
            if (!known) {
                return Result.error("unknown-method");
            }
            if (!METHOD_ENABLE.equals(method) && store.isBridgeDisabled()) {
                return Result.statusOnly(STATUS_DISABLED);
            }
            return switch (method) {
                case METHOD_SET_INITIAL -> handleSetInitial(pin, revealRecovery, store);
                case METHOD_VERIFY -> handleVerify(pin, store);
                case METHOD_REPLACE -> handleReplace(currentPin, pin, revealRecovery, store);
                case METHOD_DISABLE -> store.setBridgeDisabled(true)
                        ? Result.statusOnly(STATUS_OK)
                        : Result.error("bridge-state-save-failed");
                case METHOD_ENABLE -> handleEnable(store);
                default -> Result.error("unknown-method");
            };
        } catch (RuntimeException exception) {
            return Result.error(safeErrorCode(exception));
        }
    }

    private static Result handleSetInitial(String pin, boolean revealRecovery, PinStore store) {
        if (store.hasPin()) {
            return Result.statusOnly(STATUS_PIN_EXISTS);
        }
        if (!AdminPinStore.isValidPin(pin)) {
            return Result.statusOnly(STATUS_INVALID_PIN);
        }
        if (!store.setInitialPin(pin)) {
            return Result.statusOnly(STATUS_REFUSED);
        }
        return finishPinWrite(store, false, revealRecovery);
    }

    private static Result handleVerify(String pin, PinStore store) {
        Result refused = chargeShellAttempt(pin, store);
        if (refused != null) {
            return refused;
        }
        return afterShellAttempt(mapVerification(store.verify(pin)), store);
    }

    private static Result handleReplace(
            String currentPin, String newPin, boolean revealRecovery, PinStore store) {
        if (!AdminPinStore.isValidPin(newPin)) {
            return Result.statusOnly(STATUS_INVALID_PIN);
        }
        Result refused = chargeShellAttempt(currentPin, store);
        if (refused != null) {
            return refused;
        }
        AdminPinStore.ReplaceResult replaceResult = store.replaceWithCurrent(currentPin, newPin);
        if (replaceResult == null) {
            return Result.error("replace-failed");
        }
        Result verified = afterShellAttempt(mapVerification(replaceResult.verification()), store);
        if (!STATUS_MATCH.equals(verified.status())) {
            return verified;
        }
        if (!replaceResult.replaced()) {
            return Result.statusOnly(STATUS_REFUSED);
        }
        return finishPinWrite(store, true, revealRecovery);
    }

    private static Result handleEnable(PinStore store) {
        if (!store.isConsoleSessionOpen()) {
            return Result.statusOnly(STATUS_CONSOLE_SESSION_REQUIRED);
        }
        return store.setBridgeDisabled(false)
                ? Result.statusOnly(STATUS_OK)
                : Result.error("bridge-state-save-failed");
    }

    /**
     * Returns null when the comparison may go ahead. An empty candidate is never
     * compared by the PIN store, so it does not use a shell attempt either.
     */
    private static Result chargeShellAttempt(String candidate, PinStore store) {
        if (candidate == null || candidate.isEmpty()) {
            return null;
        }
        ShellPinGuard.Charge charge = store.chargeShellAttempt();
        if (charge == ShellPinGuard.Charge.CHARGED) {
            return null;
        }
        return charge == ShellPinGuard.Charge.EXHAUSTED
                ? Result.statusOnly(STATUS_SHELL_LOCKED)
                : Result.error("shell-attempt-not-charged");
    }

    private static Result afterShellAttempt(Result result, PinStore store) {
        if (STATUS_MATCH.equals(result.status())) {
            store.clearShellAttempts();
        } else if (STATUS_NOT_CONFIGURED.equals(result.status())) {
            // No PIN exists, so nothing was compared. A LOCKED result stays
            // charged: it can follow a comparison that started a penalty.
            store.refundShellAttempt();
        }
        return result;
    }

    private static Result finishPinWrite(PinStore store, boolean replaced, boolean revealRecovery) {
        store.recordAudit(replaced);
        // A freshly written PIN starts with a full shell budget.
        store.clearShellAttempts();
        if (!revealRecovery) {
            // No recovery code is generated, so none can end up in a terminal or
            // log. An existing recovery code stays valid.
            return Result.ok(null);
        }
        String recovery;
        try {
            recovery = store.rotateRecoveryCode();
        } catch (RuntimeException exception) {
            return Result.pinSavedRecoveryFailed(safeErrorCode(exception));
        }
        if (recovery == null || recovery.trim().isEmpty()) {
            return Result.pinSavedRecoveryFailed("recovery-code-unavailable");
        }
        return Result.ok(recovery);
    }

    private static Result mapVerification(AdminPinStore.Verification verification) {
        if (verification == null || verification.status() == null) {
            return Result.error("verify-failed");
        }
        return switch (verification.status()) {
            case SUCCESS -> Result.statusOnly(
                    verification.recoveryGrant() == null ? STATUS_MATCH : STATUS_MISMATCH);
            case INVALID -> Result.statusOnly(STATUS_MISMATCH);
            case LOCKED -> Result.locked(verification.remainingMillis());
            case NOT_CONFIGURED -> Result.statusOnly(STATUS_NOT_CONFIGURED);
            case ERROR -> Result.error("verify-failed");
        };
    }

    static String safeErrorCode(Exception exception) {
        if (exception instanceof SecurityException) {
            String message = exception.getMessage();
            if (message != null && ALLOWED_SECURITY_ERROR_CODES.contains(message)) {
                return message;
            }
            return "security-exception";
        }
        String name = exception.getClass().getSimpleName();
        return name.isEmpty() ? "Exception" : name;
    }

    private static Bundle statusBundle(String status) {
        Bundle bundle = new Bundle();
        bundle.putString(KEY_STATUS, status);
        return bundle;
    }

    private static Bundle errorBundle(String code) {
        Bundle bundle = new Bundle();
        bundle.putString(KEY_STATUS, STATUS_ERROR);
        bundle.putString(KEY_CODE, code);
        return bundle;
    }

    private static Bundle toBundle(Result result) {
        Bundle bundle = new Bundle();
        bundle.putString(KEY_STATUS, result.status());
        if (result.recovery() != null) {
            bundle.putString(KEY_RECOVERY, result.recovery());
        }
        if (result.remainingMillis() != null) {
            bundle.putLong(KEY_REMAINING_MILLIS, result.remainingMillis());
        }
        if (result.code() != null) {
            bundle.putString(KEY_CODE, result.code());
        }
        return bundle;
    }

    @Override
    public Cursor query(
            Uri uri,
            String[] projection,
            String selection,
            String[] selectionArgs,
            String sortOrder
    ) {
        throw new UnsupportedOperationException();
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    static class AndroidPinStore implements PinStore {
        private final Context context;

        AndroidPinStore(Context context) {
            this.context = context;
        }

        @Override
        public boolean hasPin() {
            return AdminPinStore.hasPin(context);
        }

        @Override
        public boolean setInitialPin(String pin) {
            return AdminPinStore.setInitialPin(context, pin);
        }

        @Override
        public AdminPinStore.Verification verify(String pin) {
            return AdminPinStore.verifyWithoutGrant(context, pin);
        }

        @Override
        public AdminPinStore.ReplaceResult replaceWithCurrent(String currentPin, String newPin) {
            return AdminPinStore.replaceWithCurrent(context, currentPin, newPin);
        }

        @Override
        public String rotateRecoveryCode() {
            return AdminPinStore.rotateRecoveryCode(context);
        }

        @Override
        public ShellPinGuard.Charge chargeShellAttempt() {
            return ShellPinGuard.charge(context);
        }

        @Override
        public void clearShellAttempts() {
            ShellPinGuard.clear(context);
        }

        @Override
        public void refundShellAttempt() {
            ShellPinGuard.refund(context);
        }

        @Override
        public boolean isBridgeDisabled() {
            return ShellPinGuard.isDisabled(context);
        }

        @Override
        public boolean setBridgeDisabled(boolean disabled) {
            return ShellPinGuard.setDisabled(context, disabled);
        }

        @Override
        public boolean isConsoleSessionOpen() {
            return AdminSession.isUnlocked();
        }

        @Override
        public void recordAudit(boolean replaced) {
            try {
                // On disk before returning; a failed write does not undo the PIN change.
                AuditLog.appendCommitted(
                        context,
                        replaced ? AuditEvent.PIN_REPLACED : AuditEvent.PIN_SET,
                        context.getString(replaced
                                ? R.string.audit_pin_replaced_shell
                                : R.string.audit_pin_set_shell)
                );
            } catch (RuntimeException ignored) {
                // Best-effort audit record; never fail the PIN operation or log credentials.
            }
        }
    }
}
