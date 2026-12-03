package com.example.lockdowndpc.security;

import android.annotation.SuppressLint;
import android.content.ComponentName;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;

import com.example.lockdowndpc.kiosk.KioskApp;
import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskPresentation;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskSites;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AllowedAppsStore;
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter;
import com.example.lockdowndpc.policy.LocalPolicyApplier;
import com.example.lockdowndpc.policy.LocalPolicyDocument;
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator;
import com.example.lockdowndpc.R;
import com.example.lockdowndpc.policy.AuditEvent;
import com.example.lockdowndpc.policy.AuditLog;
import com.example.lockdowndpc.policy.BuiltInBlockExemptions;
import com.example.lockdowndpc.policy.BuiltInExemptionsController;
import com.example.lockdowndpc.policy.HomeFilterController;
import com.example.lockdowndpc.policy.LocalPolicySettings;
import com.example.lockdowndpc.policy.LockdownPolicyController;
import com.example.lockdowndpc.policy.ScheduleChange;
import com.example.lockdowndpc.policy.ScheduleController;
import com.example.lockdowndpc.policy.SystemPolicyControl;
import com.example.lockdowndpc.policy.SystemUpdateWindow;

import java.io.FileNotFoundException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shell-only {@link ContentProvider} that reads and changes the local policy
 * over an authorized ADB connection, without driving the on-device console.
 *
 * <p>Same caller gate as {@link ShellPinProvider}: only {@link Process#SHELL_UID}
 * (UID 2000) is served; every other UID, including root, is refused on entry.
 *
 * <p>Methods:
 * <ul>
 *   <li>{@code status}, {@code get-policy}, {@code validate-policy}: read only,
 *   no PIN.</li>
 *   <li>{@code apply-policy}: applies a {@link LocalPolicyDocument} (the v1
 *   contract's {@code localPolicy}) through {@link LocalPolicyApplier}.</li>
 *   <li>{@code set-multi-site}, {@code lock}, {@code unlock}: shortcuts that
 *   build a kiosk section and run the same pipeline.</li>
 *   <li>{@code frp-status}, {@code frp-set}, {@code frp-confirm}: the owner's FRP accounts.</li>
 *   <li>{@code reapply}, {@code lock-screen}, {@code health}, {@code audit},
 *   {@code update-check}, {@code maintenance}: the console's one-off actions, so
 *   that no console action is left without a headless path
 *   ({@link com.example.lockdowndpc.policy.ConsoleParity}).</li>
 * </ul>
 *
 * <p>Every change needs the administrator PIN in the {@code pin} extra. It is
 * checked by the same {@link AdminPinStore} lockout as the on-device prompt and
 * charged against the shell-only attempt budget of {@link ShellPinGuard},
 * shared with the PIN bridge, so the two shell providers together can never
 * push the on-device lockout into a penalty. A match opens no console session:
 * it issues an {@link AdminAuthority.ShellPin} for this one call, closed before
 * the call returns. When the PIN bridge is switched off ({@code shellpin
 * disable}) this provider is off too.
 *
 * <p>Results carry {@code status=ok|error} and a {@code code}. The PIN is never
 * echoed, logged or stored.
 */
public final class ShellKioskProvider extends ContentProvider {
    static final String METHOD_STATUS = "status";
    static final String METHOD_SET_MULTI_SITE = "set-multi-site";
    static final String METHOD_LOCK = "lock";
    static final String METHOD_UNLOCK = "unlock";
    static final String METHOD_GET_POLICY = "get-policy";
    static final String METHOD_VALIDATE_POLICY = "validate-policy";
    static final String METHOD_APPLY_POLICY = "apply-policy";
    static final String METHOD_FRP_STATUS = "frp-status";
    static final String METHOD_FRP_SET = "frp-set";
    static final String METHOD_FRP_CONFIRM = "frp-confirm";
    static final String METHOD_REAPPLY = "reapply";
    static final String METHOD_LOCK_SCREEN = "lock-screen";
    /** The console's "End the lesson now": clears the kiosk sites' sign-ins and data (SessionClear). */
    static final String METHOD_SESSION_CLEAR = "session-clear";
    static final String METHOD_HEALTH = "health";
    static final String METHOD_AUDIT = "audit";
    static final String METHOD_UPDATE_CHECK = "update-check";
    static final String METHOD_MAINTENANCE = "maintenance";

    /**
     * Every method this provider serves. {@code ConsoleParityTest} checks that each
     * {@code shell:} path in {@link com.example.lockdowndpc.policy.ConsoleParity} names one.
     */
    public static final Set<String> METHODS = Set.of(METHOD_STATUS, METHOD_SET_MULTI_SITE, METHOD_LOCK,
            METHOD_UNLOCK, METHOD_GET_POLICY, METHOD_VALIDATE_POLICY, METHOD_APPLY_POLICY, METHOD_FRP_STATUS,
            METHOD_FRP_SET, METHOD_FRP_CONFIRM, METHOD_REAPPLY, METHOD_LOCK_SCREEN, METHOD_HEALTH, METHOD_AUDIT,
            METHOD_UPDATE_CHECK, METHOD_MAINTENANCE, METHOD_SESSION_CLEAR);

    static final String EXTRA_OPEN = "open";
    static final String EXTRA_MINUTES = "minutes";
    static final String EXTRA_CANCEL = "cancel";
    static final String KEY_HEALTH = "health";
    static final String KEY_HEALTH_B64 = "health-b64";
    static final String KEY_AUDIT = "audit";
    static final String KEY_AUDIT_B64 = "audit-b64";
    static final String KEY_DETAIL = "detail";

    static final String EXTRA_ACCOUNTS = "accounts";
    static final String EXTRA_CONFIRM_ACCOUNTS = "confirm-accounts";
    static final String EXTRA_CLEAR = "clear";

    static final String KEY_FRP_OUTCOME = "frp-outcome";
    static final String KEY_FRP_ACCOUNTS = "frp-accounts";
    static final String KEY_FRP_CONFIRMED = "frp-confirmed";
    static final String KEY_FRP_ON_DEVICE = "frp-on-device";
    static final String KEY_FRP_DETAIL = "frp-detail";

    static final String EXTRA_PIN = "pin";
    static final String EXTRA_LOCK = "lock";
    static final String EXTRA_EXTRA_ORIGINS = "extra-origins";
    static final String EXTRA_EXTRA_ORIGINS_B64 = "extra-origins-b64";
    static final String EXTRA_POLICY = "policy";
    static final String EXTRA_POLICY_B64 = "policy-b64";
    static final String SUFFIX_B64 = "-b64";

    static final String KEY_STATUS = "status";
    static final String KEY_CODE = "code";
    static final String KEY_ERRORS = "errors";
    static final String KEY_STEPS = "steps";
    static final String KEY_REMAINING_MILLIS = "remainingMillis";
    static final String KEY_MODE = "mode";
    static final String KEY_STATE = "state";
    static final String KEY_LOCKED = "locked";
    static final String KEY_VERIFIED = "verified";
    static final String KEY_EXTRA_ORIGINS = "extra-origins";
    static final String KEY_SITE_URL = "site-url";
    static final String KEY_TARGET = "target-package";
    static final String KEY_FAULT = "fault";
    static final String KEY_PROTECTION = "protection";
    static final String KEY_POLICY_ERROR = "policy-error";
    static final String KEY_READBACK = "readback";
    static final String KEY_LOCK_TASK = "lock-task";
    static final String KEY_POLICY = "policy";
    static final String KEY_POLICY_B64 = "policy-b64";
    /**
     * How many saved networks {@code get-policy}'s {@code wifi.networks} leaves out
     * on purpose: the QR code's network and the ones added on the device from the
     * kiosk settings. Re-applying the document never removes them.
     */
    static final String KEY_WIFI_OUTSIDE = "wifi-networks-outside-document";
    static final String KEY_WIFI_NOTE = "wifi-note";
    static final String WIFI_NOTE = "wifi.networks lists only the document's own networks; networks from the "
            + "QR code or added on the device are kept and never removed by apply-policy";
    static final String KEY_DEVICE_NAME = "device-name";

    static final String STATUS_OK = "ok";
    static final String STATUS_ERROR = "error";

    private static final Pattern SITE_KEY = Pattern.compile("^site([0-9]+)-(label|url)(-b64)?$");
    /** App tiles: {@code appN-package}, optional {@code appN-label}, N = 1..{@link KioskSites#MAX_APPS}. */
    private static final Pattern APP_KEY = Pattern.compile("^app([0-9]+)-(label|package)(-b64)?$");

    /** The device side, replaced in tests. */
    interface Backend extends LocalPolicyApplier.Device {
        boolean isBridgeDisabled();

        ShellPinGuard.Charge chargeShellAttempt();

        void clearShellAttempts();

        void refundShellAttempt();

        AdminPinStore.Verification verify(String pin);

        /** A single-use authority for a plain PIN match, or null. */
        AdminAuthority issueAuthority(AdminPinStore.Verification verification);

        default boolean protectionEnabled() {
            return false;
        }

        default String policyError() {
            return "";
        }

        /** Readback mismatches, or null when the device cannot be read. */
        default List<String> readBack() {
            return null;
        }

        /** Audits one shell command and its outcome code. Never the PIN. */
        default void auditShell(String method, String outcome) {}

        /** What ActivityManager reports: "locked", "pinned", "none", or "unknown". */
        default String lockTaskMode() {
            return "unknown";
        }

        default String exportPolicy() {
            throw new UnsupportedOperationException();
        }

        /** Saved Wi-Fi networks outside the document's managed set (QR code, added on the device). */
        default int wifiNetworksOutsideDocument() {
            return 0;
        }

        /** The tablet's name, or "" when none is set. */
        default String deviceName() {
            return "";
        }

        default LocalPolicyDocument.Checked checkPolicy(byte[] json) {
            throw new UnsupportedOperationException();
        }

        /** The owner's factory reset protection accounts and the last pass. */
        default FrpState frpState() {
            throw new UnsupportedOperationException();
        }

        /** Saves (or with an empty list clears) confirmed FRP accounts. */
        default boolean saveFrp(List<String> accounts, AdminAuthority authority) {
            throw new UnsupportedOperationException();
        }

        /** Confirms the stored, unconfirmed accounts; they must equal {@code accounts} exactly. */
        default boolean confirmFrp(List<String> accounts, AdminAuthority authority) {
            throw new UnsupportedOperationException();
        }

        /** Whether an app selection exists, which the console's apply requires. */
        default boolean allowlistConfigured() {
            return true;
        }

        /** Whether the LIGHT profile is on: it hides nothing, so protection needs no app selection. */
        default boolean lightProfile() {
            return false;
        }

        /** Clears the kiosk sites' data as the console's "End the lesson now" does. */
        default SessionClearResult clearSession() {
            return SessionClearResult.FAILED;
        }

        /** Locks the screen now (the console's lock action). */
        default boolean lockScreen() {
            throw new UnsupportedOperationException();
        }

        /** The health report as the console exports it. */
        default String healthReport() {
            throw new UnsupportedOperationException();
        }

        /** The audit log as the console shows it. */
        default String auditText() {
            throw new UnsupportedOperationException();
        }

        /** Checks the signed update channel now; the {@code UpdateCheckResult} name. */
        default String checkForUpdate() {
            throw new UnsupportedOperationException();
        }

        /**
         * Opens a maintenance window for {@code capabilities} and {@code minutes}, or
         * with {@code cancel} ends the open one. Returns status ("ok" or "error"),
         * code and an optional detail.
         */
        default String[] maintenance(Set<String> capabilities, long minutes, boolean cancel) {
            throw new UnsupportedOperationException();
        }
    }

    /**
     * What {@code frp-status} reports. {@code accounts} is null when the stored list
     * is unreadable.
     */
    record FrpState(String outcome, List<String> accounts, boolean confirmed, List<String> onDevice, String detail) {}

    /** An ordered result; values are strings or longs only, never a PIN. */
    static final class Result {
        final Map<String, Object> values = new LinkedHashMap<>();

        static Result ok(String code) {
            Result result = new Result();
            result.values.put(KEY_STATUS, STATUS_OK);
            result.values.put(KEY_CODE, code);
            return result;
        }

        static Result error(String code) {
            Result result = new Result();
            result.values.put(KEY_STATUS, STATUS_ERROR);
            result.values.put(KEY_CODE, code);
            return result;
        }

        Result put(String key, Object value) {
            if (value != null) {
                values.put(key, value);
            }
            return this;
        }

        String status() {
            return (String) values.get(KEY_STATUS);
        }

        String code() {
            return (String) values.get(KEY_CODE);
        }

        Object get(String key) {
            return values.get(key);
        }
    }

    private final ShellPinTransfer pinTransfer;

    public ShellKioskProvider() {
        this(new ShellPinTransfer());
    }

    ShellKioskProvider(ShellPinTransfer pinTransfer) {
        this.pinTransfer = pinTransfer;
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
            return toBundle(Result.error("refused-caller"));
        }
        try {
            boolean legacyPin = extras != null && extras.containsKey(EXTRA_PIN);
            String nonce = extras == null ? null : extras.getString(ShellPinTransfer.EXTRA_NONCE);
            ShellPinTransfer.Credentials credentials = pinTransfer.consume(legacyPin ? null : method, nonce, false);
            if (legacyPin) {
                return toBundle(Result.error(ShellPinTransfer.STATUS_STDIN_REQUIRED));
            }
            if (credentials == null && extras != null && extras.containsKey(ShellPinTransfer.EXTRA_NONCE)) {
                return toBundle(Result.error("pin-required"));
            }
            Context context = getContext();
            if (context == null) {
                return toBundle(Result.error("context-unavailable"));
            }
            Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
            Map<String, String> args = strings(extras);
            args.remove(ShellPinTransfer.EXTRA_NONCE);
            if (credentials != null) {
                args.put(EXTRA_PIN, credentials.pin());
            }
            return toBundle(handleCall(Binder.getCallingUid(), method, args, new AndroidBackend(app)));
        } catch (RuntimeException exception) {
            return toBundle(Result.error(ShellPinProvider.safeErrorCode(exception)));
        }
    }

    /** The string and boolean extras, as strings; nothing else is read. */
    @SuppressWarnings("deprecation")
    static Map<String, String> strings(Bundle extras) {
        Map<String, String> values = new LinkedHashMap<>();
        if (extras == null) {
            return values;
        }
        for (String key : extras.keySet()) {
            Object value = extras.get(key);
            if (value instanceof String || value instanceof Boolean) {
                values.put(key, String.valueOf(value));
            } else {
                // Present but of an unusable type: keep the key so it is reported.
                values.put(key, null);
            }
        }
        return values;
    }

    enum SessionClearResult { CLEARED, FAILED, TIMED_OUT }

    static Result handleCall(int callingUid, String method, Map<String, String> extras, Backend backend) {
        if (callingUid != ShellPinProvider.SHELL_UID) {
            return Result.error("refused-caller");
        }
        if (backend == null) {
            return Result.error("backend-unavailable");
        }
        Map<String, String> args = extras == null ? Map.of() : extras;
        try {
            if (method == null) {
                return Result.error("unknown-method");
            }
            if (!METHODS.contains(method)) {
                return Result.error("unknown-method");
            }
            if (backend.isBridgeDisabled()) {
                return Result.error("disabled");
            }
            return switch (method) {
                case METHOD_STATUS -> status(backend);
                case METHOD_GET_POLICY -> getPolicy(backend);
                case METHOD_VALIDATE_POLICY -> validatePolicy(args, backend);
                case METHOD_APPLY_POLICY -> applyPolicy(args, backend);
                case METHOD_FRP_STATUS -> frpStatus(args, backend);
                case METHOD_FRP_SET -> frpSet(args, backend);
                case METHOD_FRP_CONFIRM -> frpConfirm(args, backend);
                case METHOD_SET_MULTI_SITE -> setMultiSite(args, backend);
                case METHOD_LOCK -> withPin(METHOD_LOCK, args, Set.of(EXTRA_PIN), backend,
                        authority -> lock(authority, backend));
                case METHOD_UNLOCK -> withPin(METHOD_UNLOCK, args, Set.of(EXTRA_PIN), backend,
                        authority -> unlock(authority, backend));
                case METHOD_REAPPLY -> withPin(METHOD_REAPPLY, args, Set.of(EXTRA_PIN), backend, authority -> {
                    if (!backend.allowlistConfigured() && !backend.lightProfile()) {
                        // The console's apply needs an app selection first (LIGHT hides
                        // nothing, so it needs none); so does this.
                        return Result.error("protection:apps-required");
                    }
                    String error = backend.setProtection(true, authority);
                    return error == null ? Result.ok("applied") : Result.error(error);
                });
                case METHOD_LOCK_SCREEN -> withPin(METHOD_LOCK_SCREEN, args, Set.of(EXTRA_PIN), backend,
                        authority -> backend.lockScreen() ? Result.ok("screen-locked") : Result.error("lock-failed"));
                case METHOD_SESSION_CLEAR -> withPin(METHOD_SESSION_CLEAR, args, Set.of(EXTRA_PIN), backend,
                        authority -> switch (backend.clearSession()) {
                            case CLEARED -> Result.ok("session-cleared");
                            case FAILED -> Result.error("session-clear-failed");
                            case TIMED_OUT -> Result.error("session-clear-timeout");
                        });
                case METHOD_HEALTH -> withPin(METHOD_HEALTH, args, Set.of(EXTRA_PIN), backend, authority -> {
                    String report = backend.healthReport();
                    return Result.ok("health").put(KEY_HEALTH, report).put(KEY_HEALTH_B64, b64(report));
                });
                case METHOD_AUDIT -> withPin(METHOD_AUDIT, args, Set.of(EXTRA_PIN), backend, authority -> {
                    String text = backend.auditText();
                    return Result.ok("audit").put(KEY_AUDIT, text).put(KEY_AUDIT_B64, b64(text));
                });
                case METHOD_UPDATE_CHECK -> withPin(METHOD_UPDATE_CHECK, args, Set.of(EXTRA_PIN), backend,
                        authority -> {
                            String outcome = backend.checkForUpdate().toLowerCase(java.util.Locale.ROOT);
                            return "failed".equals(outcome) || "disabled".equals(outcome)
                                    ? Result.error("update-" + outcome) : Result.ok("update-" + outcome);
                        });
                case METHOD_MAINTENANCE -> maintenance(args, backend);
                default -> Result.error("unknown-method");
            };
        } catch (RuntimeException exception) {
            return Result.error(ShellPinProvider.safeErrorCode(exception));
        }
    }

    // ------------------------------------------------------------------ status

    static Result status(Backend backend) {
        Result result = Result.ok("status");
        String deviceName = backend.deviceName();
        if (deviceName != null && !deviceName.isEmpty()) {
            result.put(KEY_DEVICE_NAME, deviceName);
            // Windows consoles mangle Hebrew; the base64 form survives any shell.
            result.put(KEY_DEVICE_NAME + "-b64", b64(deviceName));
        }
        describe(result, backend.readKiosk());
        result.put(KEY_PROTECTION, backend.protectionEnabled() ? "enabled" : "paused");
        String policyError = backend.policyError();
        if (policyError != null && !policyError.isEmpty()) {
            result.put(KEY_POLICY_ERROR, policyError);
        }
        // "locked" is the stored intent; "lock-task" is what Android reports now.
        String lockTask = backend.lockTaskMode();
        result.put(KEY_LOCK_TASK, lockTask);
        List<String> readBack = backend.readBack();
        if (readBack != null && "none".equals(lockTask)
                && KioskConfigStore.isContainmentState(backend.readKiosk().state())) {
            readBack = new ArrayList<>(readBack);
            readBack.add("kiosk-readback:lock-task-not-running");
        }
        result.put(KEY_READBACK, readBack == null ? "unavailable"
                : readBack.isEmpty() ? "ok" : String.join(",", readBack));
        return result;
    }

    /** Mode, state and the configured targets; no PIN, no recovery data. */
    private static void describe(Result result, KioskConfigStore.Settings settings) {
        KioskConfig config = settings.config();
        result.put(KEY_MODE, config.mode().name());
        result.put(KEY_STATE, settings.state().name());
        result.put(KEY_LOCKED, String.valueOf(KioskConfigStore.isContainmentState(settings.state())));
        if (config.mode() == KioskMode.SINGLE_APP) {
            result.put(KEY_TARGET, config.targetPackage());
        }
        if (config.mode() == KioskMode.SINGLE_SITE) {
            result.put(KEY_SITE_URL, config.siteUrl());
        }
        if (config.mode() == KioskMode.MULTI_SITE) {
            int index = 1;
            for (KioskSite site : config.sites()) {
                result.put("site" + index + "-label", site.label());
                // Windows consoles mangle Hebrew; the base64 form survives any shell.
                result.put("site" + index + "-label-b64", b64(site.label()));
                result.put("site" + index + "-url", site.url());
                index++;
            }
            result.put(KEY_EXTRA_ORIGINS, String.join(",", config.extraOrigins()));
            int appIndex = 1;
            for (KioskApp app : config.apps()) {
                if (!app.label().isEmpty()) {
                    result.put("app" + appIndex + "-label", app.label());
                    result.put("app" + appIndex + "-label-b64", b64(app.label()));
                }
                result.put("app" + appIndex + "-package", app.packageName());
                appIndex++;
            }
        }
        if (!settings.faultReason().isEmpty()) {
            result.put(KEY_FAULT, settings.faultReason());
        }
    }

    private static String b64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    // -------------------------------------------------------------- documents

    static Result getPolicy(Backend backend) {
        String json = backend.exportPolicy();
        return Result.ok("policy").put(KEY_POLICY, json).put(KEY_POLICY_B64, b64(json))
                .put(KEY_WIFI_OUTSIDE, Integer.toString(backend.wifiNetworksOutsideDocument()))
                .put(KEY_WIFI_NOTE, WIFI_NOTE);
    }

    /** The document from {@code policy} or {@code policy-b64}, or an error result. */
    private static Object documentBytes(Map<String, String> args) {
        String json;
        try {
            json = field(args, EXTRA_POLICY);
        } catch (FieldException exception) {
            return Result.error(exception.getMessage());
        }
        if (json == null) {
            return Result.error("policy-required");
        }
        return json.getBytes(StandardCharsets.UTF_8);
    }

    static Result validatePolicy(Map<String, String> args, Backend backend) {
        Result unknown = unknownExtra(args, Set.of(EXTRA_POLICY, EXTRA_POLICY_B64));
        if (unknown != null) {
            return unknown;
        }
        Object bytes = documentBytes(args);
        if (bytes instanceof Result error) {
            return error;
        }
        LocalPolicyDocument.Checked checked = backend.checkPolicy((byte[]) bytes);
        wipe(checked);
        return checked.getValid()
                ? Result.ok("valid")
                : invalidPolicy(checked);
    }

    private static Result invalidPolicy(LocalPolicyDocument.Checked checked) {
        return Result.error("invalid-policy").put(KEY_ERRORS, String.join(",", checked.errors))
                .put(KEY_DETAIL, checked.detail);
    }

    // -------------------------------------------------------------------- FRP

    /** The owner's factory reset protection accounts and the last pass. No PIN: IDs are not secrets. */
    static Result frpStatus(Map<String, String> args, Backend backend) {
        Result unknown = unknownExtra(args, Set.of());
        if (unknown != null) {
            return unknown;
        }
        return describeFrp(Result.ok("frp-status"), backend.frpState());
    }

    /**
     * Sets the owner's FRP accounts, or clears them with {@code clear=true}. The
     * administrator types the list twice ({@code accounts} and
     * {@code confirm-accounts}). Both must name the same IDs, which is the shell's
     * equivalent of the console's confirmation screen. The list is validated before
     * the PIN is compared, so a typo never spends an attempt.
     */
    static Result frpSet(Map<String, String> args, Backend backend) {
        Set<String> known = Set.of(EXTRA_PIN, EXTRA_ACCOUNTS, EXTRA_CONFIRM_ACCOUNTS, EXTRA_CLEAR);
        Result unknown = unknownExtra(args, known);
        if (unknown != null) {
            return unknown;
        }
        String clearValue = args.get(EXTRA_CLEAR);
        if (args.containsKey(EXTRA_CLEAR) && !"true".equals(clearValue) && !"false".equals(clearValue)) {
            return Result.error("invalid-extra:" + EXTRA_CLEAR);
        }
        boolean clear = "true".equals(clearValue);
        List<String> accounts;
        if (clear) {
            if (args.containsKey(EXTRA_ACCOUNTS) || args.containsKey(EXTRA_CONFIRM_ACCOUNTS)) {
                return Result.error("clear-with-accounts");
            }
            accounts = List.of();
        } else {
            Object typed = parseAccounts(args, EXTRA_ACCOUNTS);
            if (typed instanceof Result error) {
                return error;
            }
            Object repeated = parseAccounts(args, EXTRA_CONFIRM_ACCOUNTS);
            if (repeated instanceof Result error) {
                return error;
            }
            if (!typed.equals(repeated)) {
                return Result.error("confirm-accounts-mismatch");
            }
            @SuppressWarnings("unchecked")
            List<String> list = (List<String>) typed;
            accounts = list;
        }
        return withPin(METHOD_FRP_SET, args, known, backend, authority -> {
            if (!backend.saveFrp(accounts, authority)) {
                return Result.error("save-failed");
            }
            return afterFrpChange(clear ? "frp-cleared" : "frp-saved", backend);
        });
    }

    /** Confirms accounts that arrived unconfirmed in the QR payload. They must be repeated exactly. */
    static Result frpConfirm(Map<String, String> args, Backend backend) {
        Set<String> known = Set.of(EXTRA_PIN, EXTRA_ACCOUNTS);
        Result unknown = unknownExtra(args, known);
        if (unknown != null) {
            return unknown;
        }
        Object typed = parseAccounts(args, EXTRA_ACCOUNTS);
        if (typed instanceof Result error) {
            return error;
        }
        @SuppressWarnings("unchecked")
        List<String> accounts = (List<String>) typed;
        return withPin(METHOD_FRP_CONFIRM, args, known, backend, authority -> backend.confirmFrp(accounts, authority)
                ? afterFrpChange("frp-confirmed", backend)
                : describeFrp(Result.error("frp-confirm-mismatch"), backend.frpState()));
    }

    /** A non-empty, valid account list from {@code key}, or an error result. */
    private static Object parseAccounts(Map<String, String> args, String key) {
        String raw = args.get(key);
        if (raw == null || raw.isBlank()) {
            return Result.error("missing-extra:" + key);
        }
        try {
            List<String> accounts = com.example.lockdowndpc.policy.FactoryResetProtection.parseAccounts(raw);
            return accounts.isEmpty() ? Result.error("missing-extra:" + key) : accounts;
        } catch (IllegalArgumentException invalid) {
            return Result.error("invalid-extra:" + key);
        }
    }

    /** Runs a verified pass so the change is applied and read back before the call returns. */
    private static Result afterFrpChange(String code, Backend backend) {
        LocalPolicyApplier.Waiter waiter = new LocalPolicyApplier.Waiter();
        Result result = Result.ok(code);
        if (backend.reconcileApps(waiter)) {
            Boolean verified = backend.await(waiter);
            result.put(KEY_VERIFIED, verified == null ? "timeout" : String.valueOf(verified));
        } else {
            // Protection is paused: the next pass after it resumes applies the change.
            result.put(KEY_VERIFIED, "paused");
        }
        return describeFrp(result, backend.frpState());
    }

    private static Result describeFrp(Result result, FrpState state) {
        result.put(KEY_FRP_OUTCOME, state.outcome());
        result.put(KEY_FRP_ACCOUNTS, state.accounts() == null ? "unreadable" : String.join(",", state.accounts()));
        result.put(KEY_FRP_CONFIRMED, String.valueOf(state.confirmed()));
        result.put(KEY_FRP_ON_DEVICE, String.join(",", state.onDevice()));
        if (state.detail() != null && !state.detail().isEmpty()) {
            result.put(KEY_FRP_DETAIL, state.detail());
        }
        return result;
    }

    static Result applyPolicy(Map<String, String> args, Backend backend) {
        Result unknown = unknownExtra(args, Set.of(EXTRA_PIN, EXTRA_POLICY, EXTRA_POLICY_B64));
        if (unknown != null) {
            return unknown;
        }
        Object bytes = documentBytes(args);
        if (bytes instanceof Result error) {
            return error;
        }
        // Validated in full before the PIN is compared: a broken document never costs an attempt.
        LocalPolicyDocument.Checked checked = backend.checkPolicy((byte[]) bytes);
        if (!checked.getValid()) {
            return invalidPolicy(checked);
        }
        try {
            return withPin(METHOD_APPLY_POLICY, args, Set.of(EXTRA_PIN, EXTRA_POLICY, EXTRA_POLICY_B64), backend,
                    authority -> report(LocalPolicyApplier.apply(checked.plan, authority, backend), null, backend));
        } finally {
            // Also when the PIN was refused and nothing was applied.
            wipe(checked);
        }
    }

    /** Overwrites the Wi-Fi passphrases a checked document holds. */
    private static void wipe(LocalPolicyDocument.Checked checked) {
        if (checked.plan != null && checked.plan.settings.wifi != null) {
            checked.plan.settings.wifi.wipe();
        }
    }

    private static Result unknownExtra(Map<String, String> args, Set<String> known) {
        for (String key : args.keySet()) {
            if (!known.contains(key)) {
                return Result.error("unknown-extra:" + key);
            }
        }
        return null;
    }

    /** An applier outcome as a result; {@code okCode} replaces the generic success code. */
    private static Result report(LocalPolicyApplier.Outcome outcome, String okCode, Backend backend) {
        Result result = outcome.ok()
                ? Result.ok(okCode == null ? outcome.code() : okCode)
                : Result.error(outcome.code());
        if (!outcome.steps().isEmpty()) {
            result.put(KEY_STEPS, String.join(",", outcome.steps()));
        }
        if (!outcome.errors().isEmpty()) {
            result.put(KEY_ERRORS, String.join(",", outcome.errors()));
        }
        if (!outcome.steps().isEmpty()) {
            result.put(KEY_VERIFIED, outcome.verified() == null ? "timeout" : String.valueOf(outcome.verified()));
        }
        describe(result, backend.readKiosk());
        return result;
    }

    // ------------------------------------------------------------- set-multi-site

    static Result setMultiSite(Map<String, String> args, Backend backend) {
        Parsed parsed = parseSites(args);
        if (parsed.error != null) {
            return parsed.error;
        }
        String lockValue = args.get(EXTRA_LOCK);
        if (args.containsKey(EXTRA_LOCK) && !"true".equals(lockValue) && !"false".equals(lockValue)) {
            return Result.error("invalid-extra:" + EXTRA_LOCK);
        }
        Boolean lock = lockValue == null ? null : Boolean.valueOf(lockValue);
        List<String> problems = new ArrayList<>();
        KioskConfig config = LocalPolicyApplier.normalize(
                KioskConfig.multiSite(parsed.sites, parsed.extraOrigins, parsed.apps), problems);
        if (config == null) {
            Result invalid = Result.error("invalid-configuration");
            return invalid.put(KEY_ERRORS, String.join(",", problems));
        }
        // Per-tile extras (icon, colour, translations) belong to a site: they are
        // kept only where the same site stays in the same place. Checked before
        // the PIN, so nothing is written for a presentation that cannot apply.
        KioskPresentation presentation = keepTiles(
                backend.readPresentation(), backend.readKiosk().config().sites(), config.sites());
        List<String> presentationProblems = presentation.validate(config.sites().size(),
                com.example.lockdowndpc.kiosk.KioskConfigValidator.validate(config, null).allowedOrigins());
        if (!presentationProblems.isEmpty()) {
            return Result.error("invalid-presentation").put(KEY_ERRORS, String.join(",", presentationProblems));
        }
        return withPin(METHOD_SET_MULTI_SITE, args, parsed.knownKeys, backend, authority -> {
            LocalPolicyDocument.Plan plan = new LocalPolicyDocument.Plan(
                    new LocalPolicyDocument.KioskPlan(config, presentation, lock), null);
            LocalPolicyApplier.Outcome outcome = LocalPolicyApplier.apply(plan, authority, backend);
            return report(outcome, outcome.steps().contains("kiosk:locked") ? "configured-and-locked"
                    : "configured", backend);
        });
    }

    /** The stored presentation with tile extras kept only for sites that did not change. */
    static KioskPresentation keepTiles(KioskPresentation stored, List<KioskSite> before, List<KioskSite> after) {
        List<KioskPresentation.Tile> tiles = new ArrayList<>();
        for (int index = 0; index < after.size(); index++) {
            boolean same = index < before.size() && before.get(index).equals(after.get(index));
            tiles.add(same ? stored.tile(index) : KioskPresentation.Tile.NONE);
        }
        while (!tiles.isEmpty() && tiles.get(tiles.size() - 1).equals(KioskPresentation.Tile.NONE)) {
            tiles.remove(tiles.size() - 1);
        }
        return new KioskPresentation(stored.statusBar(), stored.powerMenu(), stored.siteHeader(),
                stored.homeButtonCorner(), stored.title(), stored.rememberLastSite(), tiles, stored.locale(),
                stored.controls());
    }

    /**
     * What the extras describe: up to {@link KioskSites#MAX_SITES} site tiles,
     * up to {@link KioskSites#MAX_APPS} app tiles and the extra origins.
     */
    static final class Parsed {
        final List<KioskSite> sites = new ArrayList<>();
        final List<KioskApp> apps = new ArrayList<>();
        final List<String> extraOrigins = new ArrayList<>();
        final Set<String> knownKeys = new HashSet<>(Set.of(EXTRA_PIN, EXTRA_LOCK,
                EXTRA_EXTRA_ORIGINS, EXTRA_EXTRA_ORIGINS_B64));
        Result error;
    }

    static Parsed parseSites(Map<String, String> args) {
        Parsed parsed = new Parsed();
        int highest = 0;
        for (String key : args.keySet()) {
            Matcher matcher = SITE_KEY.matcher(key == null ? "" : key);
            if (!matcher.matches()) {
                continue;
            }
            int index;
            try {
                index = Integer.parseInt(matcher.group(1));
            } catch (NumberFormatException tooLong) {
                parsed.error = Result.error("sites:too-many");
                return parsed;
            }
            if (index < 1) {
                parsed.error = Result.error("invalid-extra:" + key);
                return parsed;
            }
            if (index > KioskSites.MAX_SITES) {
                parsed.error = Result.error("sites:too-many");
                return parsed;
            }
            highest = Math.max(highest, index);
            parsed.knownKeys.add(key);
        }
        int highestApp = 0;
        for (String key : args.keySet()) {
            Matcher matcher = APP_KEY.matcher(key == null ? "" : key);
            if (!matcher.matches()) {
                continue;
            }
            int index;
            try {
                index = Integer.parseInt(matcher.group(1));
            } catch (NumberFormatException tooLong) {
                parsed.error = Result.error("apps:too-many");
                return parsed;
            }
            if (index < 1) {
                parsed.error = Result.error("invalid-extra:" + key);
                return parsed;
            }
            if (index > KioskSites.MAX_APPS) {
                parsed.error = Result.error("apps:too-many");
                return parsed;
            }
            highestApp = Math.max(highestApp, index);
            parsed.knownKeys.add(key);
        }
        for (String key : args.keySet()) {
            if (!parsed.knownKeys.contains(key)) {
                // A typo such as "site1-lable" must not silently drop a tile.
                parsed.error = Result.error("unknown-extra:" + key);
                return parsed;
            }
        }
        for (int index = 1; index <= highest; index++) {
            String label;
            String url;
            try {
                label = field(args, "site" + index + "-label");
                url = field(args, "site" + index + "-url");
            } catch (FieldException exception) {
                parsed.error = Result.error(exception.getMessage());
                return parsed;
            }
            if (label == null && url == null) {
                parsed.error = Result.error("site-missing:" + index);
                return parsed;
            }
            parsed.sites.add(new KioskSite(label, url));
        }
        for (int index = 1; index <= highestApp; index++) {
            String label;
            String packageName;
            try {
                label = field(args, "app" + index + "-label");
                packageName = field(args, "app" + index + "-package");
            } catch (FieldException exception) {
                parsed.error = Result.error(exception.getMessage());
                return parsed;
            }
            if (packageName == null) {
                // A label alone, or a gap in the numbering, is a typo, not a tile.
                parsed.error = Result.error("app-missing:" + index);
                return parsed;
            }
            parsed.apps.add(new KioskApp(label, packageName));
        }
        String origins;
        try {
            origins = field(args, EXTRA_EXTRA_ORIGINS);
        } catch (FieldException exception) {
            parsed.error = Result.error(exception.getMessage());
            return parsed;
        }
        if (origins != null) {
            for (String origin : origins.split("[\\n\\r,\\s]+")) {
                if (!origin.isEmpty()) {
                    parsed.extraOrigins.add(origin);
                }
            }
        }
        return parsed;
    }

    private static final class FieldException extends Exception {
        FieldException(String code) {
            super(code, null, false, false);
        }
    }

    /** The plain or the {@code -b64} form of one value; both at once is refused. */
    private static String field(Map<String, String> args, String key) throws FieldException {
        boolean plainPresent = args.containsKey(key);
        boolean encodedPresent = args.containsKey(key + SUFFIX_B64);
        if (plainPresent && encodedPresent) {
            throw new FieldException("conflicting-extras:" + key);
        }
        if (plainPresent) {
            String value = args.get(key);
            if (value == null) {
                throw new FieldException("invalid-extra:" + key);
            }
            return value;
        }
        if (!encodedPresent) {
            return null;
        }
        String encoded = args.get(key + SUFFIX_B64);
        if (encoded == null) {
            throw new FieldException("invalid-extra:" + key + SUFFIX_B64);
        }
        String decoded = decodeBase64Utf8(encoded);
        if (decoded == null) {
            throw new FieldException("invalid-base64:" + key + SUFFIX_B64);
        }
        return decoded;
    }

    /** Strict standard or URL-safe base64 of well-formed UTF-8, or null. */
    static String decodeBase64Utf8(String encoded) {
        String trimmed = encoded.trim();
        byte[] bytes;
        try {
            bytes = trimmed.indexOf('-') >= 0 || trimmed.indexOf('_') >= 0
                    ? Base64.getUrlDecoder().decode(trimmed)
                    : Base64.getDecoder().decode(trimmed);
        } catch (IllegalArgumentException invalid) {
            return null;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException malformed) {
            return null;
        }
    }

    // ------------------------------------------------------------- maintenance

    /**
     * Opens a bounded maintenance window ({@code open=wifi_settings,...} and
     * {@code minutes}), or ends the open one ({@code cancel=true}). The same guard,
     * state machine and audit as the console's maintenance screen. Checked before
     * the PIN, so a typo never spends an attempt.
     */
    static Result maintenance(Map<String, String> args, Backend backend) {
        Set<String> known = Set.of(EXTRA_PIN, EXTRA_OPEN, EXTRA_MINUTES, EXTRA_CANCEL);
        Result unknown = unknownExtra(args, known);
        if (unknown != null) {
            return unknown;
        }
        String cancelValue = args.get(EXTRA_CANCEL);
        if (args.containsKey(EXTRA_CANCEL) && !"true".equals(cancelValue) && !"false".equals(cancelValue)) {
            return Result.error("invalid-extra:" + EXTRA_CANCEL);
        }
        boolean cancel = "true".equals(cancelValue);
        Set<String> capabilities = new java.util.LinkedHashSet<>();
        long minutes = 0;
        if (cancel) {
            if (args.containsKey(EXTRA_OPEN) || args.containsKey(EXTRA_MINUTES)) {
                return Result.error("cancel-with-open");
            }
        } else {
            String open = args.get(EXTRA_OPEN);
            if (open == null || open.isBlank()) {
                return Result.error("missing-extra:" + EXTRA_OPEN);
            }
            for (String key : open.split("[,\\s]+")) {
                if (!key.isEmpty()) {
                    if (com.example.lockdowndpc.maintenance.MaintenanceCapability.fromStorageKey(key) == null) {
                        return Result.error("invalid-extra:" + EXTRA_OPEN);
                    }
                    capabilities.add(key);
                }
            }
            try {
                minutes = Long.parseLong(String.valueOf(args.get(EXTRA_MINUTES)));
            } catch (NumberFormatException invalid) {
                return Result.error("invalid-extra:" + EXTRA_MINUTES);
            }
            if (minutes < 1 || minutes > MAX_MAINTENANCE_MINUTES) {
                return Result.error("invalid-extra:" + EXTRA_MINUTES);
            }
        }
        long requested = minutes;
        return withPin(METHOD_MAINTENANCE, args, known, backend, authority -> {
            String[] outcome = backend.maintenance(capabilities, requested, cancel);
            Result result = "ok".equals(outcome[0]) ? Result.ok(outcome[1]) : Result.error(outcome[1]);
            return result.put(KEY_DETAIL, outcome.length > 2 ? outcome[2] : null);
        });
    }

    /** The maintenance state machine's own bound, in minutes. */
    static final long MAX_MAINTENANCE_MINUTES = java.util.concurrent.TimeUnit.MILLISECONDS.toMinutes(
            com.example.lockdowndpc.maintenance.MaintenanceStateMachine.MAX_DURATION_MILLIS);

    // --------------------------------------------------------------- lock/unlock

    static Result lock(AdminAuthority authority, Backend backend) {
        KioskConfigStore.Settings current = backend.readKiosk();
        if (current.config().mode() == KioskMode.OFF) {
            return Result.error("not-configured");
        }
        if (current.state() == KioskState.ACTIVE) {
            // Already locked: bring the kiosk host forward again, nothing to store.
            try {
                backend.startHost();
            } catch (RuntimeException ignored) {
                // Best effort; the lock itself is in place.
            }
            Result result = Result.ok("already-locked");
            describe(result, current);
            return result;
        }
        return report(LocalPolicyApplier.apply(kioskOnly(current, backend, true), authority, backend),
                "locked", backend);
    }

    static Result unlock(AdminAuthority authority, Backend backend) {
        KioskConfigStore.Settings current = backend.readKiosk();
        if (!KioskConfigStore.isContainmentState(current.state())) {
            Result result = Result.ok("already-unlocked");
            describe(result, current);
            return result;
        }
        return report(LocalPolicyApplier.apply(kioskOnly(current, backend, false), authority, backend),
                "unlocked", backend);
    }

    private static LocalPolicyDocument.Plan kioskOnly(KioskConfigStore.Settings current, Backend backend,
                                                     boolean locked) {
        return new LocalPolicyDocument.Plan(new LocalPolicyDocument.KioskPlan(
                current.config(), backend.readPresentation(), locked), null);
    }

    // --------------------------------------------------------------------- PIN

    interface AuthorizedAction {
        Result run(AdminAuthority authority);
    }

    /**
     * Checks the PIN through the console's lockout and the shell budget, then
     * runs {@code action} with a single-use authority. Unknown extras are refused
     * before the PIN is compared, so a typo never spends an attempt.
     */
    static Result withPin(String method, Map<String, String> args, Set<String> known, Backend backend,
                          AuthorizedAction action) {
        Result result = pinThen(args, known, backend, action);
        String code = result.code();
        // Every attempt that reached the PIN check is audited with its source and
        // outcome, failed PIN attempts and a spent shell budget included. A typo in
        // an extra or a missing PIN compared nothing and changed nothing.
        if (code != null && !code.startsWith("unknown-extra") && !code.equals("pin-required")) {
            try {
                backend.auditShell(method, STATUS_OK.equals(result.status()) ? code : "error:" + code);
            } catch (RuntimeException ignored) {
                // Best effort; never fails the command or logs anything sensitive.
            }
        }
        return result;
    }

    private static Result pinThen(Map<String, String> args, Set<String> known, Backend backend,
                                  AuthorizedAction action) {
        Result unknown = unknownExtra(args, known);
        if (unknown != null) {
            return unknown;
        }
        String pin = args.get(EXTRA_PIN);
        if (pin == null || pin.isEmpty()) {
            return Result.error("pin-required");
        }
        ShellPinGuard.Charge charge = backend.chargeShellAttempt();
        if (charge == ShellPinGuard.Charge.EXHAUSTED) {
            return Result.error("shell-locked");
        }
        if (charge != ShellPinGuard.Charge.CHARGED) {
            return Result.error("shell-attempt-not-charged");
        }
        AdminPinStore.Verification verification = backend.verify(pin);
        if (verification == null || verification.status() == null) {
            return Result.error("verify-failed");
        }
        switch (verification.status()) {
            case SUCCESS -> {
                if (verification.recoveryGrant() != null) {
                    // A recovery code is not the PIN; it only resets the PIN on the device.
                    return Result.error("pin-mismatch");
                }
            }
            case INVALID -> {
                return Result.error("pin-mismatch");
            }
            case LOCKED -> {
                return Result.error("pin-locked").put(KEY_REMAINING_MILLIS, verification.remainingMillis());
            }
            case NOT_CONFIGURED -> {
                backend.refundShellAttempt();
                return Result.error("pin-not-configured");
            }
            default -> {
                return Result.error("verify-failed");
            }
        }
        backend.clearShellAttempts();
        AdminAuthority authority = backend.issueAuthority(verification);
        if (authority == null) {
            return Result.error("admin-authentication-required");
        }
        try {
            return action.run(authority);
        } finally {
            if (authority instanceof AutoCloseable closeable) {
                try {
                    closeable.close();
                } catch (Exception ignored) {
                    // ShellPin.close() cannot fail.
                }
            }
        }
    }

    // ------------------------------------------------------------------ bundle

    static Bundle toBundle(Result result) {
        Bundle bundle = new Bundle();
        for (Map.Entry<String, Object> entry : result.values.entrySet()) {
            if (entry.getValue() instanceof Long number) {
                bundle.putLong(entry.getKey(), number);
            } else {
                bundle.putString(entry.getKey(), String.valueOf(entry.getValue()));
            }
        }
        return bundle;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs,
                        String sortOrder) {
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

    static class AndroidBackend implements Backend {
        private final Context context;

        AndroidBackend(Context context) {
            this.context = context;
        }

        @Override
        public boolean isBridgeDisabled() {
            return ShellPinGuard.isDisabled(context);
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
        public AdminPinStore.Verification verify(String pin) {
            return AdminPinStore.verifyWithoutGrant(context, pin);
        }

        @Override
        public AdminAuthority issueAuthority(AdminPinStore.Verification verification) {
            return AdminAuthority.ShellPin.fromVerifiedPin(context, verification);
        }

        @Override
        public KioskConfigStore.Settings readKiosk() {
            return KioskConfigStore.read(context);
        }

        @Override
        public KioskPresentation readPresentation() {
            return KioskConfigStore.readPresentation(context);
        }

        @Override
        public KioskController.Result configure(KioskConfig config, KioskPresentation presentation,
                                                boolean keepLocked, AdminAuthority authority,
                                                Consumer<Boolean> done) {
            return KioskController.requestReconfigure(context, config, presentation, keepLocked, authority, done);
        }

        @Override
        public void auditShell(String method, String outcome) {
            com.example.lockdowndpc.policy.AuditLog.append(context,
                    com.example.lockdowndpc.policy.AuditEvent.SHELL_COMMAND,
                    context.getString(com.example.lockdowndpc.R.string.audit_shell_command, method, outcome));
        }

        @Override
        public String lockTaskMode() {
            android.app.ActivityManager manager = context.getSystemService(android.app.ActivityManager.class);
            if (manager == null) {
                return "unknown";
            }
            return switch (manager.getLockTaskModeState()) {
                case android.app.ActivityManager.LOCK_TASK_MODE_LOCKED -> "locked";
                case android.app.ActivityManager.LOCK_TASK_MODE_PINNED -> "pinned";
                case android.app.ActivityManager.LOCK_TASK_MODE_NONE -> "none";
                default -> "unknown";
            };
        }

        @Override
        public KioskController.Result present(KioskPresentation presentation, AdminAuthority authority,
                                              Consumer<Boolean> done) {
            return KioskController.requestPresentation(context, presentation, authority, done);
        }

        @Override
        public KioskController.Result clear(AdminAuthority authority, Consumer<Boolean> done) {
            return KioskController.requestClear(context, authority, done);
        }

        @Override
        public KioskController.Result enter(AdminAuthority authority, Consumer<Boolean> done) {
            return KioskController.requestEnter(context, authority, done);
        }

        @Override
        public KioskController.Result exit(AdminAuthority authority, Consumer<Boolean> done) {
            return KioskController.requestExit(context, authority, done);
        }

        @Override
        public String saveApps(LocalPolicyDocument.AppsPlan apps, AdminAuthority authority) {
            // All or nothing: the writer snapshots both stores and restores them
            // when any of the three writes fails.
            if (!AuthorizedPolicyWriter.setAppSection(context, authority, apps.mode, apps.selection,
                    apps.playCompatibility, apps.systemSelection)) {
                return "apps:save-failed";
            }
            com.example.lockdowndpc.policy.AuditLog.append(context,
                    com.example.lockdowndpc.policy.AuditEvent.POLICY_ALLOWLIST_SAVED,
                    context.getString(com.example.lockdowndpc.R.string.audit_apps_saved));
            return null;
        }

        @Override
        public String saveFilter(LocalPolicyDocument.FilterPlan filter, AdminAuthority authority) {
            if (!AuthorizedPolicyWriter.setFamilyFilter(context, authority, filter.familyDns)) {
                return "filter:save-failed";
            }
            if (filter.tailscale != null && filter.familyDns.enabled()
                    && !AuthorizedPolicyWriter.setDnsOnlyHomeFilter(context, authority, filter.tailscale)) {
                // A different home filter is configured: change it in the console.
                return "filter:tailscale-route-refused";
            }
            return null;
        }

        @Override
        public String saveProfile(boolean light, AdminAuthority authority) {
            return AuthorizedPolicyWriter.setLightProfile(context, authority, light) ? null : "profile:save-failed";
        }

        @Override
        public String setProtection(boolean on, AdminAuthority authority) {
            if (!AdminAuthority.permitsLocalOrShell(context, authority)) {
                return "protection:refused";
            }
            LockdownPolicyController.PolicyResult result = PolicyReconciliationCoordinator.callOnPolicyThread(
                    () -> on ? LockdownPolicyController.apply(context) : LockdownPolicyController.pause(context));
            if (!result.deviceOwner() || !result.applied()) {
                return on ? "protection:apply-failed" : "protection:pause-failed";
            }
            // The console's own audit lines for apply and pause.
            AuditLog.append(context, on ? AuditEvent.POLICY_APPLIED : AuditEvent.POLICY_PAUSED,
                    context.getString(on ? R.string.audit_apply : R.string.audit_pause));
            return null;
        }

        @Override
        public String saveHomeFilter(LocalPolicySettings.HomeFilterPlan plan, AdminAuthority authority) {
            if (!(authority instanceof AdminAuthority.ShellPin shell)) {
                return "homeFilter:refused";
            }
            try {
                // The console's controller: it audits the change and runs the pass itself.
                shell.onPolicyThread(() -> switch (plan.op) {
                    case ENABLE -> HomeFilterController.enable(context, authority, plan.target.config(),
                            plan.target.ca());
                    case INSTALL_CA -> HomeFilterController.installCa(context, authority, plan.target.ca());
                    case REMOVE_CA -> HomeFilterController.removeCa(context, authority);
                    case DISABLE -> HomeFilterController.disable(context, authority);
                });
                return null;
            } catch (HomeFilterController.FilterTeardownRefusedException refused) {
                return "homeFilter:teardown-refused";
            } catch (UnsupportedOperationException unsupported) {
                return "homeFilter:sdk-unsupported";
            } catch (RuntimeException failed) {
                return "homeFilter:" + ShellPinProvider.safeErrorCode(failed);
            }
        }

        @Override
        public String saveControls(Map<SystemPolicyControl, Boolean> controls, AdminAuthority authority) {
            for (Map.Entry<SystemPolicyControl, Boolean> entry : controls.entrySet()) {
                if (!AuthorizedPolicyWriter.setSystemControl(context, authority, entry.getKey(), entry.getValue())) {
                    return "systemControls:save-failed:" + entry.getKey().storageKey();
                }
                // The console's own audit line for the same change.
                AuditLog.append(context, AuditEvent.SYSTEM_POLICY_CHANGED,
                        context.getString(R.string.audit_system_policy_changed,
                                entry.getKey().storageKey() + "=" + entry.getValue()));
            }
            return null;
        }

        @Override
        public String savePins(Map<String, Set<String>> pins, AdminAuthority authority) {
            for (Map.Entry<String, Set<String>> entry : pins.entrySet()) {
                try {
                    if (!AuthorizedPolicyWriter.setManagementCertificatePins(
                            context, authority, entry.getKey(), entry.getValue())) {
                        return "managementPins:save-failed";
                    }
                } catch (IllegalArgumentException notManagement) {
                    return "managementPins:not-management-package";
                }
                AuditLog.append(context, entry.getValue().isEmpty()
                                ? AuditEvent.MANAGEMENT_PIN_REMOVED : AuditEvent.MANAGEMENT_PIN_ADDED,
                        context.getString(R.string.audit_management_pins_set,
                                entry.getKey(), entry.getValue().size()));
            }
            return null;
        }

        @Override
        public String saveUpdateWindow(SystemUpdateWindow.Window window, AdminAuthority authority) {
            // The store audits the new window itself.
            return AuthorizedPolicyWriter.setSystemUpdateWindow(context, authority, window)
                    ? null : "systemUpdateWindow:save-failed";
        }

        @Override
        public String saveFrpAccounts(List<String> accounts, AdminAuthority authority) {
            return AuthorizedPolicyWriter.setFactoryResetProtectionAccounts(context, authority, accounts)
                    ? null : "frp:save-failed";
        }

        @Override
        public String saveSchedule(boolean enabled, AdminAuthority authority) {
            // The console's controller: same session rule, audit and pass.
            ScheduleController.Result result = ScheduleController.setEnabled(context, authority, enabled);
            return result.outcome().status() == ScheduleChange.Status.SAVED
                    ? null : "schedule:" + result.outcome().status().name().toLowerCase(java.util.Locale.ROOT);
        }

        @Override
        public String saveExemptions(BuiltInBlockExemptions.Settings exemptions, AdminAuthority authority) {
            if (!(authority instanceof AdminAuthority.ShellPin shell)) {
                return "builtInExemptions:refused";
            }
            BuiltInExemptionsController.Outcome outcome = BuiltInExemptionsController.change(
                    context, shell, current -> exemptions, "local-policy-document");
            return switch (outcome.status()) {
                case APPLIED, UNCHANGED -> null;
                default -> "builtInExemptions:" + outcome.status().name().toLowerCase(java.util.Locale.ROOT);
            };
        }

        @Override
        public String saveSetupDeferHides(boolean defer, AdminAuthority authority) {
            return AuthorizedPolicyWriter.setSetupDeferHides(context, authority, defer) ? null : "setup:save-failed";
        }

        @Override
        public String saveWifi(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi, AdminAuthority authority) {
            java.util.List<String> codes = AuthorizedPolicyWriter.setWifiNetworks(context, authority, wifi);
            return codes.isEmpty() ? null : codes.get(0);
        }

        @Override
        public java.util.List<String> saveWifiCodes(com.example.lockdowndpc.wifi.WifiPolicyPlan wifi,
                                                    AdminAuthority authority) {
            return AuthorizedPolicyWriter.setWifiNetworks(context, authority, wifi);
        }

        @Override
        public java.util.List<String> passWarnings() {
            return com.example.lockdowndpc.wifi.WifiNetworks.setupKept(context)
                    ? java.util.List.of(com.example.lockdowndpc.wifi.SetupNetworkGuard.KEPT_NETWORK_OWNER)
                    : java.util.List.of();
        }

        @Override
        public String saveLocale(String locale, AdminAuthority authority) {
            if (!AdminAuthority.permitsLocalOrShell(context, authority)) {
                return "locale:refused";
            }
            return LocalPolicySettings.applyLocale(context, locale) ? null : "locale:unverified";
        }

        @Override
        public boolean allowlistConfigured() {
            return AllowedAppsStore.isAllowlistConfigured(context);
        }

        @Override
        public boolean lightProfile() {
            return com.example.lockdowndpc.policy.LightProfileStore.isEnabled(context);
        }

        @Override
        public SessionClearResult clearSession() {
            // SessionClear needs the main thread (WebView storage); the shell call waits for it.
            java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.atomic.AtomicBoolean cleared = new java.util.concurrent.atomic.AtomicBoolean();
            new android.os.Handler(android.os.Looper.getMainLooper()).post(() -> {
                try {
                    com.example.lockdowndpc.classroom.SessionClear.clear(context,
                            com.example.lockdowndpc.classroom.SessionClear.TRIGGER_SHELL, success -> {
                                cleared.set(success);
                                done.countDown();
                            });
                } catch (RuntimeException failed) {
                    done.countDown();
                }
            });
            try {
                if (!done.await(15, java.util.concurrent.TimeUnit.SECONDS)) {
                    return SessionClearResult.TIMED_OUT;
                }
                return cleared.get() ? SessionClearResult.CLEARED : SessionClearResult.FAILED;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return SessionClearResult.FAILED;
            }
        }

        @Override
        public boolean lockScreen() {
            android.app.admin.DevicePolicyManager dpm =
                    context.getSystemService(android.app.admin.DevicePolicyManager.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) {
                return false;
            }
            dpm.lockNow();
            return true;
        }

        @Override
        public String healthReport() {
            return com.example.lockdowndpc.health.DeviceHealthReport.export(
                    com.example.lockdowndpc.health.DeviceHealthCollector.read(context), System.currentTimeMillis());
        }

        @Override
        public String auditText() {
            return AuditLog.formatted(context);
        }

        @Override
        public String checkForUpdate() {
            return com.example.lockdowndpc.updates.SecureUpdateManager.INSTANCE.checkNow(context).name();
        }

        @Override
        public String[] maintenance(Set<String> capabilities, long minutes, boolean cancel) {
            return com.example.lockdowndpc.maintenance.ShellMaintenance.run(context, capabilities, minutes, cancel);
        }

        @Override
        public List<String> saveClassroom(LocalPolicyDocument.ClassroomPlan classroom, AdminAuthority authority) {
            return com.example.lockdowndpc.policy.ClassroomSection.save(context, classroom, authority);
        }

        @Override
        public String deviceName() {
            return com.example.lockdowndpc.policy.ClassroomStore.readDeviceName(context);
        }

        @Override
        public boolean reconcileApps(Consumer<Boolean> done) {
            if (!AllowedAppsStore.isProtectionEnabled(context)) {
                return false;
            }
            PolicyReconciliationCoordinator.reconcileAsyncVerified(context, "local-policy-document", done);
            return true;
        }

        @Override
        public FrpState frpState() {
            return new FrpState(
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readLastOutcome(context).name(),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readAccounts(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.isConfirmed(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readOnDevice(context),
                    com.example.lockdowndpc.policy.FactoryResetProtectionStore.readLastDetail(context));
        }

        @Override
        public boolean saveFrp(List<String> accounts, AdminAuthority authority) {
            return AuthorizedPolicyWriter.setFactoryResetProtectionAccounts(context, authority, accounts);
        }

        @Override
        public boolean confirmFrp(List<String> accounts, AdminAuthority authority) {
            return AuthorizedPolicyWriter.confirmFactoryResetProtectionAccounts(context, authority, accounts);
        }

        @Override
        public void startHost() {
            if (KioskConfigStore.readState(context) != KioskState.ACTIVE) {
                return;
            }
            // A device owner may start activities from the background.
            Intent home = new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_HOME)
                    .setComponent(new ComponentName(context.getPackageName(),
                            "com.example.lockdowndpc.kiosk.KioskHostActivity"))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
            context.startActivity(home);
        }

        @Override
        public boolean protectionEnabled() {
            return AllowedAppsStore.isProtectionEnabled(context);
        }

        @Override
        public String policyError() {
            return AllowedAppsStore.getPolicyError(context);
        }

        @Override
        public List<String> readBack() {
            return KioskController.readBackForStatus(context);
        }

        @Override
        public String exportPolicy() {
            return LocalPolicyDocument.export(context);
        }

        @Override
        public int wifiNetworksOutsideDocument() {
            int outside = 0;
            for (com.example.lockdowndpc.wifi.WifiNetworkStore.Entry entry
                    : com.example.lockdowndpc.wifi.WifiNetworkStore.read(context)) {
                if (entry.source() != com.example.lockdowndpc.wifi.WifiNetworkStore.Source.POLICY) {
                    outside++;
                }
            }
            return outside;
        }

        @Override
        public LocalPolicyDocument.Checked checkPolicy(byte[] json) {
            return LocalPolicyDocument.check(context, json);
        }
    }
}
