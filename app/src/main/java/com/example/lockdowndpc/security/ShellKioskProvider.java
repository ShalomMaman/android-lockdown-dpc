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
import android.os.Process;

import com.example.lockdowndpc.kiosk.KioskConfig;
import com.example.lockdowndpc.kiosk.KioskConfigStore;
import com.example.lockdowndpc.kiosk.KioskController;
import com.example.lockdowndpc.kiosk.KioskMode;
import com.example.lockdowndpc.kiosk.KioskSite;
import com.example.lockdowndpc.kiosk.KioskSites;
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState;
import com.example.lockdowndpc.policy.AdminAuthority;
import com.example.lockdowndpc.policy.AllowedAppsStore;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shell-only {@link ContentProvider} that configures and locks the kiosk over an
 * authorized ADB connection, without driving the on-device console.
 *
 * <p>Same caller gate as {@link ShellPinProvider}: only {@link Process#SHELL_UID}
 * (UID 2000) is served; every other UID, including root, is refused on entry.
 *
 * <p>Every method that changes the kiosk needs the administrator PIN in the
 * {@code pin} extra. It is checked by the same {@link AdminPinStore} lockout as
 * the on-device prompt and charged against the shell-only attempt budget of
 * {@link ShellPinGuard}, shared with the PIN bridge, so the two shell providers
 * together can never push the on-device lockout into a penalty. A match opens
 * no console session: it issues an {@link AdminAuthority.ShellPin} that permits
 * this one kiosk change and is closed before the call returns. The change then
 * goes through {@link KioskController}, so validation
 * ({@code KioskConfigValidator}), the state machine, the authorized writer and
 * the audit log are exactly the console's. When the PIN bridge is switched off
 * ({@code shellpin disable}) this provider is off too.
 *
 * <p>Results carry {@code status=ok|error} and a {@code code}. The PIN is never
 * echoed, logged or stored.
 */
public final class ShellKioskProvider extends ContentProvider {
    static final String METHOD_STATUS = "status";
    static final String METHOD_SET_MULTI_SITE = "set-multi-site";
    static final String METHOD_LOCK = "lock";
    static final String METHOD_UNLOCK = "unlock";

    static final String EXTRA_PIN = "pin";
    static final String EXTRA_LOCK = "lock";
    static final String EXTRA_EXTRA_ORIGINS = "extra-origins";
    static final String EXTRA_EXTRA_ORIGINS_B64 = "extra-origins-b64";
    static final String SUFFIX_B64 = "-b64";

    static final String KEY_STATUS = "status";
    static final String KEY_CODE = "code";
    static final String KEY_ERRORS = "errors";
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

    static final String STATUS_OK = "ok";
    static final String STATUS_ERROR = "error";

    /** How long a change waits for the serialized policy pass to verify it. */
    static final long POLICY_PASS_TIMEOUT_SECONDS = 30;

    private static final Pattern SITE_KEY = Pattern.compile("^site([0-9]+)-(label|url)(-b64)?$");

    /** The device side, replaced in tests. */
    interface Backend {
        boolean isBridgeDisabled();

        ShellPinGuard.Charge chargeShellAttempt();

        void clearShellAttempts();

        void refundShellAttempt();

        AdminPinStore.Verification verify(String pin);

        /** A kiosk authority for a plain PIN match, or null. */
        AdminAuthority issueAuthority(AdminPinStore.Verification verification);

        KioskController.Result configure(KioskConfig config, AdminAuthority authority, Consumer<Boolean> done);

        KioskController.Result enter(AdminAuthority authority, Consumer<Boolean> done);

        KioskController.Result exit(AdminAuthority authority, Consumer<Boolean> done);

        KioskConfigStore.Settings read();

        /** Waits for a policy pass; null on timeout. */
        default Boolean await(CountDownLatch latch, AtomicBoolean verified) {
            try {
                return latch.await(POLICY_PASS_TIMEOUT_SECONDS, TimeUnit.SECONDS) ? verified.get() : null;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return null;
            }
        }

        default void startHost() {}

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
    }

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

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    @SuppressLint("InlinedApi")
    public Bundle call(String method, String arg, Bundle extras) {
        if (Binder.getCallingUid() != Process.SHELL_UID) {
            return toBundle(Result.error("refused-caller"));
        }
        try {
            Context context = getContext();
            if (context == null) {
                return toBundle(Result.error("context-unavailable"));
            }
            Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
            return toBundle(handleCall(Binder.getCallingUid(), method, strings(extras), new AndroidBackend(app)));
        } catch (RuntimeException exception) {
            return toBundle(Result.error(ShellPinProvider.safeErrorCode(exception)));
        }
    }

    /** The string and boolean extras, as strings; nothing else is read. */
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
            switch (method) {
                case METHOD_STATUS, METHOD_SET_MULTI_SITE, METHOD_LOCK, METHOD_UNLOCK -> { }
                default -> {
                    return Result.error("unknown-method");
                }
            }
            if (backend.isBridgeDisabled()) {
                return Result.error("disabled");
            }
            return switch (method) {
                case METHOD_STATUS -> status(backend);
                case METHOD_SET_MULTI_SITE -> setMultiSite(args, backend);
                case METHOD_LOCK -> withPin(args, Set.of(EXTRA_PIN), backend,
                        authority -> lock(authority, backend));
                case METHOD_UNLOCK -> withPin(args, Set.of(EXTRA_PIN), backend,
                        authority -> unlock(authority, backend));
                default -> Result.error("unknown-method");
            };
        } catch (RuntimeException exception) {
            return Result.error(ShellPinProvider.safeErrorCode(exception));
        }
    }

    // ------------------------------------------------------------------ status

    static Result status(Backend backend) {
        KioskConfigStore.Settings settings = backend.read();
        Result result = Result.ok("status");
        describe(result, settings);
        result.put(KEY_PROTECTION, backend.protectionEnabled() ? "enabled" : "paused");
        String policyError = backend.policyError();
        if (policyError != null && !policyError.isEmpty()) {
            result.put(KEY_POLICY_ERROR, policyError);
        }
        List<String> readBack = backend.readBack();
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
                result.put("site" + index + "-label-b64", Base64.getEncoder()
                        .encodeToString(site.label().getBytes(StandardCharsets.UTF_8)));
                result.put("site" + index + "-url", site.url());
                index++;
            }
            result.put(KEY_EXTRA_ORIGINS, String.join(",", config.extraOrigins()));
        }
        if (!settings.faultReason().isEmpty()) {
            result.put(KEY_FAULT, settings.faultReason());
        }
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
        boolean lockAfter = "true".equals(lockValue);
        KioskConfig config = KioskConfig.multiSite(parsed.sites, parsed.extraOrigins);
        return withPin(args, parsed.knownKeys, backend, authority -> {
            Waiter configured = new Waiter();
            KioskController.Result result = backend.configure(config, authority, configured);
            if (!result.allowed() && !isSuccessReason(result.reason())) {
                return refused(result);
            }
            Boolean verified = backend.await(configured.latch, configured.verified);
            if (!lockAfter) {
                return finish(result, verified, "configured", backend);
            }
            Result locked = lock(authority, backend);
            if (STATUS_OK.equals(locked.status())) {
                locked.values.put(KEY_CODE, "configured-and-locked");
            }
            return locked;
        });
    }

    /** What the extras describe: up to {@link KioskSites#MAX_SITES} tiles and the extra origins. */
    static final class Parsed {
        final List<KioskSite> sites = new ArrayList<>();
        final List<String> extraOrigins = new ArrayList<>();
        final java.util.HashSet<String> knownKeys = new java.util.HashSet<>(Set.of(EXTRA_PIN, EXTRA_LOCK,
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

    // --------------------------------------------------------------- lock/unlock

    static Result lock(AdminAuthority authority, Backend backend) {
        Waiter entered = new Waiter();
        KioskController.Result result = backend.enter(authority, entered);
        if (!result.allowed() && !isSuccessReason(result.reason())) {
            return refused(result);
        }
        Boolean verified = backend.await(entered.latch, entered.verified);
        // Bring the kiosk host forward, which enters lock task on the configured
        // profile, as pressing HOME after the console's activation does.
        String hostError = null;
        try {
            backend.startHost();
        } catch (RuntimeException exception) {
            hostError = "host-start:" + exception.getClass().getSimpleName();
        }
        Result finished = finish(result, verified, "locked", backend);
        if (hostError != null) {
            finished.put("host", hostError);
        }
        return finished;
    }

    static Result unlock(AdminAuthority authority, Backend backend) {
        if (!KioskConfigStore.isContainmentState(backend.read().state())) {
            Result result = Result.ok("already-unlocked");
            describe(result, backend.read());
            return result;
        }
        Waiter exited = new Waiter();
        KioskController.Result result = backend.exit(authority, exited);
        if (!result.allowed() && !isSuccessReason(result.reason())) {
            return refused(result);
        }
        return finish(result, backend.await(exited.latch, exited.verified), "unlocked", backend);
    }

    /** The console treats these reasons as "recorded", even when a device step was unconfirmed. */
    private static boolean isSuccessReason(String reason) {
        return "configured".equals(reason) || "entered".equals(reason) || "exited".equals(reason);
    }

    private static Result refused(KioskController.Result result) {
        Result refused = Result.error(result.reason() == null ? "refused" : result.reason());
        if (!result.errors().isEmpty()) {
            refused.put(KEY_ERRORS, String.join(",", result.errors()));
        }
        return refused;
    }

    /**
     * Reports what the device did. A change that was recorded but not confirmed
     * by the device is an error with {@code code=unverified}, exactly as the
     * console refuses to show it as a success.
     */
    private static Result finish(KioskController.Result result, Boolean verified, String code, Backend backend) {
        boolean applied = result.allowed();
        Result out = applied && Boolean.TRUE.equals(verified)
                ? Result.ok(code)
                : Result.error(verified == null ? "policy-pass-timeout" : "unverified");
        out.put(KEY_VERIFIED, verified == null ? "timeout" : String.valueOf(verified && applied));
        if (!result.errors().isEmpty()) {
            out.put(KEY_ERRORS, String.join(",", result.errors()));
        }
        describe(out, backend.read());
        return out;
    }

    /** Receives the policy-pass verdict a kiosk request reports once. */
    static final class Waiter implements Consumer<Boolean> {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicBoolean verified = new AtomicBoolean(false);

        @Override
        public void accept(Boolean value) {
            verified.set(Boolean.TRUE.equals(value));
            latch.countDown();
        }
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
    static Result withPin(Map<String, String> args, Set<String> known, Backend backend, AuthorizedAction action) {
        for (String key : args.keySet()) {
            if (!known.contains(key)) {
                return Result.error("unknown-extra:" + key);
            }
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
        throw new UnsupportedOperationException("ShellKioskProvider supports call() only");
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("ShellKioskProvider supports call() only");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("ShellKioskProvider supports call() only");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("ShellKioskProvider supports call() only");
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
        public KioskController.Result configure(KioskConfig config, AdminAuthority authority,
                                                Consumer<Boolean> done) {
            return KioskController.requestConfigure(context, config, authority, done);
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
        public KioskConfigStore.Settings read() {
            return KioskConfigStore.read(context);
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
    }
}
