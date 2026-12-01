package com.example.lockdowndpc.kiosk;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Decides whether a {@link KioskConfig} may be armed or entered.
 *
 * <p>Pure by design: every rule below is a JVM test, so "kiosk refused to start
 * because the target was uninstalled" is proven without a device.
 */
public final class KioskConfigValidator {

    private static final Pattern PACKAGE_NAME = Pattern.compile(
            "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$"
    );

    private KioskConfigValidator() {}

    /**
     * What the device reports about one app-tile package; {@code null} when it
     * cannot be resolved. The Android side is {@code KioskController::resolveTarget},
     * the same resolver, and so the same refusal rule, as a single-app target.
     */
    @FunctionalInterface
    public interface AppResolver {
        KioskAppTarget resolve(String packageName);
    }

    /**
     * @param normalizedSiteUrl normalized target URL for {@link KioskMode#SINGLE_SITE},
     *                          otherwise {@code ""}
     * @param origin            containment origin for single-site, otherwise {@code null}
     * @param sites             the normalized tiles and containment set of a valid
     *                          {@link KioskMode#MULTI_SITE} kiosk, otherwise {@code null}
     */
    public record Validation(
            boolean valid,
            List<String> errors,
            String normalizedSiteUrl,
            KioskOrigin origin,
            KioskSites.Normalized sites
    ) {
        public Validation {
            errors = List.copyOf(errors);
            if (valid && !errors.isEmpty()) {
                throw new IllegalArgumentException("A valid kiosk configuration cannot carry errors");
            }
        }

        public Validation(boolean valid, List<String> errors, String normalizedSiteUrl, KioskOrigin origin) {
            this(valid, errors, normalizedSiteUrl, origin, null);
        }

        /**
         * Every origin the kiosk WebView may navigate to: the single-site origin,
         * or the multi-site containment set. Empty when nothing is allowed.
         */
        public List<KioskOrigin> allowedOrigins() {
            if (sites != null) {
                return sites.allowedOrigins();
            }
            return origin == null ? List.of() : List.of(origin);
        }
    }

    /**
     * Shape-only validation of app tiles: every app tile is checked for its
     * form, never against the device. Only for normalizing input before the
     * controller validates it again with {@link #validate(KioskConfig, KioskAppTarget, AppResolver)}.
     *
     * @param target resolved device state for the configured package; may be
     *               {@code null} for modes that do not use an app target
     */
    public static Validation validate(KioskConfig config, KioskAppTarget target) {
        return validate(config, target, null);
    }

    /**
     * @param target      resolved device state for the configured package; may be
     *                    {@code null} for modes that do not use an app target
     * @param appResolver resolves each app tile of a multi-site kiosk against the
     *                    device; {@code null} checks their shape only
     */
    public static Validation validate(KioskConfig config, KioskAppTarget target, AppResolver appResolver) {
        List<String> errors = new ArrayList<>();
        if (config == null) {
            return new Validation(false, List.of("missing-config"), "", null);
        }

        switch (config.mode()) {
            case OFF -> {
                return new Validation(true, List.of(), "", null);
            }
            case SINGLE_APP -> {
                validateAppTarget(config, target, errors);
                return new Validation(errors.isEmpty(), errors, "", null);
            }
            case SINGLE_SITE -> {
                KioskUrl.Result normalized = KioskUrl.normalize(config.siteUrl());
                if (!normalized.ok()) {
                    errors.add("site:" + normalized.error());
                    return new Validation(false, errors, "", null);
                }
                return new Validation(
                        true,
                        List.of(),
                        normalized.value().url(),
                        normalized.value().origin()
                );
            }
            case MULTI_SITE -> {
                KioskSites.Result sites = KioskSites.normalize(
                        config.sites(), config.extraOrigins(), config.apps());
                if (!sites.ok()) {
                    return new Validation(false, sites.errors(), "", null);
                }
                if (appResolver != null) {
                    for (KioskApp app : sites.value().apps()) {
                        List<String> appErrors = new ArrayList<>();
                        checkTarget(app.packageName(), appResolver.resolve(app.packageName()), appErrors);
                        for (String error : appErrors) {
                            String code = error.replace("target:", "app:");
                            if (!errors.contains(code)) {
                                errors.add(code);
                            }
                        }
                    }
                    if (!errors.isEmpty()) {
                        return new Validation(false, errors, "", null);
                    }
                }
                return new Validation(true, List.of(), "", null, sites.value());
            }
            default -> {
                return new Validation(false, List.of("unknown-mode"), "", null);
            }
        }
    }

    private static void validateAppTarget(
            KioskConfig config,
            KioskAppTarget target,
            List<String> errors
    ) {
        checkTarget(config.targetPackage(), target, errors);
    }

    /**
     * The single-app target rule, shared with app tiles: an app tile must be
     * exactly as acceptable as a pinned app, because lock task permits it the
     * same way.
     */
    private static void checkTarget(String packageName, KioskAppTarget target, List<String> errors) {
        if (packageName.isEmpty()) {
            errors.add("target:not-selected");
            return;
        }
        if (!PACKAGE_NAME.matcher(packageName).matches()) {
            errors.add("target:invalid-package-name");
            return;
        }
        if (target == null) {
            errors.add("target:unresolved");
            return;
        }
        if (!packageName.equals(target.packageName())) {
            // The resolver must answer about the package that was selected; a
            // mismatch means the selection was substituted somewhere.
            errors.add("target:selection-mismatch");
            return;
        }
        if (target.deviceGuardItself()) {
            errors.add("target:is-device-guard");
        }
        if (target.essentialSystemComponent()) {
            errors.add("target:essential-system-component");
        }
        if (!target.installed()) {
            errors.add("target:not-installed");
        }
        if (!target.enabled()) {
            errors.add("target:not-enabled");
        }
        if (!target.launchable()) {
            errors.add("target:not-launchable");
        }
    }
}
