package com.example.lockdowndpc.policy;

import android.content.Context;

import androidx.annotation.StringRes;

import com.example.lockdowndpc.R;

/**
 * Localized text for factory reset protection. Every {@link FactoryResetProtection.Outcome}
 * maps to a string resource that exists in English and Hebrew. The stable audit code
 * ({@code policy.frp.*}) stays locale-neutral. Only the human sentence is translated.
 */
public final class FactoryResetProtectionLabels {
    private FactoryResetProtectionLabels() {}

    @StringRes
    public static int status(FactoryResetProtection.Outcome outcome) {
        return switch (outcome) {
            case NOT_CONFIGURED -> R.string.frp_status_not_configured;
            case AWAITING_CONFIRMATION -> R.string.frp_status_awaiting;
            case APPLIED -> R.string.frp_status_applied;
            case CLEARED -> R.string.frp_status_cleared;
            case UNSUPPORTED -> R.string.frp_status_unsupported;
            case FAILED -> R.string.frp_status_failed;
        };
    }

    /**
     * The status sentence. {@code accounts} fills the APPLIED count. {@code detail}
     * is a locale-neutral code that fills FAILED (or the pending IDs for
     * AWAITING_CONFIRMATION), wrapped in Unicode isolates so it
     * keeps its own direction inside a Hebrew sentence.
     */
    public static String statusText(Context context, FactoryResetProtection.Outcome outcome,
                                    int accounts, String detail) {
        return switch (outcome) {
            case APPLIED -> context.getString(status(outcome), accounts);
            case FAILED, AWAITING_CONFIRMATION -> context.getString(status(outcome), isolate(detail));
            default -> context.getString(status(outcome));
        };
    }

    // Built from code points so no bidi control character appears in source
    // (lint BidiSpoofing). U+2066 LEFT-TO-RIGHT ISOLATE, U+2069 POP DIRECTIONAL ISOLATE.
    private static final String LRI = new String(Character.toChars(0x2066));
    private static final String PDI = new String(Character.toChars(0x2069));

    /** Wraps a left-to-right code so it keeps its own direction inside a Hebrew sentence. */
    public static String isolate(String code) {
        return code == null || code.isEmpty() ? "" : LRI + code + PDI;
    }
}
