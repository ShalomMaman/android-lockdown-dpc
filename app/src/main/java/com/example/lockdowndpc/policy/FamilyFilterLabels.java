package com.example.lockdowndpc.policy;

import android.content.Context;

import androidx.annotation.StringRes;

import com.example.lockdowndpc.R;

/** Localized text for the light family filter. Every outcome has English and Hebrew text. */
public final class FamilyFilterLabels {
    private FamilyFilterLabels() {}

    @StringRes
    public static int status(FamilyFilter.Outcome outcome) {
        return switch (outcome) {
            case NOT_CONFIGURED -> R.string.family_filter_status_off;
            case APPLIED -> R.string.family_filter_status_on;
            case CLEARED -> R.string.family_filter_status_cleared;
            case THROUGH_MAC -> R.string.family_filter_status_through_mac;
            case SUPERSEDED_BY_HOME_FILTER -> R.string.family_filter_status_superseded;
            case UNSUPPORTED -> R.string.family_filter_status_unsupported;
            case FAILED -> R.string.family_filter_status_failed;
        };
    }

    /** The profile line for the console. */
    public static String profileText(Context context, boolean light) {
        return context.getString(light ? R.string.light_profile_on : R.string.light_profile_off);
    }

    /** The watchdog line for the console, given the Mac watch state and the outage choice. */
    @StringRes
    public static int macWatch(MacDnsWatch.State state, FamilyFilter.OnMacDown onMacDown) {
        return switch (state) {
            case UP -> R.string.mac_dns_up;
            case DOWN -> onMacDown == FamilyFilter.OnMacDown.FALLBACK
                    ? R.string.mac_dns_down_fallback : R.string.mac_dns_down_closed;
            case UNFILTERED -> R.string.mac_dns_unfiltered;
            case UNKNOWN -> R.string.mac_dns_unknown;
        };
    }

    /** The full console status: profile, filter outcome and, through the Mac, the watchdog. */
    public static String consoleText(Context context) {
        StringBuilder text = new StringBuilder(profileText(context, LightProfileStore.isEnabled(context)))
                .append('\n').append(FamilyFilterStore.readStatusText(context));
        FamilyFilter.Settings settings = FamilyFilterStore.read(context);
        if (settings.enabled() && settings.throughMac()) {
            text.append('\n').append(context.getString(macWatch(MacDnsWatch.readState(context), settings.onMacDown())));
        }
        return text.toString();
    }

    /** The detail is a hostname (APPLIED) or a locale-neutral code (FAILED), isolated left to right. */
    public static String statusText(Context context, FamilyFilter.Outcome outcome, String detail) {
        return switch (outcome) {
            case APPLIED, FAILED -> context.getString(status(outcome),
                    FactoryResetProtectionLabels.isolate(detail == null ? "" : detail));
            default -> context.getString(status(outcome));
        };
    }
}
