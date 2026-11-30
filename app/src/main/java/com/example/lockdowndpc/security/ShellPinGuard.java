package com.example.lockdowndpc.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

/**
 * State that belongs to the ADB shell PIN bridge only, kept apart from the
 * on-device PIN lockout.
 *
 * <ul>
 *   <li>A small budget of PIN comparisons for the shell path. Each comparison
 *   is charged on disk before it runs. Once the budget is spent, the shell can
 *   no longer compare PINs until the administrator unlocks on the device, so
 *   the shell can never push the shared on-device lockout into a penalty on
 *   its own.</li>
 *   <li>A persistent switch that turns the bridge off after provisioning. Only
 *   an administrator session opened on the device can turn it back on.</li>
 * </ul>
 */
final class ShellPinGuard {
    private static final String TAG = "ShellPinGuard";
    private static final String PREFS = "shell_pin_bridge";
    private static final String KEY_FAILURES = "failures";
    private static final String KEY_DISABLED = "disabled";

    /**
     * Below {@link PinLockoutPolicy#FIRST_PENALTY_FAILURE}, so shell attempts
     * alone never start an on-device penalty.
     */
    static final int SHELL_ATTEMPT_LIMIT = 3;

    enum Charge { CHARGED, EXHAUSTED, UNAVAILABLE }

    private ShellPinGuard() {
    }

    static synchronized Charge charge(Context context) {
        SharedPreferences prefs = prefs(context);
        int used;
        try {
            used = prefs.getInt(KEY_FAILURES, 0);
        } catch (RuntimeException unreadable) {
            return Charge.EXHAUSTED;
        }
        if (used < 0 || used >= SHELL_ATTEMPT_LIMIT) {
            return Charge.EXHAUSTED;
        }
        try {
            return prefs.edit().putInt(KEY_FAILURES, used + 1).commit()
                    ? Charge.CHARGED
                    : Charge.UNAVAILABLE;
        } catch (RuntimeException exception) {
            return Charge.UNAVAILABLE;
        }
    }

    /** Returns an attempt that provably compared nothing (no PIN was configured). */
    static synchronized void refund(Context context) {
        try {
            SharedPreferences prefs = prefs(context);
            int used = prefs.getInt(KEY_FAILURES, 0);
            if (used > 0 && !prefs.edit().putInt(KEY_FAILURES, used - 1).commit()) {
                Log.w(TAG, "Could not refund a shell attempt");
            }
        } catch (RuntimeException exception) {
            Log.w(TAG, "Could not refund a shell attempt", exception);
        }
    }

    /** Called after a correct PIN, from the shell or on the device. Best effort. */
    static synchronized void clear(Context context) {
        try {
            SharedPreferences prefs = prefs(context);
            if (prefs.getInt(KEY_FAILURES, 0) != 0 && !prefs.edit().putInt(KEY_FAILURES, 0).commit()) {
                Log.w(TAG, "Could not reset the shell attempt budget");
            }
        } catch (RuntimeException exception) {
            Log.w(TAG, "Could not reset the shell attempt budget", exception);
        }
    }

    static synchronized boolean isDisabled(Context context) {
        try {
            return prefs(context).getBoolean(KEY_DISABLED, false);
        } catch (RuntimeException unreadable) {
            // Fail closed: an unreadable switch keeps the bridge off.
            return true;
        }
    }

    /** Returns true only when the new state is on disk. */
    static synchronized boolean setDisabled(Context context, boolean disabled) {
        try {
            SharedPreferences.Editor editor = prefs(context).edit().putBoolean(KEY_DISABLED, disabled);
            if (!disabled) {
                editor.putInt(KEY_FAILURES, 0);
            }
            return editor.commit();
        } catch (RuntimeException exception) {
            return false;
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
