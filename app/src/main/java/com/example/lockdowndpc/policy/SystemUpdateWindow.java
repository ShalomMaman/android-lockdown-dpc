package com.example.lockdowndpc.policy;

import android.app.admin.DevicePolicyManager;
import android.app.admin.SystemUpdatePolicy;
import android.content.ComponentName;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The window in which Android may install an operating-system update.
 *
 * <p>A device owner can set a windowed install policy
 * ({@link SystemUpdatePolicy#createWindowedInstallPolicy}). The platform then
 * installs pending OTAs only inside the daily window. The default is 02:00–04:00
 * local time, when school tablets sit on chargers and nobody is using them. A
 * window may cross midnight (for example 23:00–01:00). Times are minutes after
 * local midnight, 0–1439, as the platform defines them.
 *
 * <p>This class is the pure decision plus a thin {@link Gateway}. The pass writes
 * the window and reads it back. A mismatch makes the pass unverified.
 */
public final class SystemUpdateWindow {
    public static final int MINUTES_PER_DAY = 24 * 60;
    public static final Window DEFAULT = new Window(2 * 60, 4 * 60);

    private static final Pattern TEXT = Pattern.compile("([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])");

    private SystemUpdateWindow() {}

    /** A daily install window in minutes after local midnight. */
    public record Window(int startMinutes, int endMinutes) {
        public Window {
            if (startMinutes < 0 || startMinutes >= MINUTES_PER_DAY
                    || endMinutes < 0 || endMinutes >= MINUTES_PER_DAY) {
                throw new IllegalArgumentException("Window times must be 0 to 1439 minutes after midnight");
            }
            if (startMinutes == endMinutes) {
                throw new IllegalArgumentException("A window needs different start and end times");
            }
        }

        /** {@code HH:MM-HH:MM}, the format the provisioning tool and the export use. */
        public String text() {
            return String.format(Locale.ROOT, "%02d:%02d-%02d:%02d",
                    startMinutes / 60, startMinutes % 60, endMinutes / 60, endMinutes % 60);
        }

        public boolean crossesMidnight() {
            return endMinutes < startMinutes;
        }
    }

    /** Parses {@code HH:MM-HH:MM} (24-hour). */
    public static Window parse(String raw) {
        Matcher match = raw == null ? null : TEXT.matcher(raw.trim());
        if (match == null || !match.matches()) {
            throw new IllegalArgumentException("Expected HH:MM-HH:MM");
        }
        return new Window(
                Integer.parseInt(match.group(1)) * 60 + Integer.parseInt(match.group(2)),
                Integer.parseInt(match.group(3)) * 60 + Integer.parseInt(match.group(4)));
    }

    public enum Outcome { NOT_APPLIED, APPLIED, FAILED }

    public record Result(Outcome outcome, String detail) {
        public boolean faultsProtection() {
            return outcome == Outcome.FAILED;
        }
    }

    /** What the device reports. {@code windowed} is false for any other policy type, or none. */
    public record Observed(boolean windowed, int startMinutes, int endMinutes) {}

    public interface Gateway {
        void write(Window window);

        Observed read();
    }

    /** Writes the window and reads it back. */
    public static Result reconcile(Window window, Gateway gateway) {
        Window wanted = window == null ? DEFAULT : window;
        try {
            gateway.write(wanted);
            Observed after = gateway.read();
            if (after != null && after.windowed()
                    && after.startMinutes() == wanted.startMinutes()
                    && after.endMinutes() == wanted.endMinutes()) {
                return new Result(Outcome.APPLIED, wanted.text());
            }
            return new Result(Outcome.FAILED, "readback-mismatch");
        } catch (RuntimeException failure) {
            return new Result(Outcome.FAILED, failure.getClass().getSimpleName().toLowerCase(Locale.ROOT));
        }
    }

    public static Gateway android(DevicePolicyManager dpm, ComponentName admin) {
        return new Gateway() {
            @Override
            public void write(Window window) {
                dpm.setSystemUpdatePolicy(admin, SystemUpdatePolicy.createWindowedInstallPolicy(
                        window.startMinutes(), window.endMinutes()));
            }

            @Override
            public Observed read() {
                SystemUpdatePolicy policy = dpm.getSystemUpdatePolicy();
                if (policy == null || policy.getPolicyType() != SystemUpdatePolicy.TYPE_INSTALL_WINDOWED) {
                    return new Observed(false, -1, -1);
                }
                return new Observed(true, policy.getInstallWindowStart(), policy.getInstallWindowEnd());
            }
        };
    }
}
