package com.example.lockdowndpc.classroom;

/**
 * The administrator's free-text name for one tablet, such as a class and a
 * number. It is a label only: it grants nothing and is never compared for
 * authority. It is shown in the console header, the health report, the remote
 * status screen and the shell {@code status} output.
 *
 * <p>Plain JVM code so the console, the local policy document and the QR
 * provisioning extra share one rule, and {@code tools/provisioning_payload.py}
 * mirrors it.
 */
public final class DeviceName {

    /** Code points, like the kiosk title. The schema's {@code maxLength} counts the same way. */
    public static final int MAX_LENGTH = 40;

    private DeviceName() {}

    /**
     * The stored form: stripped, or {@code ""} for no name.
     *
     * @throws IllegalArgumentException {@code device-name-too-long}, or
     *         {@code device-name-invalid} for a control or a bidirectional
     *         formatting character (the name is always isolated when shown, so an
     *         embedded override could only be used to disguise it)
     */
    public static String normalize(String raw) {
        if (raw == null) {
            return "";
        }
        String name = raw.strip();
        if (name.codePointCount(0, name.length()) > MAX_LENGTH) {
            throw new IllegalArgumentException("device-name-too-long");
        }
        if (name.codePoints().anyMatch(DeviceName::forbidden)) {
            throw new IllegalArgumentException("device-name-invalid");
        }
        return name;
    }

    /** Whether {@code raw} would be accepted by {@link #normalize}. */
    public static boolean valid(String raw) {
        try {
            normalize(raw);
            return true;
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private static boolean forbidden(int codePoint) {
        return Character.isISOControl(codePoint)
                || codePoint == 0x2028 || codePoint == 0x2029
                || (codePoint >= 0x202A && codePoint <= 0x202E)
                || (codePoint >= 0x2066 && codePoint <= 0x2069)
                || codePoint == 0x200E || codePoint == 0x200F || codePoint == 0x061C
                || codePoint == 0xFEFF;
    }
}
