package com.example.lockdowndpc.classroom;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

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

    // Unicode space separators may pad a name. Controls and line breaks may not.
    private static final String EDGE_SPACES = " \u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
            + "\u2006\u2007\u2008\u2009\u200A\u202F\u205F\u3000";

    private static final int[] FORBIDDEN_BOUNDARIES = loadForbiddenBoundaries();

    private DeviceName() {}

    /**
     * The stored form: stripped, or {@code ""} for no name.
     *
     * @throws IllegalArgumentException {@code device-name-too-long}, or
     *         {@code device-name-invalid} for a forbidden character
     */
    public static String normalize(String raw) {
        if (raw == null) {
            return "";
        }
        int start = 0;
        int end = raw.length();
        while (start < end && EDGE_SPACES.indexOf(raw.charAt(start)) >= 0) {
            start++;
        }
        while (end > start && EDGE_SPACES.indexOf(raw.charAt(end - 1)) >= 0) {
            end--;
        }
        String name = raw.substring(start, end);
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
        // codePoints() decodes valid UTF-16 pairs and leaves lone surrogates for rejection.
        int index = Arrays.binarySearch(FORBIDDEN_BOUNDARIES, codePoint);
        int boundariesPassed = index >= 0 ? index + 1 : -index - 1;
        return boundariesPassed % 2 != 0;
    }

    private static int[] loadForbiddenBoundaries() {
        // Shared with the QR tool so Android's and Python's Unicode versions cannot disagree.
        // Refresh this table with each Android/Unicode release.
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(Objects.requireNonNull(
                DeviceName.class.getResourceAsStream("/device-name-forbidden.txt"),
                "Missing device-name-forbidden.txt"), StandardCharsets.US_ASCII))) {
            return reader.lines().map(String::trim)
                    .filter(line -> !line.isEmpty() && !line.startsWith("#"))
                    .flatMap(line -> Arrays.stream(line.split("\\s+")))
                    .mapToInt(hex -> Integer.parseInt(hex, 16))
                    .toArray();
        } catch (IOException error) {
            throw new ExceptionInInitializerError(error);
        }
    }
}
