package com.example.lockdowndpc.wifi;

import java.nio.charset.StandardCharsets;

/**
 * One Wi-Fi network the Device Owner saves: its name, its security and whether it
 * is hidden. Never its passphrase, which travels separately as a {@code char[]}
 * that the caller wipes after use ({@link #wipe}).
 *
 * <p>Platform-free, so the rules are ordinary JVM-tested code. They match what
 * Android's {@code WifiConfiguration} validation accepts, so a value refused here
 * would also be refused by the platform, with a less helpful result.
 */
public record WifiNetworkSpec(String ssid, Security security, boolean hidden) {

    /** SSIDs are at most 32 bytes on the air. */
    public static final int MAX_SSID_BYTES = 32;
    /** A WPA/WPA3 passphrase: 8 to 63 printable ASCII characters. */
    public static final int MIN_PASSPHRASE = 8;
    public static final int MAX_PASSPHRASE = 63;
    /** A raw WPA pre-shared key: 64 hexadecimal characters. */
    public static final int RAW_PSK_LENGTH = 64;

    /**
     * The security types the tools can describe. {@code WPA} is WPA/WPA2 personal
     * (PSK); Android upgrades it to WPA3 on a transition-mode access point.
     * {@code SAE} is WPA3 personal only. WEP and enterprise EAP are refused: WEP is
     * broken, and EAP needs identities and certificates nobody should put in a QR code.
     */
    public enum Security {
        NONE, WPA, SAE;

        /** The wire name, or null for anything this build does not support (WEP, EAP, ...). */
        public static Security fromWire(String value) {
            if (value == null) {
                return null;
            }
            for (Security security : values()) {
                if (security.name().equals(value)) {
                    return security;
                }
            }
            return null;
        }

        public boolean needsPassphrase() {
            return this != NONE;
        }
    }

    public WifiNetworkSpec {
        if (ssidProblem(ssid) != null) {
            throw new IllegalArgumentException("ssid");
        }
        if (security == null) {
            throw new IllegalArgumentException("security");
        }
    }

    /** Null when {@code ssid} is a usable network name, else a short code (never the value). */
    public static String ssidProblem(String ssid) {
        if (ssid == null || ssid.isEmpty()) {
            return "ssid-missing";
        }
        if (ssid.getBytes(StandardCharsets.UTF_8).length > MAX_SSID_BYTES) {
            return "ssid-too-long";
        }
        for (int index = 0; index < ssid.length(); index++) {
            char c = ssid.charAt(index);
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c < 0xA0)) {
                return "ssid-invalid";
            }
        }
        return null;
    }

    /**
     * Null when {@code secret} suits {@code security}, else a short code. The
     * passphrase is only read, never copied or echoed.
     */
    public static String passphraseProblem(Security security, char[] secret) {
        boolean present = secret != null && secret.length > 0;
        if (!security.needsPassphrase()) {
            return present ? "password-not-allowed" : null;
        }
        if (!present) {
            return "password-required";
        }
        if (security == Security.WPA && secret.length == RAW_PSK_LENGTH && isHex(secret)) {
            return null;
        }
        if (secret.length < MIN_PASSPHRASE || secret.length > MAX_PASSPHRASE) {
            return "password-length";
        }
        for (char c : secret) {
            if (c < 0x20 || c > 0x7E) {
                return "password-not-ascii";
            }
        }
        return null;
    }

    /** Whether {@code secret} is a raw 64-hex-digit PSK rather than a passphrase. */
    public static boolean isRawPsk(Security security, char[] secret) {
        return security == Security.WPA && secret != null && secret.length == RAW_PSK_LENGTH && isHex(secret);
    }

    private static boolean isHex(char[] value) {
        for (char c : value) {
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    /** Overwrites a passphrase in place; safe on null. */
    public static void wipe(char[] secret) {
        if (secret != null) {
            java.util.Arrays.fill(secret, '\0');
        }
    }
}
