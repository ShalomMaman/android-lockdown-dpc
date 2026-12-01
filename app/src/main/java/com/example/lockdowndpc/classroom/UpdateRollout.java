package com.example.lockdowndpc.classroom;

/**
 * Staged updates on the signed update channel: which ring this tablet is in.
 *
 * <ul>
 *   <li>{@link Ring#PILOT} installs a verified version as soon as it sees it.</li>
 *   <li>{@link Ring#GENERAL}, the default, installs it only once it has been
 *       published for at least {@link #delayHours()} (default 24), so a bad
 *       release reaches the pilot tablets first.</li>
 * </ul>
 *
 * <p>"Published" is the signed envelope's own {@code issuedAt}: a field already
 * inside the payload the update key signs, so the delay rests on nothing the
 * network can change. A refreshed envelope for the same {@code versionCode}
 * is re-signed with a later {@code issuedAt}; the device keeps the earliest one
 * it verified for that version, so a metadata refresh never restarts the delay.
 *
 * <p>The ring only decides <em>when</em>. It runs after the signature, package,
 * version-floor and expiry checks and before the download; the APK hash, the
 * archive's package, version and signer checks are unchanged.
 */
public record UpdateRollout(Ring ring, int delayHours) {

    public enum Ring {
        PILOT("pilot"), GENERAL("general");

        public final String wire;

        Ring(String wire) {
            this.wire = wire;
        }

        /** @throws IllegalArgumentException {@code update-ring-invalid} */
        public static Ring fromWire(String value) {
            for (Ring ring : values()) {
                if (ring.wire.equals(value)) {
                    return ring;
                }
            }
            throw new IllegalArgumentException("update-ring-invalid");
        }
    }

    /** Two weeks: long enough for any pilot, short enough that a fleet never silently stops updating. */
    public static final int MAX_DELAY_HOURS = 336;
    public static final int DEFAULT_DELAY_HOURS = 24;
    public static final UpdateRollout DEFAULT = new UpdateRollout(Ring.GENERAL, DEFAULT_DELAY_HOURS);

    public UpdateRollout {
        if (ring == null) {
            throw new IllegalArgumentException("update-ring-invalid");
        }
        if (delayHours < 0 || delayHours > MAX_DELAY_HOURS) {
            throw new IllegalArgumentException("update-delay-invalid");
        }
    }

    /** Epoch seconds from which a version published at {@code publishedAtSeconds} may install here. */
    public long eligibleAtSeconds(long publishedAtSeconds) {
        return ring == Ring.PILOT ? publishedAtSeconds : publishedAtSeconds + delayHours * 3_600L;
    }

    /**
     * When {@code versionCode} was published, as far as this device can prove:
     * the earliest verified {@code issuedAt} it has seen for that version.
     *
     * @param storedVersionCode   the version the stored sighting is for, or -1
     * @param storedPublishedAt   that sighting's {@code issuedAt}, or 0
     */
    public static long publishedAt(long storedVersionCode, long storedPublishedAt,
                                   long versionCode, long issuedAtSeconds) {
        return storedVersionCode == versionCode && storedPublishedAt > 0
                ? Math.min(storedPublishedAt, issuedAtSeconds)
                : issuedAtSeconds;
    }
}
