package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.classroom.SchoolHours;

import java.time.Instant;
import java.util.Collection;
import java.util.List;

/**
 * What school hours mean for the app tiles of a multi-site kiosk. Outside the
 * hours (and with no administrator override) the tiles are closed: lock task
 * no longer permits their packages, so an app tile that is open at closing
 * time is ended by Android and the host, with its resting screen, is in front
 * again. A tile cannot be opened again until the hours open.
 *
 * <p>Plain JVM code, so the rule is an ordinary unit test.
 */
public final class KioskSchoolHours {
    private KioskSchoolHours() {}

    /** Whether the app tiles of a kiosk in {@code mode} are closed at {@code now}. */
    public static boolean tilesClosed(KioskMode mode, SchoolHours hours, Instant now, long overrideUntilMillis) {
        return mode == KioskMode.MULTI_SITE && hours != null && hours.resting(now, overrideUntilMillis);
    }

    /** The app tiles lock task may permit: none while they are closed. */
    public static List<String> permittedTiles(List<String> tiles, boolean closed) {
        return closed ? List.of() : List.copyOf(tiles);
    }

    /**
     * Whether a new lock task allowlist takes away a package the previous one
     * permitted, other than this app's own. When it does, an app tile may be
     * open in its own lock task task, and the host is brought to the front.
     *
     * @param before the allowlist the device reported before the change; null when unreadable
     */
    public static boolean withdrawsTile(String[] before, Collection<String> after, String ownPackage) {
        if (before == null) {
            return false;
        }
        for (String packageName : before) {
            if (packageName != null && !packageName.equals(ownPackage) && !after.contains(packageName)) {
                return true;
            }
        }
        return false;
    }
}
