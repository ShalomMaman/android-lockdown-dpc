package com.example.lockdowndpc.kiosk;

import com.example.lockdowndpc.classroom.SchoolHours;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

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

    /**
     * The packages lock task must no longer permit after {@code after} is
     * written: every configured tile and every package the previous allowlist
     * held, minus the new allowlist and this app. Read back after a closing,
     * so a write that did not take is caught rather than assumed.
     *
     * @param before the previous allowlist; null when unreadable (the tiles are still checked)
     */
    public static Set<String> withdrawn(String[] before, Collection<String> tiles,
                                        Collection<String> after, String ownPackage) {
        Set<String> gone = new LinkedHashSet<>();
        if (tiles != null) {
            gone.addAll(tiles);
        }
        if (before != null) {
            for (String packageName : before) {
                if (packageName != null) {
                    gone.add(packageName);
                }
            }
        }
        gone.removeAll(after);
        gone.remove(ownPackage);
        return gone;
    }

    /**
     * The configured tiles an opening did not put in lock task: compared with
     * the configured list, not the filtered one written, so a tile dropped
     * before the write (withheld or refused) keeps the opening's retry armed,
     * as the status readback reports it missing. Empty while the tiles are
     * closed.
     *
     * @param written the allowlist written and read back
     */
    public static List<String> notOpened(Collection<String> configured, Collection<String> written, boolean closed) {
        if (closed || configured == null) {
            return List.of();
        }
        List<String> missing = new java.util.ArrayList<>();
        for (String packageName : configured) {
            if (packageName != null && (written == null || !written.contains(packageName))) {
                missing.add(packageName);
            }
        }
        return List.copyOf(missing);
    }

    /**
     * Whether a closing that is not yet confirmed holds back starting the
     * host. Only when lock task is LOCKED to Device Guard alone, and then for
     * a screen that is off or another Device Guard screen (not the kiosk host)
     * in front. A host still on the sites is always brought to its resting
     * screen. Holding back never confirms the closing.
     */
    public static boolean hostStartDeferred(boolean lockedToDeviceGuardOnly, boolean interactive,
                                            boolean ownScreenInFront, boolean hostInFront) {
        return lockedToDeviceGuardOnly && (!interactive || (ownScreenInFront && !hostInFront));
    }
}
