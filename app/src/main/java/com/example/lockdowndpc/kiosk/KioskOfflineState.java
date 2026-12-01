package com.example.lockdowndpc.kiosk;

/**
 * The site surface's "no internet" state machine, free of Android types so it
 * can be tested exhaustively.
 *
 * <p>The rule it keeps: a student never looks at a blank or white page. Every
 * way a site load can end without visible content leads to {@link Phase#OFFLINE}
 * and the full-screen message; every way back goes through a fresh load.
 *
 * <ul>
 *   <li>Starting without a network does not load at all: {@link Reason#NO_NETWORK}.</li>
 *   <li>A main-frame error, an HTTP 5xx on the main frame, or a load that shows
 *       nothing for {@link #TIMEOUT_MILLIS}: offline with the matching reason.
 *       A 4xx page is left as the site draws it (sign-in pages answer 401 and
 *       403 with real content).</li>
 *   <li>Offline, a returning network retries at once; with a network that is
 *       up but a site that fails, retries back off from 5 s to 60 s.</li>
 *   <li>Losing the network under a page that is already visible keeps the page
 *       (the student may still be reading it) and only raises the status
 *       indicator.</li>
 *   <li>While offline, the WebView's own error page finishing is ignored, so it
 *       can never replace the message.</li>
 * </ul>
 */
final class KioskOfflineState {

    /** How long a load may show nothing before it counts as failed. */
    static final long TIMEOUT_MILLIS = 45_000L;
    private static final long[] BACKOFF_MILLIS = {5_000L, 10_000L, 20_000L, 40_000L, 60_000L};
    /** Without a network the callback retries; this is only the safety net. */
    static final long NO_NETWORK_POLL_MILLIS = 60_000L;

    enum Phase {
        /** No site load has been asked for. */
        IDLE,
        /** A load is running and nothing is visible yet. */
        LOADING,
        /** The page shows content. */
        VISIBLE,
        /** The full-screen message is up. */
        OFFLINE
    }

    enum Reason { NO_NETWORK, LOAD_FAILED, HTTP_ERROR, TIMEOUT }

    /** What the host must do after an event. */
    enum Action {
        NONE,
        /** Load the configured site (the first load). */
        LOAD,
        /** Show the full-screen message. */
        SHOW_OFFLINE,
        /** Load again; the message stays up until content is visible. */
        RETRY,
        /** Hide the message: content is visible. */
        HIDE_OFFLINE
    }

    private Phase phase = Phase.IDLE;
    private Reason reason = Reason.NO_NETWORK;
    private boolean network = true;
    private int failures;

    Phase phase() {
        return phase;
    }

    Reason reason() {
        return reason;
    }

    boolean offline() {
        return phase == Phase.OFFLINE;
    }

    /** The host is about to show a site; {@code networkAvailable} is the current default network. */
    Action start(boolean networkAvailable) {
        network = networkAvailable;
        failures = 0;
        if (!network) {
            return goOffline(Reason.NO_NETWORK);
        }
        phase = Phase.LOADING;
        return Action.LOAD;
    }

    /** The WebView started a main-frame load (including a redirect or a guard reset). */
    Action pageStarted() {
        if (phase == Phase.OFFLINE) {
            return Action.NONE;
        }
        phase = Phase.LOADING;
        return Action.NONE;
    }

    /** The page drew its first frame. */
    Action contentVisible() {
        if (phase != Phase.LOADING) {
            return Action.NONE;
        }
        phase = Phase.VISIBLE;
        failures = 0;
        return Action.HIDE_OFFLINE;
    }

    /** The main frame finished. Ignored while offline: that is the WebView's error page. */
    Action pageFinished() {
        return contentVisible();
    }

    Action mainFrameError() {
        if (phase == Phase.OFFLINE || phase == Phase.IDLE) {
            return Action.NONE;
        }
        return goOffline(network ? Reason.LOAD_FAILED : Reason.NO_NETWORK);
    }

    Action mainFrameHttpError(int status) {
        if (status < 500 || phase == Phase.OFFLINE || phase == Phase.IDLE) {
            return Action.NONE;
        }
        return goOffline(Reason.HTTP_ERROR);
    }

    /** The load watchdog fired; only a load that still shows nothing fails. */
    Action timeout() {
        if (phase != Phase.LOADING) {
            return Action.NONE;
        }
        return goOffline(network ? Reason.TIMEOUT : Reason.NO_NETWORK);
    }

    Action networkAvailable() {
        network = true;
        if (phase != Phase.OFFLINE) {
            return Action.NONE;
        }
        return retry();
    }

    Action networkLost() {
        network = false;
        if (phase == Phase.LOADING) {
            return goOffline(Reason.NO_NETWORK);
        }
        if (phase == Phase.OFFLINE && reason != Reason.NO_NETWORK) {
            // The message stays; it now says the network is gone.
            reason = Reason.NO_NETWORK;
            return Action.SHOW_OFFLINE;
        }
        return Action.NONE;
    }

    /**
     * The backoff timer fired, the student tapped "try again", or the tile was
     * opened again. {@code networkNow} is the live default network, so a missed
     * network callback never leaves the message up for good.
     */
    Action retryRequested(boolean networkNow) {
        network = networkNow;
        if (phase != Phase.OFFLINE || !network) {
            return Action.NONE;
        }
        return retry();
    }

    /** The host left the site surface. */
    void stop() {
        phase = Phase.IDLE;
        failures = 0;
    }

    /** How long to wait before the next automatic retry while offline. */
    long retryDelayMillis() {
        if (!network) {
            return NO_NETWORK_POLL_MILLIS;
        }
        return BACKOFF_MILLIS[Math.min(Math.max(failures - 1, 0), BACKOFF_MILLIS.length - 1)];
    }

    private Action retry() {
        phase = Phase.LOADING;
        return Action.RETRY;
    }

    private Action goOffline(Reason why) {
        phase = Phase.OFFLINE;
        reason = why;
        failures++;
        return Action.SHOW_OFFLINE;
    }
}
