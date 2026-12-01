package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.lockdowndpc.kiosk.KioskOfflineState.Action;
import com.example.lockdowndpc.kiosk.KioskOfflineState.Phase;
import com.example.lockdowndpc.kiosk.KioskOfflineState.Reason;

import org.junit.Test;

/** The "no internet" state machine: every failure ends on the message, every way back reloads. */
public class KioskOfflineStateTest {

    private static KioskOfflineState loading() {
        KioskOfflineState state = new KioskOfflineState();
        assertEquals(Action.LOAD, state.start(true));
        assertEquals(Phase.LOADING, state.phase());
        return state;
    }

    @Test
    public void startingWithoutANetworkShowsTheMessageWithoutLoading() {
        KioskOfflineState state = new KioskOfflineState();
        assertEquals(Action.SHOW_OFFLINE, state.start(false));
        assertEquals(Phase.OFFLINE, state.phase());
        assertEquals(Reason.NO_NETWORK, state.reason());
        // Tapping "try again" without a network keeps the message.
        assertEquals(Action.NONE, state.retryRequested(false));
        assertEquals(KioskOfflineState.NO_NETWORK_POLL_MILLIS, state.retryDelayMillis());
        // The network returns: one retry, then content hides the message.
        assertEquals(Action.RETRY, state.networkAvailable());
        assertEquals(Phase.LOADING, state.phase());
        assertEquals(Action.HIDE_OFFLINE, state.contentVisible());
        assertEquals(Phase.VISIBLE, state.phase());
    }

    @Test
    public void aMainFrameErrorShowsTheMessageAndTheErrorPageNeverReplacesIt() {
        KioskOfflineState state = loading();
        assertEquals(Action.SHOW_OFFLINE, state.mainFrameError());
        assertEquals(Reason.LOAD_FAILED, state.reason());
        // The WebView's own error page starts and finishes underneath: ignored.
        assertEquals(Action.NONE, state.pageStarted());
        assertEquals(Action.NONE, state.contentVisible());
        assertEquals(Action.NONE, state.pageFinished());
        assertTrue(state.offline());
        // A second error while offline changes nothing.
        assertEquals(Action.NONE, state.mainFrameError());
    }

    @Test
    public void aMainFrameErrorWithoutANetworkSaysSo() {
        KioskOfflineState state = loading();
        assertEquals(Action.SHOW_OFFLINE, state.networkLost());
        assertEquals(Reason.NO_NETWORK, state.reason());
    }

    @Test
    public void aMissedNetworkCallbackDoesNotStrandTheMessage() {
        KioskOfflineState state = new KioskOfflineState();
        state.start(false);
        // No networkAvailable() ever arrives; the poll or a tap sees the live network.
        assertEquals(Action.RETRY, state.retryRequested(true));
        assertEquals(Phase.LOADING, state.phase());
    }

    @Test
    public void losingTheNetworkWhileTheSiteFailsUpdatesTheReason() {
        KioskOfflineState state = loading();
        state.mainFrameHttpError(502);
        assertEquals(Action.SHOW_OFFLINE, state.networkLost());
        assertEquals(Reason.NO_NETWORK, state.reason());
        assertEquals(Action.NONE, state.networkLost());
    }

    @Test
    public void onlyServerErrorsOnTheMainFrameCount() {
        KioskOfflineState state = loading();
        assertEquals(Action.NONE, state.mainFrameHttpError(404));
        assertEquals(Action.NONE, state.mainFrameHttpError(401));
        assertEquals(Phase.LOADING, state.phase());
        assertEquals(Action.SHOW_OFFLINE, state.mainFrameHttpError(503));
        assertEquals(Reason.HTTP_ERROR, state.reason());
    }

    @Test
    public void aLoadThatShowsNothingTimesOutButAVisiblePageDoesNot() {
        KioskOfflineState state = loading();
        assertEquals(Action.SHOW_OFFLINE, state.timeout());
        assertEquals(Reason.TIMEOUT, state.reason());

        KioskOfflineState visible = loading();
        assertEquals(Action.HIDE_OFFLINE, visible.contentVisible());
        assertEquals(Action.NONE, visible.timeout());
        assertEquals(Phase.VISIBLE, visible.phase());
    }

    @Test
    public void losingTheNetworkUnderAVisiblePageKeepsThePage() {
        KioskOfflineState state = loading();
        state.contentVisible();
        assertEquals(Action.NONE, state.networkLost());
        assertEquals(Phase.VISIBLE, state.phase());
        assertFalse(state.networkAvailable() == Action.RETRY);
    }

    @Test
    public void aFailingSiteWithANetworkBacksOffUpToAMinute() {
        KioskOfflineState state = loading();
        state.mainFrameError();
        assertEquals(5_000L, state.retryDelayMillis());
        long[] expected = {10_000L, 20_000L, 40_000L, 60_000L, 60_000L};
        for (long delay : expected) {
            assertEquals(Action.RETRY, state.retryRequested(true));
            state.pageStarted();
            assertEquals(Action.SHOW_OFFLINE, state.mainFrameError());
            assertEquals(delay, state.retryDelayMillis());
        }
        // Success resets the backoff.
        state.retryRequested(true);
        state.contentVisible();
        state.pageStarted();
        state.mainFrameError();
        assertEquals(5_000L, state.retryDelayMillis());
    }

    @Test
    public void eventsBeforeAnyLoadOrAfterStopDoNothing() {
        KioskOfflineState state = new KioskOfflineState();
        assertEquals(Action.NONE, state.mainFrameError());
        assertEquals(Action.NONE, state.mainFrameHttpError(500));
        assertEquals(Action.NONE, state.timeout());
        assertEquals(Action.NONE, state.retryRequested(true));
        KioskOfflineState stopped = loading();
        stopped.stop();
        assertEquals(Phase.IDLE, stopped.phase());
        assertEquals(Action.NONE, stopped.mainFrameError());
    }
}
