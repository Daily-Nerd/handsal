package dev.handsal.signer;

import android.view.MotionEvent;
import java.util.function.BooleanSupplier;

/**
 * The state of one screen, apart from the view that draws it: what text it holds, whether that text is on screen and
 * was seen to its ends, and what the person decided. The first decision stands.
 */
final class ScreenSession {
    private final StringBuilder text = new StringBuilder();
    private int revision;
    private int onScreen;
    private boolean bottom;
    private boolean right;
    private boolean lost;
    /** {@code null} while undecided, empty when confirmed, else the SG-08 code. */
    private String decision;

    synchronized int append(String more) {
        text.append(more);
        // what was seen was not this text
        bottom = false;
        right = false;
        return ++revision;
    }

    synchronized String text() {
        return text.toString();
    }

    synchronized int revision() {
        return revision;
    }

    synchronized void presented(int shown) {
        if (!lost && shown == revision) {
            onScreen = shown;
            notifyAll();
        }
    }

    synchronized boolean awaitPresented(int wanted, long millis) {
        long end = System.nanoTime() + millis * 1_000_000;
        try {
            for (long left = millis; onScreen < wanted && !lost && left > 0; left = (end - System.nanoTime()) / 1_000_000) {
                wait(left);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            lost();
        }
        return !lost && onScreen >= wanted;
    }

    /** The view says its end was on screen: the last line, the end of the longest one, or both. */
    synchronized void reached(boolean lastLine, boolean longestEnd) {
        if (onScreen == revision) {
            bottom |= lastLine;
            right |= longestEnd;
        }
    }

    /**
     * The view is about to draw. Its text counts as shown only when the person could see that draw: the window has the
     * focus, the text is laid out, and it is the whole of what was to be shown.
     */
    synchronized void drawn(boolean focused, boolean laidOut, String view, boolean lastLine, boolean longestEnd) {
        if (focused && laidOut && text.toString().equals(view)) {
            presented(revision);
            reached(lastLine, longestEnd);
        }
    }

    synchronized boolean canConfirm() {
        return decision == null && revision > 0 && onScreen == revision && bottom && right;
    }

    synchronized boolean confirm() {
        if (!canConfirm()) {
            return false;
        }
        decide("");
        return true;
    }

    /** The person said no. */
    synchronized void cancel() {
        decide("user_cancel");
    }

    /** The view is gone or was never there: the person cannot see the text (SG-07). */
    synchronized void lost() {
        lost = true;
        decide("no_display");
        notifyAll();
    }

    synchronized boolean isLost() {
        return lost;
    }

    private void decide(String code) {
        if (decision == null) {
            decision = code;
            notifyAll();
        }
    }

    synchronized void awaitDecision() throws Refusal {
        try {
            while (decision == null) {
                wait();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            lost();
        }
        if (!decision.isEmpty()) {
            throw new Refusal(decision);
        }
    }

    /** A touch of the view: swallowed when another window covers this one, else delivered. */
    boolean touch(int motionFlags, BooleanSupplier deliver) {
        return covered(motionFlags) || deliver.getAsBoolean();
    }

    /** Whether another window covers any part of this one where the touch happened. */
    static boolean covered(int motionFlags) {
        return (motionFlags & (MotionEvent.FLAG_WINDOW_IS_OBSCURED | MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) != 0;
    }
}
