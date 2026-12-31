package dev.handsal.signer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.view.MotionEvent;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

/** What the render view decides about a touch and about a draw; the view only passes what it measured. */
public class ScreenRulesTest {
    private final ScreenSession session = new ScreenSession();

    @Test public void aTouchThroughACoveredWindowIsSwallowedAndNeverDelivered() {
        AtomicInteger delivered = new AtomicInteger();
        for (int covered : new int[] {MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED}) {
            assertTrue(session.touch(covered, () -> delivered.incrementAndGet() < 0));
        }
        assertEquals(0, delivered.get());
        // the platform's answer is passed on for a touch that is delivered
        assertFalse(session.touch(0, () -> delivered.incrementAndGet() < 0));
        assertTrue(session.touch(0, () -> delivered.incrementAndGet() > 0));
        assertEquals(2, delivered.get());
    }

    private void drawn(boolean focused, boolean laidOut, String view, boolean lastLine, boolean longestEnd) {
        session.drawn(focused, laidOut, view, lastLine, longestEnd);
    }

    @Test public void textCountsAsShownOnlyWhenADrawOfItCouldBeSeen() {
        session.append("the text\n");
        drawn(false, true, "the text\n", true, true);
        assertFalse("another window has the focus", session.canConfirm());
        drawn(true, false, "the text\n", true, true);
        assertFalse("not laid out", session.canConfirm());
        drawn(true, true, "the te", true, true);
        assertFalse("the view holds other text", session.canConfirm());
        assertFalse(session.awaitPresented(1, 0));
        drawn(true, true, "the text\n", false, true);
        assertTrue(session.awaitPresented(1, 0));
        assertFalse("the last line not reached", session.canConfirm());
        drawn(true, true, "the text\n", true, false);
        assertTrue("both ends have been on screen", session.canConfirm());
    }
}
