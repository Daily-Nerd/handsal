package dev.handsal.signer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.view.MotionEvent;
import org.junit.Test;

public class ScreenSessionTest {
    private final ScreenSession session = new ScreenSession();

    private static String decision(ScreenSession session) {
        try {
            session.awaitDecision();
            return "confirmed";
        } catch (Refusal refusal) {
            return refusal.code;
        }
    }

    private int presented(String text) {
        int revision = session.append(text);
        session.presented(revision);
        return revision;
    }

    @Test public void theTextIsKeptAsGiven() {
        session.append("a\n  b\t\n");
        session.append("Signing as alice\n");
        assertEquals("a\n  b\t\nSigning as alice\n", session.text());
    }

    @Test public void confirmIsOfferedOnlyWhenTheWholeTextWasOnScreen() {
        presented("text\n");
        assertFalse(session.confirm());
        session.reached(true, false);
        assertFalse(session.confirm());
        session.reached(false, true);
        assertTrue("both ends were seen, one after the other", session.canConfirm());
        assertTrue(session.confirm());
        assertEquals("confirmed", decision(session));
    }

    @Test public void moreTextMustBeSeenAgain() {
        presented("one\n");
        session.reached(true, true);
        int revision = session.append("two\n");
        assertFalse(session.canConfirm());
        session.reached(true, true);
        assertFalse("not on screen yet", session.confirm());
        session.presented(revision);
        assertFalse("the ends seen were those of the shorter text", session.canConfirm());
        session.reached(true, true);
        assertTrue(session.confirm());
    }

    @Test public void theFirstDecisionStands() {
        presented("text\n");
        session.reached(true, true);
        session.cancel();
        session.lost();
        assertFalse(session.confirm());
        assertEquals("user_cancel", decision(session));
    }

    @Test public void aViewThatIsLostBeforeTheDecisionIsNoDisplay() {
        presented("text\n");
        session.lost();
        session.cancel();
        assertEquals("no_display", decision(session));
    }

    @Test public void aViewThatIsNeverPresentedIsNotShown() {
        int revision = session.append("text\n");
        assertFalse(session.awaitPresented(revision, 20));
        session.lost();
        session.presented(revision);
        assertFalse(session.awaitPresented(revision, 0));
    }

    @Test public void aPresentedViewIsShown() {
        int revision = presented("text\n");
        assertTrue(session.awaitPresented(revision, 0));
    }

    @Test public void aTouchThroughACoveredWindowIsDropped() {
        assertTrue(ScreenSession.covered(MotionEvent.FLAG_WINDOW_IS_OBSCURED));
        assertTrue(ScreenSession.covered(MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED));
        assertFalse(ScreenSession.covered(0));
    }
}
