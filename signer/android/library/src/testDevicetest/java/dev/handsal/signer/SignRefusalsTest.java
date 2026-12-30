package dev.handsal.signer;

import static dev.handsal.signer.Rig.refused;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** No test here reaches more than five prompts together: the limit is the process's. */
public class SignRefusalsTest {
    /** One folder for the life of the class: the process's prompt lock is in the folder of its first call. */
    @ClassRule public static final TemporaryFolder FOLDERS = new TemporaryFolder();

    private File root() {
        try {
            return FOLDERS.newFolder();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test public void eachRefusalOfThePersonAndTheMachineKeepsItsCodeAndSignsNothing() {
        Rig rig = new Rig(root());
        rig.keygen();
        byte[] input = Rig.personInput("ruling-1");

        rig.person.openRefusal = new Refusal("no_display");
        refused("no_display", rig.bridge().sign(input));
        rig.person.openRefusal = null;

        rig.person.canAuthenticate = android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED;
        rig.person.shown.clear();
        refused("biometric_unavailable", rig.bridge().sign(input));
        assertTrue("nothing is shown to a person who cannot be asked", rig.person.shown.isEmpty());
        rig.person.canAuthenticate = 0;

        rig.person.showRefusal = new Refusal("no_display");
        refused("no_display", rig.bridge().sign(input));
        rig.person.showRefusal = null;

        rig.person.confirmRefusal = new Refusal("user_cancel");
        refused("user_cancel", rig.bridge().sign(input));
        rig.person.confirmRefusal = null;
        assertTrue("no prompt without the confirmation", rig.person.prompts.isEmpty());

        rig.person.promptRefusal = new Refusal("biometric_unavailable");
        refused("biometric_unavailable", rig.bridge().sign(input));
        assertEquals(1, rig.person.prompts.size());
        assertEquals("close", rig.person.log.get(rig.person.log.size() - 1));
    }

    @Test public void aSecondSignWhileThePersonReadsIsPromptRefusedAndShowsNothing() throws Exception {
        Rig rig = new Rig(root());
        rig.keygen();
        rig.person.reading = new CountDownLatch(1);
        rig.person.release = new CountDownLatch(1);
        AtomicReference<Answer<Signed>> first = new AtomicReference<>();
        Thread open = new Thread(() -> first.set(rig.bridge().sign(Rig.personInput("ruling-1"))));
        open.start();
        assertTrue(rig.person.reading.await(30, TimeUnit.SECONDS));
        int shown = rig.person.shown.size();
        refused("prompt_refused", rig.bridge().sign(Rig.personInput("ruling-2")));
        assertEquals(shown, rig.person.shown.size());
        rig.person.release.countDown();
        open.join(30_000);
        Rig.value(first.get());
    }

    /** What the platform throws and nobody names is `internal`, and the cause reaches the caller. */
    @Test public void anUnexpectedExceptionIsInternalWithItsCause() {
        Rig rig = new Rig(root());
        rig.keygen();
        rig.person.fault = new IllegalStateException("sensor driver");
        Answer<Signed> answer = rig.bridge().sign(Rig.personInput("ruling-1"));
        refused("internal", answer);
        assertSame(rig.person.fault, answer.cause());
        assertNotNull(answer.cause());
    }

    @Test public void aSignatureThatDoesNotVerifyWithTheBoundKeyIsNeverHandedOut() {
        Rig rig = new Rig(root());
        rig.keygen();
        rig.store.signsWithAnotherKey = true;
        refused("internal", rig.bridge().sign(Rig.personInput("ruling-1")));
        assertEquals("the person was asked: the signature was made and then thrown away", 1, rig.person.prompts.size());
    }

    @Test public void theUiThreadIsRefusedBeforeAnything() {
        Rig rig = new Rig(root());
        rig.person.uiThread = true;
        try {
            rig.bridge().version();
            fail();
        } catch (IllegalStateException expected) {
            assertTrue(rig.person.log.isEmpty());
        }
    }

    @Test public void theVersionListsTheCurrentProfileLast() {
        Version version = Rig.value(new Rig(root()).bridge().version());
        assertEquals("test-sw-p256", version.keyClass);
        assertEquals("handsal-sign-rust", version.implementation);
        assertEquals(version.spec, version.profiles.get(version.profiles.size() - 1));
    }
}
