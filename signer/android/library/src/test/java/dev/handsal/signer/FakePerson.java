package dev.handsal.signer;

import java.security.Signature;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/** The person in front of the screen and the sensor. One log, so a test can say what came first. */
final class FakePerson implements Screen, Biometrics {
    final List<String> log = new ArrayList<>();
    final List<String> shown = new ArrayList<>();
    final List<String> prompts = new ArrayList<>();
    final List<Signature> authorized = new ArrayList<>();
    int canAuthenticate;
    boolean uiThread;
    Refusal openRefusal;
    Refusal showRefusal;
    Refusal confirmRefusal;
    Refusal promptRefusal;
    RuntimeException fault;
    /** Set to hold the person on the confirm step: it opens, then waits to be released. */
    CountDownLatch reading;
    CountDownLatch release;

    private static void refuse(Refusal refusal) throws Refusal {
        if (refusal != null) {
            throw refusal;
        }
    }

    @Override public boolean onUiThread() {
        return uiThread;
    }

    @Override public void open() throws Refusal {
        log.add("open");
        refuse(openRefusal);
    }

    @Override public void show(String text) throws Refusal {
        log.add("show");
        refuse(showRefusal);
        shown.add(text);
    }

    @Override public void confirm() throws Refusal {
        log.add("confirm");
        if (reading != null) {
            reading.countDown();
            try {
                if (!release.await(30, java.util.concurrent.TimeUnit.SECONDS)) {
                    throw new AssertionError("never released");
                }
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        }
        refuse(confirmRefusal);
    }

    @Override public void close() {
        log.add("close");
    }

    @Override public int canAuthenticate() {
        if (fault != null) {
            throw fault;
        }
        return canAuthenticate;
    }

    @Override public Signature authenticate(Signature signature, String line) throws Refusal {
        log.add("prompt");
        prompts.add(line);
        refuse(promptRefusal);
        authorized.add(signature);
        return signature;
    }
}
