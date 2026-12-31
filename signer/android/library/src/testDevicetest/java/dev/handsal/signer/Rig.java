package dev.handsal.signer;

import dev.handsal.devicetest.Inputs;
import static org.junit.Assert.assertEquals;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** The signer over the real core and the real C binding, with the phone faked. */
final class Rig {
    final FakeKeystore store = new FakeKeystore();
    final FakePerson person = new FakePerson();
    final File directory;

    Rig(File directory) {
        this.directory = directory;
    }

    Bridge bridge() {
        return new Bridge(store, person, person, directory);
    }

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static <T> T value(Answer<T> answer) {
        if (answer.cause() != null) {
            throw new AssertionError(answer.cause());
        }
        assertEquals("refused: " + answer.refusal() + ", unavailable: " + answer.unavailable(), true, answer.answered());
        return answer.value();
    }

    static void refused(String code, Answer<?> answer) {
        assertEquals(code, answer.refusal());
    }

    PublicKeys keygen() {
        return value(bridge().keygen(utf8("{\"label\":\"phone\",\"person\":\"alice\"}")));
    }

    static byte[] personInput(String subject) {
        return Inputs.sign("ratify ruling", "notes", subject, "ratify", "3600");
    }

    static byte[] agreeInput(String context, String x, String y) {
        return Inputs.agree(context, x, y);
    }

    static byte[] base64url(String text) {
        return Base64.getUrlDecoder().decode(text);
    }
}
