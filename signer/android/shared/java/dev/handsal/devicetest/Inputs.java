package dev.handsal.devicetest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The JSON objects the tests give the signer. The signer reads canonical JSON only (members in order, no spaces), and
 * every value here is one that needs no escaping. The values themselves are the caller's: run.json owns those of the
 * guided run.
 */
public final class Inputs {
    private Inputs() { }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String plain(String value) {
        if (value.indexOf('"') >= 0 || value.indexOf('\\') >= 0 || value.chars().anyMatch(c -> c < 0x20)) {
            throw new IllegalArgumentException("a value that needs escaping: " + value);
        }
        return value;
    }

    public static byte[] keygen(String label, String person) {
        return utf8("{\"label\":\"" + plain(label) + "\",\"person\":\"" + plain(person) + "\"}");
    }

    /** A person statement (ACT-15) on {@code decision}. */
    public static byte[] sign(String action, String consumer, String subject, String decision, String expiresInSeconds) {
        return utf8("{\"attachments\":{\"decision_b64\":\"" + Base64.getEncoder().encodeToString(utf8(decision))
                + "\"},\"draft\":{\"body\":{\"action\":\"" + plain(action) + "\",\"consumer\":\"" + plain(consumer)
                + "\",\"subject\":\"" + plain(subject) + "\"},\"expires_in_s\":\"" + plain(expiresInSeconds)
                + "\",\"method\":\"local:handsal.person.decision\"}}");
    }

    public static byte[] agree(String context, String x, String y) {
        return utf8("{\"context\":\"" + plain(context) + "\",\"peer\":{\"x\":\"" + plain(x) + "\",\"y\":\"" + plain(y)
                + "\"}}");
    }
}
