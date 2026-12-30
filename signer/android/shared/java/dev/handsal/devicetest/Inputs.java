package dev.handsal.devicetest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The JSON objects the tests give the signer. The signer reads canonical JSON only (members in order, no spaces), and
 * every value here is one that needs no escaping.
 */
public final class Inputs {
    public static final String ACTION = "ratify ruling";
    public static final String CONSUMER = "notes";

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

    public static String decisionBase64(String decision) {
        return Base64.getEncoder().encodeToString(utf8(decision));
    }

    /** A person statement that expires at the longest the edition allows, so that it can be verified later. */
    public static byte[] sign(String subject, String decision) {
        return utf8("{\"attachments\":{\"decision_b64\":\"" + decisionBase64(decision) + "\"},\"draft\":{\"body\":{"
                + "\"action\":\"" + ACTION + "\",\"consumer\":\"" + CONSUMER + "\",\"subject\":\"" + plain(subject)
                + "\"},\"expires_in_s\":\"2592000\",\"method\":\"local:handsal.person.decision\"}}");
    }

    public static byte[] agree(String context, String x, String y) {
        return utf8("{\"context\":\"" + plain(context) + "\",\"peer\":{\"x\":\"" + plain(x) + "\",\"y\":\"" + plain(y)
                + "\"}}");
    }
}
