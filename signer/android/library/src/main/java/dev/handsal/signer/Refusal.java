package dev.handsal.signer;

/** A refusal with its code of SG-08. */
final class Refusal extends Exception {
    final String code;

    Refusal(String code) {
        this(code, null);
    }

    Refusal(String code, Throwable cause) {
        super(code, cause);
        this.code = code;
    }
}
