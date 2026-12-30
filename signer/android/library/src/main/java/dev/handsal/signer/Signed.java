package dev.handsal.signer;

/** The answer of {@code sign} (SG-06). */
public final class Signed {
    public final String jws;
    public final String receiptId;

    Signed(String jws, String receiptId) {
        this.jws = jws;
        this.receiptId = receiptId;
    }
}
