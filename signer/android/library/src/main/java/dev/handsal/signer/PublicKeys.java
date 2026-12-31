package dev.handsal.signer;

/** The answer of {@code keygen} and {@code pubkey} (SG-03). The points are {@code 0x04 || x || y}. */
public final class PublicKeys {
    public final String keyClass;
    public final String kid;
    public final byte[] sign;
    public final byte[] agree;

    PublicKeys(String keyClass, String kid, byte[] sign, byte[] agree) {
        this.keyClass = keyClass;
        this.kid = kid;
        this.sign = sign;
        this.agree = agree;
    }
}
