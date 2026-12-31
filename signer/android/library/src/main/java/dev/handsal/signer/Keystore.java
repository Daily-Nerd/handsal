package dev.handsal.signer;

import android.security.keystore.KeyProperties;
import java.security.Signature;

/** What the signer asks of the platform key store, and no more. No private key ever leaves it. */
interface Keystore {
    enum Level { STRONGBOX, TRUSTED_ENVIRONMENT, SOFTWARE, UNKNOWN }

    /** What the store says about a key it holds. */
    final class Facts {
        static final int STRONG_BIOMETRIC = KeyProperties.AUTH_BIOMETRIC_STRONG;

        Level level = Level.UNKNOWN;
        boolean generatedInside;
        boolean userAuthRequired;
        /** The {@code KeyProperties.AUTH_*} bits that unlock the key. */
        int authTypes;
        /** How long one authentication lasts; 0 is for one operation. */
        int authSeconds;
        boolean authEnforcedByHardware;
        boolean invalidatedByEnrollment;
    }

    final class Failure extends Exception {
        enum Kind { STRONGBOX_UNAVAILABLE, INVALIDATED, NO_KEY, OTHER }

        final Kind kind;

        Failure(Kind kind, Throwable cause) {
            super(kind.name(), cause);
            this.kind = kind;
        }
    }

    boolean hasStrongBox();

    /** A P-256 signing key: a strong biometric for each use, gone when a biometric is enrolled. */
    void generateSigning(String alias, boolean strongBox) throws Failure;

    /** A P-256 key for agreement, with no authentication (KC-09). */
    void generateAgreement(String alias, boolean strongBox) throws Failure;

    boolean contains(String alias) throws Failure;

    /** The public key as {@code 0x04 || x || y}. */
    byte[] publicPoint(String alias) throws Failure;

    Facts facts(String alias) throws Failure;

    /** A signature operation, not yet authorized by anyone. */
    Signature initSign(String alias) throws Failure;

    /** The shared secret with {@code peer}. */
    byte[] ecdh(String alias, byte[] peer) throws Failure;

    void delete(String alias) throws Failure;
}
