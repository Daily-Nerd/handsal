package dev.handsal.signer;

import android.security.keystore.KeyProperties;

/** What the key store is asked to make; {@link AndroidKeystore} passes each value on. */
final class KeyPlan {
    final String curve = "secp256r1";
    final int purposes;
    final String[] digests;
    final boolean userAuthenticationRequired;
    /** 0: one authentication for one operation. */
    final int authenticationSeconds;
    /** The {@code KeyProperties.AUTH_*} bits that unlock the key. */
    final int authenticationTypes;
    final boolean invalidatedByEnrollment;
    final boolean strongBox;

    private KeyPlan(int purposes, String[] digests, boolean authentication, boolean strongBox) {
        this.purposes = purposes;
        this.digests = digests;
        this.userAuthenticationRequired = authentication;
        this.authenticationSeconds = 0;
        this.authenticationTypes = authentication ? KeyProperties.AUTH_BIOMETRIC_STRONG : 0;
        this.invalidatedByEnrollment = authentication;
        this.strongBox = strongBox;
    }

    static KeyPlan signing(boolean strongBox) {
        return new KeyPlan(KeyProperties.PURPOSE_SIGN, new String[] {KeyProperties.DIGEST_SHA256}, true, strongBox);
    }

    /** The agreement key has no authentication (KC-09). */
    static KeyPlan agreement(boolean strongBox) {
        return new KeyPlan(KeyProperties.PURPOSE_AGREE_KEY, new String[0], false, strongBox);
    }
}
