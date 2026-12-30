package dev.handsal.signer;

import java.security.Signature;

/** The platform's biometric verification. */
interface Biometrics {
    /** {@code BiometricManager.canAuthenticate} for a strong biometric. */
    int canAuthenticate();

    /** Asks for one verification bound to {@code signature}, and returns the operation it authorized. */
    Signature authenticate(Signature signature, String promptLine) throws Refusal;
}
