package dev.handsal.signer;

import android.hardware.biometrics.BiometricManager;

/** What the biometric prompt is asked to be; {@link AndroidBiometrics} passes each value on. */
final class PromptPlan {
    /** Line 1 of the render, whole and unchanged (SG-07). */
    final String description;
    /** A strong biometric and no device credential. */
    final int authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    /** A recognised face does not approve on its own. */
    final boolean confirmationRequired = true;

    PromptPlan(String line) {
        this.description = line;
    }
}
