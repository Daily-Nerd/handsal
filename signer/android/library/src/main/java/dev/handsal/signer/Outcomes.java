package dev.handsal.signer;

import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;

/**
 * What the platform's answers about a biometric are, as codes of SG-08. Every documented value is listed. A value
 * that is not is {@code internal}: the signer cannot tell what happened, so it claims neither that a person decided
 * nor that the sensor failed.
 */
final class Outcomes {
    private Outcomes() { }

    static String ofPromptError(int code) {
        switch (code) {
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
                return "user_cancel";
            case BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricPrompt.BIOMETRIC_ERROR_UNABLE_TO_PROCESS:
            case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_NO_SPACE:
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_VENDOR:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
            case BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS:
            case BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT:
            case BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL:
            case BiometricPrompt.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return "biometric_unavailable";
            default:
                return "internal";
        }
    }

    /** {@code null} when a strong biometric can be asked for. */
    static String ofCanAuthenticate(int status) {
        switch (status) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return null;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return "biometric_unavailable";
            default:
                return "internal";
        }
    }
}
