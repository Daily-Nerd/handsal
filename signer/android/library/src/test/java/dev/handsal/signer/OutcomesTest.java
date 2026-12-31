package dev.handsal.signer;

import static android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE;
import static android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED;
import static android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE;
import static android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED;
import static android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_CANCELED;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_NO_SPACE;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_UNABLE_TO_PROCESS;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED;
import static android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_VENDOR;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class OutcomesTest {
    /** A person's decision is user_cancel, and only that: a condition of the machine never is (SG-08). */
    @Test public void onlyThePersonsCancelIsUserCancel() {
        assertEquals("user_cancel", Outcomes.ofPromptError(BIOMETRIC_ERROR_USER_CANCELED));
    }

    @Test public void aSensorThatCannotVerifyNowIsBiometricUnavailable() {
        for (int code : new int[] {BIOMETRIC_ERROR_HW_UNAVAILABLE, BIOMETRIC_ERROR_UNABLE_TO_PROCESS, BIOMETRIC_ERROR_TIMEOUT,
                BIOMETRIC_ERROR_NO_SPACE, BIOMETRIC_ERROR_CANCELED, BIOMETRIC_ERROR_LOCKOUT, BIOMETRIC_ERROR_VENDOR,
                BIOMETRIC_ERROR_LOCKOUT_PERMANENT, BIOMETRIC_ERROR_NO_BIOMETRICS, BIOMETRIC_ERROR_HW_NOT_PRESENT,
                BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED}) {
            assertEquals(String.valueOf(code), "biometric_unavailable", Outcomes.ofPromptError(code));
        }
    }

    @Test public void aCodeThePlatformDoesNotDocumentIsInternal() {
        for (int code : new int[] {0, 6, 13, 99, -1}) {
            assertEquals(String.valueOf(code), "internal", Outcomes.ofPromptError(code));
        }
    }

    @Test public void theAnswerBeforeAPromptIsReadTheSameWay() {
        assertNull(Outcomes.ofCanAuthenticate(BIOMETRIC_SUCCESS));
        for (int status : new int[] {BIOMETRIC_ERROR_HW_UNAVAILABLE, BIOMETRIC_ERROR_NONE_ENROLLED, BIOMETRIC_ERROR_NO_HARDWARE,
                BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED}) {
            assertEquals(String.valueOf(status), "biometric_unavailable", Outcomes.ofCanAuthenticate(status));
        }
        assertEquals("internal", Outcomes.ofCanAuthenticate(-77));
    }

    /** Every code an outcome can be is one of the spec's. */
    @Test public void everyOutcomeIsACodeOfTheSpec() {
        String sg08 = Repo.requirement("spec/profile-part3.md", "SG-08");
        for (int code = -5; code < 20; code++) {
            org.junit.Assert.assertTrue(sg08.contains("`" + Outcomes.ofPromptError(code) + "`"));
        }
    }
}
