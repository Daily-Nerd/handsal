package dev.handsal.signer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.hardware.biometrics.BiometricManager;
import android.security.keystore.KeyProperties;
import org.junit.Test;

/** What the two Android adapters ask of the platform. */
public class PlansTest {
    @Test public void theSigningKeyAsksForAStrongBiometricForEveryUseAndNothingElseUnlocksIt() {
        for (boolean strongBox : new boolean[] {true, false}) {
            KeyPlan plan = KeyPlan.signing(strongBox);
            assertEquals(KeyProperties.PURPOSE_SIGN, plan.purposes);
            assertArrayEquals(new String[] {KeyProperties.DIGEST_SHA256}, plan.digests);
            assertEquals("secp256r1", plan.curve);
            assertTrue(plan.userAuthenticationRequired);
            assertEquals("one authentication, one operation", 0, plan.authenticationSeconds);
            assertEquals("no device credential", KeyProperties.AUTH_BIOMETRIC_STRONG, plan.authenticationTypes);
            assertTrue(plan.invalidatedByEnrollment);
            assertEquals(strongBox, plan.strongBox);
        }
    }

    @Test public void theAgreementKeyOnlyAgreesAndAsksForNothing() {
        KeyPlan plan = KeyPlan.agreement(true);
        assertEquals(KeyProperties.PURPOSE_AGREE_KEY, plan.purposes);
        assertArrayEquals(new String[0], plan.digests);
        assertEquals("secp256r1", plan.curve);
        assertFalse(plan.userAuthenticationRequired);
        assertTrue(plan.strongBox);
    }

    @Test public void thePromptCarriesLineOneWholeAndTakesAStrongBiometricOnly() {
        String line = "notes: ratify ruling a subject with words up to eighty bytes long (abc, 9 bytes)";
        PromptPlan plan = new PromptPlan(line);
        assertEquals(line, plan.description);
        assertEquals(BiometricManager.Authenticators.BIOMETRIC_STRONG, plan.authenticators);
        assertTrue(plan.confirmationRequired);
    }
}
