package dev.handsal.signer;

import android.content.Context;
import android.content.pm.PackageManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

/** {@link Keystore} over the Android Keystore. */
final class AndroidKeystore implements Keystore {
    private static final String PROVIDER = "AndroidKeyStore";

    private final Context app;

    AndroidKeystore(Context app) {
        this.app = app;
    }

    private interface Op<T> {
        T run() throws GeneralSecurityException, IOException, Failure;
    }

    private static <T> T call(Op<T> op) throws Failure {
        try {
            return op.run();
        } catch (StrongBoxUnavailableException e) {
            throw new Failure(Failure.Kind.STRONGBOX_UNAVAILABLE, e);
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new Failure(Failure.Kind.INVALIDATED, e);
        } catch (UnrecoverableKeyException e) {
            throw new Failure(Failure.Kind.NO_KEY, e);
        } catch (GeneralSecurityException | IOException | ProviderException e) {
            throw new Failure(Failure.Kind.OTHER, e);
        }
    }

    private static KeyStore store() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        return store;
    }

    private static PrivateKey privateKey(String alias) throws GeneralSecurityException, IOException, Failure {
        PrivateKey key = (PrivateKey) store().getKey(alias, null);
        if (key == null) {
            throw new Failure(Failure.Kind.NO_KEY, null);
        }
        return key;
    }

    @Override public boolean hasStrongBox() {
        return app.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
    }

    private static void generate(String alias, KeyPlan plan) throws Failure {
        call(() -> {
            KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias, plan.purposes)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec(plan.curve))
                    .setDigests(plan.digests)
                    .setIsStrongBoxBacked(plan.strongBox);
            if (plan.userAuthenticationRequired) {
                spec.setUserAuthenticationRequired(true)
                        .setUserAuthenticationParameters(plan.authenticationSeconds, plan.authenticationTypes)
                        .setInvalidatedByBiometricEnrollment(plan.invalidatedByEnrollment);
            }
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER);
            generator.initialize(spec.build());
            return generator.generateKeyPair();
        });
    }

    @Override public void generateSigning(String alias, boolean strongBox) throws Failure {
        generate(alias, KeyPlan.signing(strongBox));
    }

    @Override public void generateAgreement(String alias, boolean strongBox) throws Failure {
        generate(alias, KeyPlan.agreement(strongBox));
    }

    @Override public boolean contains(String alias) throws Failure {
        return call(() -> store().containsAlias(alias));
    }

    @Override public byte[] publicPoint(String alias) throws Failure {
        return call(() -> {
            Certificate certificate = store().getCertificate(alias);
            if (certificate == null) {
                throw new Failure(Failure.Kind.NO_KEY, null);
            }
            return Points.of((ECPublicKey) certificate.getPublicKey());
        });
    }

    @Override public Facts facts(String alias) throws Failure {
        return call(() -> {
            PrivateKey key = privateKey(alias);
            KeyInfo info = KeyFactory.getInstance(key.getAlgorithm(), PROVIDER).getKeySpec(key, KeyInfo.class);
            Facts facts = new Facts();
            switch (info.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX:
                    facts.level = Level.STRONGBOX;
                    break;
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT:
                    facts.level = Level.TRUSTED_ENVIRONMENT;
                    break;
                case KeyProperties.SECURITY_LEVEL_SOFTWARE:
                    facts.level = Level.SOFTWARE;
                    break;
                default:
                    // "secure, level unknown" included: the class names what it holds the key in
                    facts.level = Level.UNKNOWN;
            }
            facts.generatedInside = info.getOrigin() == KeyProperties.ORIGIN_GENERATED && key.getEncoded() == null;
            facts.userAuthRequired = info.isUserAuthenticationRequired();
            facts.authTypes = info.getUserAuthenticationType();
            facts.authSeconds = info.getUserAuthenticationValidityDurationSeconds();
            facts.authEnforcedByHardware = info.isUserAuthenticationRequirementEnforcedBySecureHardware();
            facts.invalidatedByEnrollment = info.isInvalidatedByBiometricEnrollment();
            return facts;
        });
    }

    @Override public Signature initSign(String alias) throws Failure {
        return call(() -> {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(privateKey(alias));
            return signature;
        });
    }

    @Override public byte[] ecdh(String alias, byte[] peer) throws Failure {
        return call(() -> {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH", PROVIDER);
            agreement.init(privateKey(alias));
            agreement.doPhase(Points.publicKey(peer), true);
            return agreement.generateSecret();
        });
    }

    @Override public void delete(String alias) throws Failure {
        call(() -> {
            KeyStore store = store();
            if (store.containsAlias(alias)) {
                store.deleteEntry(alias);
            }
            return null;
        });
    }
}
