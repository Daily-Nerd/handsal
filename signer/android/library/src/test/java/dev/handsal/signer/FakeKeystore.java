package dev.handsal.signer;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.KeyAgreement;

/** A key store in memory with software keys, behaving as the platform one does at its edges. */
final class FakeKeystore implements Keystore {
    boolean strongBox;
    boolean strongBoxRefuses;
    /** The signing key was invalidated by a change of the enrolled biometrics. */
    boolean invalidated;
    Level level = Level.TRUSTED_ENVIRONMENT;
    Level agreementLevel = Level.TRUSTED_ENVIRONMENT;
    /** Changes the facts of a signing key after it is made. */
    java.util.function.Consumer<Facts> tamper = facts -> { };
    Failure.Kind failure;
    KeyPair nextAgreement;
    final Map<String, KeyPair> keys = new HashMap<>();
    final List<String> log = new ArrayList<>();
    final List<Signature> signatures = new ArrayList<>();
    private final Map<String, Boolean> boxed = new HashMap<>();
    private final Map<String, Boolean> signing = new HashMap<>();

    static KeyPair pair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    /** A pair of a known private scalar, for the known answers. */
    static KeyPair pair(String scalarHex, byte[] point) {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
            KeyFactory factory = KeyFactory.getInstance("EC");
            return new KeyPair(Points.publicKey(point),
                    factory.generatePrivate(new ECPrivateKeySpec(new BigInteger(scalarHex, 16), curve)));
        } catch (GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    private void check() throws Failure {
        if (failure != null) {
            throw new Failure(failure, new IllegalStateException("fake"));
        }
    }

    private void generate(String alias, boolean useStrongBox, KeyPair pair, boolean signs) throws Failure {
        check();
        log.add("generate " + alias + (useStrongBox ? " strongbox" : " tee"));
        if (useStrongBox && strongBoxRefuses) {
            throw new Failure(Failure.Kind.STRONGBOX_UNAVAILABLE, new IllegalStateException("fake"));
        }
        keys.put(alias, pair);
        boxed.put(alias, useStrongBox);
        signing.put(alias, signs);
    }

    @Override public boolean hasStrongBox() {
        return strongBox;
    }

    @Override public void generateSigning(String alias, boolean useStrongBox) throws Failure {
        generate(alias, useStrongBox, pair(), true);
    }

    @Override public void generateAgreement(String alias, boolean useStrongBox) throws Failure {
        generate(alias, useStrongBox, nextAgreement != null ? nextAgreement : pair(), false);
    }

    @Override public boolean contains(String alias) throws Failure {
        check();
        return keys.containsKey(alias);
    }

    private KeyPair key(String alias) throws Failure {
        check();
        KeyPair pair = keys.get(alias);
        if (pair == null) {
            throw new Failure(Failure.Kind.NO_KEY, new IllegalStateException(alias));
        }
        return pair;
    }

    @Override public byte[] publicPoint(String alias) throws Failure {
        return Points.of((ECPublicKey) key(alias).getPublic());
    }

    @Override public Facts facts(String alias) throws Failure {
        key(alias);
        Facts facts = new Facts();
        facts.generatedInside = true;
        if (signing.get(alias)) {
            facts.level = boxed.get(alias) ? Level.STRONGBOX : level;
            facts.userAuthRequired = true;
            facts.authTypes = Facts.STRONG_BIOMETRIC;
            facts.authSeconds = 0;
            facts.authEnforcedByHardware = true;
            facts.invalidatedByEnrollment = true;
            tamper.accept(facts);
        } else {
            facts.level = boxed.get(alias) ? Level.STRONGBOX : agreementLevel;
        }
        return facts;
    }

    boolean signsWithAnotherKey;

    @Override public Signature initSign(String alias) throws Failure {
        // the signing operation of a store that uses another key than the one it shows
        KeyPair pair = signsWithAnotherKey ? pair() : key(alias);
        if (invalidated) {
            throw new Failure(Failure.Kind.INVALIDATED, new IllegalStateException("fake"));
        }
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(pair.getPrivate());
            signatures.add(signature);
            return signature;
        } catch (GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    @Override public byte[] ecdh(String alias, byte[] peer) throws Failure {
        KeyPair pair = key(alias);
        try {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(pair.getPrivate());
            agreement.doPhase(Points.publicKey(peer), true);
            return agreement.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    @Override public void delete(String alias) throws Failure {
        check();
        log.add("delete " + alias);
        keys.remove(alias);
    }
}
