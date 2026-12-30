package dev.handsal.signer;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The one key of this app: two keys in the key store and one record that names them, as one unit. It is reached
 * from the core's calls only.
 *
 * <p>The record is the single source of truth. Without it there is no key, whatever the store holds: keys with no
 * record are what an interrupted creation leaves, were never answered to anyone, and are removed by the next one.
 * With it the key exists and is never overwritten, and:
 * <ul>
 * <li>no agreement key, or an unreadable record, or a key that is not the record's: nothing is answered;
 * <li>no signing key, or one the store invalidated: signing is {@code key_unavailable} and agreement goes on
 *     (SG-11, SG-16).
 * </ul>
 */
final class KeyStoreBackend {
    static final String SIGN_ALIAS = "dev.handsal.signer.sign";
    static final String AGREE_ALIAS = "dev.handsal.signer.agree";
    static final String RECORD = "key.record";

    static final class Points {
        final byte[] sign;
        final byte[] agree;

        private Points(byte[] sign, byte[] agree) {
            this.sign = sign;
            this.agree = agree;
        }
    }

    private interface Generate {
        void key(String alias, boolean strongBox) throws Keystore.Failure;
    }

    private final Keystore store;
    private final Biometrics biometrics;
    private final Screen screen;
    private final File directory;

    KeyStoreBackend(Keystore store, Biometrics biometrics, Screen screen, File directory) {
        this.store = store;
        this.biometrics = biometrics;
        this.screen = screen;
        this.directory = directory;
    }

    private File record() {
        return new File(directory, RECORD);
    }

    private static Refusal refusal(Keystore.Failure failure) {
        switch (failure.kind) {
            case INVALIDATED:
            case NO_KEY:
                return new Refusal("key_unavailable", failure);
            default:
                return new Refusal("internal", failure);
        }
    }

    void ready() throws Refusal {
        String code = Outcomes.ofCanAuthenticate(biometrics.canAuthenticate());
        if (code != null) {
            throw new Refusal(code);
        }
    }

    KeyRecord bound() throws Refusal {
        if (!record().exists()) {
            return null;
        }
        KeyRecord record;
        try {
            record = KeyRecord.decode(Files.readAllBytes(record().toPath()));
        } catch (IOException e) {
            throw new Refusal("internal", e);
        }
        try {
            if (!store.contains(AGREE_ALIAS)) {
                throw new Refusal("key_unavailable");
            }
            if (!Arrays.equals(store.publicPoint(AGREE_ALIAS), record.agree)
                    || (store.contains(SIGN_ALIAS) && !Arrays.equals(store.publicPoint(SIGN_ALIAS), record.sign))) {
                throw new Refusal("internal");
            }
        } catch (Keystore.Failure failure) {
            throw refusal(failure);
        }
        return record;
    }

    /** Makes the two keys and checks what the store says of them. Nothing is bound until {@link #commit}. */
    Points generate() throws Refusal {
        if (record().exists()) {
            throw new Refusal("key_exists");
        }
        ready();
        try {
            delete();
            try {
                make(SIGN_ALIAS, store::generateSigning);
                require(signsAsItsClassSays(store.facts(SIGN_ALIAS)));
                make(AGREE_ALIAS, store::generateAgreement);
                require(inHardware(store.facts(AGREE_ALIAS)));
                return new Points(store.publicPoint(SIGN_ALIAS), store.publicPoint(AGREE_ALIAS));
            } catch (Keystore.Failure | Refusal e) {
                try {
                    delete();
                } catch (Keystore.Failure also) {
                    e.addSuppressed(also);
                }
                throw e;
            }
        } catch (Keystore.Failure failure) {
            throw refusal(failure);
        }
    }

    /** StrongBox when the device has one, else the trusted execution environment. */
    private void make(String alias, Generate generate) throws Keystore.Failure {
        if (store.hasStrongBox()) {
            try {
                generate.key(alias, true);
                return;
            } catch (Keystore.Failure failure) {
                if (failure.kind != Keystore.Failure.Kind.STRONGBOX_UNAVAILABLE) {
                    throw failure;
                }
            }
        }
        generate.key(alias, false);
    }

    private static boolean inHardware(Keystore.Facts facts) {
        return facts.generatedInside
                && (facts.level == Keystore.Level.TRUSTED_ENVIRONMENT || facts.level == Keystore.Level.STRONGBOX);
    }

    private static boolean signsAsItsClassSays(Keystore.Facts facts) {
        return inHardware(facts)
                && facts.userAuthRequired
                && facts.authTypes == Keystore.Facts.STRONG_BIOMETRIC
                && facts.authSeconds == 0
                && facts.authEnforcedByHardware
                && facts.invalidatedByEnrollment;
    }

    private static void require(boolean holds) throws Refusal {
        if (!holds) {
            throw new Refusal("key_unavailable");
        }
    }

    /** Writes the record: from here the key exists. */
    void commit(String label, String person, String keyClass, byte[] sign, byte[] agree) throws Refusal {
        // one creation at a time is the core side's lock, so nothing appears between this and the move
        if (record().exists()) {
            throw new Refusal("key_exists");
        }
        File next = new File(directory, RECORD + ".next");
        try {
            try (FileOutputStream out = new FileOutputStream(next)) {
                out.write(new KeyRecord(label, person, keyClass, sign, agree).encode());
                out.getFD().sync();
            }
            Files.move(next.toPath(), record().toPath(), StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new Refusal("internal", e);
        }
    }

    /** Removes keys that no record names. A bound key is left alone. */
    void discard() throws Refusal {
        if (record().exists()) {
            return;
        }
        try {
            delete();
        } catch (Keystore.Failure failure) {
            throw refusal(failure);
        }
    }

    private void delete() throws Keystore.Failure {
        store.delete(SIGN_ALIAS);
        store.delete(AGREE_ALIAS);
    }

    private KeyRecord existing() throws Refusal {
        KeyRecord record = bound();
        if (record == null) {
            throw new Refusal("key_unavailable");
        }
        return record;
    }

    /**
     * One confirmation, one operation, one verification, one signature. Nothing of them is kept, so no later call
     * can use this authentication.
     */
    byte[] sign(byte[] message, String promptLine) throws Refusal {
        existing();
        try {
            // a key the store will not use is found before the person is asked to read and confirm
            store.initSign(SIGN_ALIAS);
            screen.confirm();
            Signature authorized = biometrics.authenticate(store.initSign(SIGN_ALIAS), promptLine);
            authorized.update(message);
            return authorized.sign();
        } catch (Keystore.Failure failure) {
            throw refusal(failure);
        } catch (GeneralSecurityException e) {
            throw new Refusal("internal", e);
        }
    }

    /** HKDF-SHA-256 with an empty salt over {@code info} of the shared secret with {@code peer} (SG-16). */
    byte[] agree(byte[] peer, byte[] info) throws Refusal {
        existing();
        byte[] secret = null;
        byte[] extracted = null;
        try {
            secret = store.ecdh(AGREE_ALIAS, peer);
            Mac mac = Mac.getInstance("HmacSHA256");
            // RFC 5869: an empty salt is HashLen zero bytes
            mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            extracted = mac.doFinal(secret);
            mac.init(new SecretKeySpec(extracted, "HmacSHA256"));
            mac.update(info);
            // one block is the whole 32 bytes
            mac.update((byte) 1);
            return mac.doFinal();
        } catch (Keystore.Failure failure) {
            throw refusal(failure);
        } catch (GeneralSecurityException e) {
            throw new Refusal("internal", e);
        } finally {
            if (secret != null) {
                Arrays.fill(secret, (byte) 0);
            }
            if (extracted != null) {
                Arrays.fill(extracted, (byte) 0);
            }
        }
    }
}
