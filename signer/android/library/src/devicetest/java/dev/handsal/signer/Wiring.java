package dev.handsal.signer;

import java.security.Signature;

/**
 * The device test build watches the signer's platform: each wrapper passes every call on as it is and notes in
 * {@link Progress} that it happened.
 */
final class Wiring {
    private Wiring() { }

    static Screen screen(Screen screen) {
        return new Screen() {
            @Override public boolean onUiThread() {
                return screen.onUiThread();
            }

            @Override public void open() throws Refusal {
                screen.open();
            }

            @Override public void show(String text) throws Refusal {
                screen.show(text);
                Progress.stage("shown");
            }

            @Override public void confirm() throws Refusal {
                screen.confirm();
                Progress.stage("confirmed");
            }

            @Override public void close() {
                screen.close();
            }
        };
    }

    static Biometrics biometrics(Biometrics biometrics) {
        return new Biometrics() {
            @Override public int canAuthenticate() {
                return biometrics.canAuthenticate();
            }

            @Override public Signature authenticate(Signature signature, String promptLine) throws Refusal {
                Progress.stage("prompt");
                Signature authorized = biometrics.authenticate(signature, promptLine);
                Progress.stage("verified");
                return authorized;
            }
        };
    }

    static Keystore keystore(Keystore store) {
        return new Keystore() {
            private void noted(String what, Failure failure) {
                // the exception itself, to learn what a device's StrongBox throws
                Progress.error(what + ": " + failure.kind + " " + failure.getCause());
            }

            @Override public boolean hasStrongBox() {
                boolean present = store.hasStrongBox();
                Progress.hardware("strongbox_present", Boolean.toString(present));
                return present;
            }

            @Override public void generateSigning(String alias, boolean strongBox) throws Failure {
                try {
                    store.generateSigning(alias, strongBox);
                } catch (Failure failure) {
                    noted("signing key, strongBox " + strongBox, failure);
                    throw failure;
                }
            }

            @Override public void generateAgreement(String alias, boolean strongBox) throws Failure {
                try {
                    store.generateAgreement(alias, strongBox);
                } catch (Failure failure) {
                    noted("agreement key, strongBox " + strongBox, failure);
                    throw failure;
                }
            }

            @Override public boolean contains(String alias) throws Failure {
                return store.contains(alias);
            }

            @Override public byte[] publicPoint(String alias) throws Failure {
                return store.publicPoint(alias);
            }

            @Override public Facts facts(String alias) throws Failure {
                Facts facts = store.facts(alias);
                Progress.hardware(alias.equals(KeyStoreBackend.SIGN_ALIAS) ? "sign_level" : "agree_level",
                        facts.level.name());
                return facts;
            }

            @Override public Signature initSign(String alias) throws Failure {
                return store.initSign(alias);
            }

            @Override public byte[] ecdh(String alias, byte[] peer) throws Failure {
                return store.ecdh(alias, peer);
            }

            @Override public void delete(String alias) throws Failure {
                store.delete(alias);
            }
        };
    }
}
