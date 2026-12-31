package dev.handsal.signer;

/** The shipped library uses the platform as it is; nothing watches it. */
final class Wiring {
    private Wiring() { }

    static Screen screen(Screen screen) {
        return screen;
    }

    static Biometrics biometrics(Biometrics biometrics) {
        return biometrics;
    }

    static Keystore keystore(Keystore store) {
        return store;
    }
}
