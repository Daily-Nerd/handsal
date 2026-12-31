package dev.handsal.signer;

import android.content.Context;
import java.io.File;

/**
 * The handsal signer of this app: the commands of SG-01, answered through the signer port.
 *
 * <p>Every method blocks, {@code sign} and {@code keygen} for as long as the person takes, and MUST be called off the
 * UI thread. The inputs are the JSON objects the signer reads on its standard input elsewhere (SG-04). The process
 * has one prompt limit and one open prompt at a time (SG-10), whoever calls.
 */
public final class HandsalSigner {
    private final Context app;

    private HandsalSigner(Context app) {
        this.app = app;
    }

    public static HandsalSigner of(Context context) {
        return new HandsalSigner(context.getApplicationContext());
    }

    /** One call has its own screen; the key store and the record are the app's. */
    private Bridge bridge() {
        AndroidScreen screen = new AndroidScreen(app);
        // never backed up and never moved to another device (GP-26)
        File directory = new File(app.getNoBackupFilesDir(), "handsal");
        return new Bridge(Wiring.keystore(new AndroidKeystore(app)), Wiring.biometrics(new AndroidBiometrics(app, screen)),
                Wiring.screen(screen), directory);
    }

    public Answer<Version> version() {
        return bridge().version();
    }

    public Answer<PublicKeys> keygen(byte[] input) {
        return bridge().keygen(input);
    }

    public Answer<PublicKeys> pubkey() {
        return bridge().pubkey();
    }

    public Answer<String> emit(byte[] input) {
        return bridge().emit(input);
    }

    public Answer<RenderText> render(byte[] input) {
        return bridge().render(input);
    }

    public Answer<Signed> sign(byte[] input) {
        return bridge().sign(input);
    }

    public Answer<String> agree(byte[] input) {
        return bridge().agree(input);
    }
}
