package dev.handsal.signer;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

/**
 * One call of the signer: it goes down to the core, and the core calls back up for the platform. An instance is for
 * one call on one thread; the core calls back on that thread only, before {@code nativeCall} returns.
 *
 * <p>Nothing here decides anything about a draft, a render or a signature. A platform method that refuses gives its
 * SG-08 code; anything else it throws is {@code internal}, with the cause kept for the caller.
 */
final class Bridge {
    static {
        System.loadLibrary("handsal_jni");
    }

    private final Screen screen;
    private final KeyStoreBackend keys;
    private final File directory;
    private Throwable cause;

    Bridge(Keystore store, Biometrics biometrics, Screen screen, File directory) {
        this.screen = screen;
        this.keys = new KeyStoreBackend(store, biometrics, screen, directory);
        this.directory = directory;
    }

    private native byte[][] nativeCall(byte[][] request);

    Answer<Version> version() {
        return ask("version", new byte[0], values -> {
            List<String> profiles = new ArrayList<>();
            for (int i = 4; i < values.length; i++) {
                profiles.add(text(values[i]));
            }
            return new Version(text(values[1]), text(values[2]), text(values[3]), profiles);
        });
    }

    Answer<PublicKeys> keygen(byte[] input) {
        return ask("keygen", input, Bridge::publicKeys);
    }

    Answer<PublicKeys> pubkey() {
        return ask("pubkey", new byte[0], Bridge::publicKeys);
    }

    Answer<String> emit(byte[] input) {
        return ask("emit", input, values -> text(values[1]));
    }

    Answer<RenderText> render(byte[] input) {
        return ask("render", input, values -> new RenderText(text(values[1]), text(values[2])));
    }

    Answer<Signed> sign(byte[] input) {
        return ask("sign", input, values -> new Signed(text(values[1]), text(values[2])));
    }

    Answer<String> agree(byte[] input) {
        return ask("agree", input, values -> text(values[1]));
    }

    private static PublicKeys publicKeys(byte[][] values) {
        return new PublicKeys(text(values[1]), text(values[2]), values[3], values[4]);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private <T> Answer<T> ask(String command, byte[] input, Function<byte[][], T> read) {
        if (screen.onUiThread()) {
            throw new IllegalStateException("the signer blocks until the person answers: call it off the UI thread");
        }
        byte[][] reply = nativeCall(new byte[][] {utf8(command), input});
        String status = reply == null || reply.length == 0 ? "" : text(reply[0]);
        switch (status) {
            case "ok":
                return Answer.of(read.apply(reply), cause);
            case "refused":
                return Answer.refused(text(reply[1]), cause);
            default:
                return Answer.unavailableFor(cause);
        }
    }

    /** Called by the native side: an op and its arguments, answered by "ok" and values or by a code. */
    private byte[][] upcall(byte[][] call) {
        try {
            byte[][] values = perform(text(call[0]), Arrays.copyOfRange(call, 1, call.length));
            byte[][] reply = new byte[values.length + 1][];
            reply[0] = utf8("ok");
            System.arraycopy(values, 0, reply, 1, values.length);
            return reply;
        } catch (Refusal refusal) {
            if (refusal.getCause() != null) {
                cause = refusal.getCause();
            }
            return new byte[][] {utf8(refusal.code)};
        } catch (Throwable thrown) {
            // fail closed: the core reads `internal`, and nothing is lost of what happened
            cause = thrown;
            return new byte[][] {utf8("internal")};
        }
    }

    private byte[][] perform(String op, byte[][] args) throws Exception {
        byte[][] none = new byte[0][];
        switch (op) {
            case "random":
                byte[] random = new byte[32];
                new SecureRandom().nextBytes(random);
                return new byte[][] {random};
            case "lock.dir":
                if (!directory.isDirectory() && !directory.mkdirs()) {
                    throw new Refusal("internal");
                }
                return new byte[][] {utf8(directory.getAbsolutePath())};
            case "key.bound":
                KeyRecord record = keys.bound();
                return record == null ? none
                        : new byte[][] {utf8(record.person), utf8(record.keyClass), record.sign, record.agree};
            case "key.ready":
                keys.ready();
                return none;
            case "key.generate":
                KeyStoreBackend.Points points = keys.generate();
                return new byte[][] {points.sign, points.agree};
            case "key.commit":
                keys.commit(text(args[0]), text(args[1]), text(args[2]), args[3], args[4]);
                return none;
            case "key.discard":
                keys.discard();
                return none;
            case "key.sign":
                return new byte[][] {keys.sign(args[0], text(args[1]))};
            case "key.agree":
                return new byte[][] {keys.agree(args[0], args[1])};
            case "verify":
                return new byte[][] {{(byte) (verifies(args[0], args[1], args[2]) ? 1 : 0)}};
            case "display.open":
                screen.open();
                return none;
            case "display.show":
                screen.show(text(args[0]));
                return none;
            case "display.close":
                screen.close();
                return none;
            default:
                throw new Refusal("internal");
        }
    }

    /** ES256 with the public key alone, by the platform's software verifier and not by the key store (SG-06). */
    private static boolean verifies(byte[] point, byte[] message, byte[] der) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initVerify(Points.publicKey(point));
        signature.update(message);
        return signature.verify(der);
    }
}
