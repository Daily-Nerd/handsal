package dev.handsal.signer;

import static org.junit.Assert.assertEquals;

import dev.handsal.devicetest.GuidedRun;
import dev.handsal.devicetest.Report;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import org.json.JSONObject;
import org.junit.rules.TemporaryFolder;

/**
 * The guided run of the device test app over the real core and binding, with the phone faked: the same steps, inputs and
 * report as on a phone, judged by verify.py.
 */
final class Guided {
    final Rig rig;
    final File assets;
    final File apk;
    private final TemporaryFolder folders;

    Guided(TemporaryFolder folders) throws Exception {
        this.folders = folders;
        this.rig = new Rig(folders.newFolder());
        this.assets = folders.newFolder();
        File log = folders.newFile();
        int exit = run(log, "uv", "run", "--no-project", "python", "-I",
                Repo.path("signer/android/vectors.py").toString(), assets.getPath());
        assertEquals(new String(Files.readAllBytes(log.toPath()), "UTF-8"), 0, exit);
        this.apk = folders.newFile("app.apk");
        Files.write(apk.toPath(), "the build under test".getBytes(StandardCharsets.UTF_8));
    }

    private static int run(File output, String... command) throws Exception {
        return new ProcessBuilder(command).directory(Repo.path(".").toFile())
                .redirectErrorStream(true).redirectOutput(output).start().waitFor();
    }

    JSONObject definition() throws Exception {
        return new JSONObject(new String(Files.readAllBytes(new File(assets, "run.json").toPath()), "UTF-8"));
    }

    static String sha256(File file) throws Exception {
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath()))) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    Report report() throws Exception {
        return Report.of(null, sha256(apk), "fake");
    }

    GuidedRun guidedRun(Report report) throws Exception {
        return new GuidedRun(new GuidedRun.Port() {
            private Bridge bridge() {
                return new Bridge(Wiring.keystore(rig.store), Wiring.biometrics(rig.person), Wiring.screen(rig.person),
                        rig.directory);
            }

            @Override public Answer<PublicKeys> keygen(byte[] input) {
                return bridge().keygen(input);
            }

            @Override public Answer<PublicKeys> pubkey() {
                return bridge().pubkey();
            }

            @Override public Answer<RenderText> render(byte[] input) {
                return bridge().render(input);
            }

            @Override public Answer<Signed> sign(byte[] input) {
                return bridge().sign(input);
            }

            @Override public Answer<String> agree(byte[] input) {
                return bridge().agree(input);
            }
        }, name -> new FileInputStream(new File(assets, name)), report);
    }

    /** What the person and the phone do in each step, as the guide tells them. */
    void behave(String step) {
        rig.person.openRefusal = step.equals("call-in-background") ? new Refusal("no_display") : null;
        rig.person.confirmRefusal = step.equals("cancel-screen") ? new Refusal("user_cancel")
                : step.equals("leave-while-reading") ? new Refusal("no_display") : null;
        rig.person.promptRefusal = step.equals("cancel-prompt") ? new Refusal("user_cancel") : null;
        rig.store.invalidated = step.startsWith("invalidated");
    }

    /** verify.py on {@code report}: its output, after checking its exit code. */
    String verify(String report, int expected) throws Exception {
        File file = folders.newFile();
        Files.write(file.toPath(), report.getBytes(StandardCharsets.UTF_8));
        File log = folders.newFile();
        int exit = run(log, "uv", "run", "--project", "checker/python", "python", "signer/android/verify.py",
                file.getPath(), "--apk", apk.getPath());
        String said = new String(Files.readAllBytes(log.toPath()), "UTF-8");
        assertEquals(said, expected, exit);
        return said;
    }
}
