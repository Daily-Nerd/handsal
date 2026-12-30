package dev.handsal.signer;

import static dev.handsal.signer.Rig.value;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import dev.handsal.devicetest.Inputs;
import dev.handsal.devicetest.Report;
import dev.handsal.devicetest.Vectors;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.List;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** What the device test app does without a person, run here with the fake phone, up to the check on the computer. */
public class DeviceReportTest {
    @ClassRule public static final TemporaryFolder FOLDERS = new TemporaryFolder();

    private static final String DECISION = "a line\n" + String.join("", Collections.nCopies(40, "long ")) + "\nthe last line\n";

    private static int run(File output, String... command) throws Exception {
        return new ProcessBuilder(command).directory(Repo.path(".").toFile())
                .redirectErrorStream(true).redirectOutput(output).start().waitFor();
    }

    private static File assets() throws Exception {
        File out = FOLDERS.newFolder();
        File log = FOLDERS.newFile();
        int exit = run(log, "uv", "run", "--no-project", "python", "-I",
                Repo.path("signer/android/vectors.py").toString(), out.getPath());
        assertEquals(new String(Files.readAllBytes(log.toPath()), "UTF-8"), 0, exit);
        return out;
    }

    private static String verify(Report report, int expected) throws Exception {
        File file = FOLDERS.newFile();
        Files.write(file.toPath(), report.json().getBytes(StandardCharsets.UTF_8));
        File log = FOLDERS.newFile();
        int exit = run(log, "uv", "run", "--project", "checker/python", "python",
                "signer/android/verify.py", file.getPath());
        String said = new String(Files.readAllBytes(log.toPath()), "UTF-8");
        assertEquals(said, expected, exit);
        return said;
    }

    @Test public void theVectorsOfTheSignerAnswerThroughTheLibraryAndTheReportHoldsOnTheComputer() throws Exception {
        File assets = assets();
        Vectors vectors;
        try (InputStream in = new FileInputStream(new File(assets, "vectors.bin"))) {
            vectors = Vectors.run(in);
        }
        assertTrue(vectors.ran > 0);
        assertEquals(Collections.emptyList(), vectors.failed);

        Rig rig = new Rig(FOLDERS.newFolder());
        PublicKeys keys = rig.keygen();
        Signed signed = value(rig.bridge().sign(Inputs.sign("device-test", DECISION)));
        assertTrue("the whole decision is on screen", String.join("", rig.person.shown).contains("the last line"));
        List<String> agree = Files.readAllLines(new File(assets, "agree.txt").toPath());
        String key = value(rig.bridge().agree(Inputs.agree(agree.get(0), agree.get(2), agree.get(3))));

        Report good = report(vectors, keys, signed, "device-test", agree.get(0), agree.get(1), key);
        assertTrue(verify(good, 0).contains("ok: 1 steps, 1 statements, 1 agreements"));
        // each part of the check can fail
        assertTrue(verify(report(vectors, keys, signed, "another subject", agree.get(0), agree.get(1), key), 1)
                .contains("check-person answered"));
        assertTrue(verify(report(vectors, keys, signed, "device-test", "mail/other", agree.get(1), key), 1)
                .contains("the keys differ"));
        Report missing = report(vectors, keys, signed, "device-test", agree.get(0), agree.get(1), key);
        missing.step("sign", "no_display", false);
        assertTrue("a later pass is what counts", verify(missing, 0).contains("ok: 1 steps, 1 statements, 1 agreements"));
        Report notRun = new Report("fake", "sign", "cancel");
        notRun.step("sign", "ok", true);
        assertTrue(verify(notRun, 1).contains("step cancel: not run"));
    }

    private static Report report(Vectors vectors, PublicKeys keys, Signed signed, String subject, String context,
            String peer, String key) {
        Report report = new Report("fake", "sign");
        report.step("sign", "ok", true);
        report.vectors(vectors);
        report.keys(keys.keyClass, "alice", keys.kid, keys.sign, keys.agree);
        report.statement(signed.jws, signed.receiptId, subject, DECISION);
        report.agreement(context, peer, key);
        return report;
    }
}
