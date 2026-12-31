package dev.handsal.signer;

import static org.junit.Assert.assertTrue;

import dev.handsal.devicetest.GuidedRun;
import dev.handsal.devicetest.Report;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** An app whose run.json differs from the repository's signs something else, and its statements do not pass. */
public class GuidedRunWrongInputTest {
    @ClassRule public static final TemporaryFolder FOLDERS = new TemporaryFolder();

    @Test public void aStatementOnAnotherSubjectOrDecisionDoesNotPass() throws Exception {
        Guided guided = new Guided(FOLDERS);
        Report report = guided.report();
        JSONObject definition = guided.definition();
        File file = new File(guided.assets, "run.json");

        JSONArray steps = definition.getJSONArray("steps");
        for (int i = 0; i < steps.length(); i++) {
            if (steps.getJSONObject(i).getString("id").equals("sign")) {
                steps.getJSONObject(i).put("subject", "another");
            }
        }
        Files.write(file.toPath(), definition.toString().getBytes(StandardCharsets.UTF_8));
        GuidedRun otherSubject = guided.guidedRun(report);
        otherSubject.run("keygen");
        assertTrue(otherSubject.run("sign").ok);

        definition.put("decision", "another decision\n");
        Files.write(file.toPath(), definition.toString().getBytes(StandardCharsets.UTF_8));
        assertTrue(guided.guidedRun(report).run("sign-again").ok);

        String said = guided.verify(report.json(), 1);
        assertTrue(said, said.contains("statement sign: check-person"));
        assertTrue(said, said.contains("statement sign-again: check-person"));
    }
}
