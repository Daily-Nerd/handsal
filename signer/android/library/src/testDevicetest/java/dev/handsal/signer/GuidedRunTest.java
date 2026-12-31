package dev.handsal.signer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import dev.handsal.devicetest.GuidedRun;
import dev.handsal.devicetest.Report;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class GuidedRunTest {
    @ClassRule public static final TemporaryFolder FOLDERS = new TemporaryFolder();

    private interface Change {
        void to(JSONObject report) throws Exception;
    }

    private static int limit(String name) throws Exception {
        Matcher found = Pattern.compile("\"" + name + "\": \"(\\d+)\"").matcher(Repo.read("spec/registry.json"));
        assertTrue(name, found.find());
        return Integer.parseInt(found.group(1));
    }

    /** The text of the run is as large as the edition lets a block be, so that no phone shows it without scrolling. */
    private static void fillsTheBlock(String shown) throws Exception {
        List<String> block = new ArrayList<>();
        int widest = 0;
        for (String line : shown.split("\n")) {
            if (line.startsWith("| ") || line.startsWith("|+")) {
                block.add(line);
                widest = Math.max(widest, line.length() - 2);
            }
        }
        assertEquals(limit("max_block_lines"), block.size());
        assertEquals(limit("max_escaped_bytes_per_line"), widest);
        assertTrue(block.get(block.size() - 1), block.get(block.size() - 1).equals("| THE LAST LINE"));
    }

    @Test public void everyStepOfTheRunAnswersAsStatedAndOnlyThatReportVerifies() throws Exception {
        Guided guided = new Guided(FOLDERS);
        Report report = guided.report();
        GuidedRun run = guided.guidedRun(report);
        List<String> failed = new ArrayList<>();
        List<String> shown = new ArrayList<>();
        for (String id : run.ids()) {
            // as long as a person takes to add a fingerprint: the process's prompt limit is a minute long
            if (id.equals("invalidated-sign")) {
                Thread.sleep(61_000);
            }
            guided.behave(id);
            guided.rig.person.shown.clear();
            GuidedRun.Outcome outcome = run.run(id);
            if (!outcome.ok) {
                failed.add(id + ": " + outcome.got);
            }
            if (id.equals("sign")) {
                shown.addAll(guided.rig.person.shown);
            }
            for (String question : run.questions(id)) {
                run.observed(question, true);
            }
        }
        assertEquals(new ArrayList<String>(), failed);
        fillsTheBlock(shown.get(0));
        assertEquals(guided.rig.person.prompts.get(0), run.firstLine("sign"));
        String whole = report.json();
        assertTrue(guided.verify(whole, 0).contains("ok: "));

        for (Object[] wrong : wrongRuns()) {
            JSONObject changed = new JSONObject(whole);
            ((Change) wrong[1]).to(changed);
            String said = guided.verify(changed.toString(), 1);
            // the verifier's own finding: a crash that happens to name the thing is not one
            assertTrue(wrong[0] + " in: " + said, said.contains("FAIL " + wrong[0]));
        }
        // a report another build left is not gone on with
        assertEquals(0, new JSONObject(Report.of(whole, "another", "fake").json()).getJSONArray("steps").length());
        assertEquals(12, new JSONObject(Report.of(whole, Guided.sha256(guided.apk), "fake").json())
                .getJSONArray("steps").length());
    }

    private static JSONObject record(JSONObject report, String id) throws Exception {
        JSONArray steps = report.getJSONArray("steps");
        for (int i = 0; i < steps.length(); i++) {
            if (steps.getJSONObject(i).getString("id").equals(id)) {
                return steps.getJSONObject(i);
            }
        }
        throw new AssertionError(id);
    }

    private static Object[] wrong(String said, Change change) {
        return new Object[] {said, change};
    }

    private static List<Object[]> wrongRuns() {
        List<Object[]> wrong = new ArrayList<>();
        // a run cut short, whatever the report says was planned
        wrong.add(wrong("step invalidated-agree", r -> {
            r.getJSONArray("steps").remove(11);
            r.put("planned", new JSONArray().put("sign"));
        }));
        wrong.add(wrong("statement sign-again: missing", r -> r.getJSONObject("statements").remove("sign-again")));
        // one statement twice
        wrong.add(wrong("statement sign-again: check-person", r -> r.getJSONObject("statements")
                .put("sign-again", r.getJSONObject("statements").getJSONObject("sign"))));
        wrong.add(wrong("statement cancel-screen: no step signs it", r -> r.getJSONObject("statements")
                .put("cancel-screen", r.getJSONObject("statements").getJSONObject("sign"))));
        // the person cancelled at the other place
        wrong.add(wrong("step cancel-screen", r -> record(r, "cancel-screen")
                .put("stages", record(r, "cancel-prompt").getJSONArray("stages"))));
        wrong.add(wrong("step leave-while-reading", r -> record(r, "leave-while-reading").put("stages", new JSONArray())));
        wrong.add(wrong("the report is from another build", r -> r.put("apk_sha256", "0000")));
        wrong.add(wrong("line_whole", r -> r.getJSONObject("observed").put("line_whole", false)));
        wrong.add(wrong("confirm_disabled", r -> r.getJSONObject("observed").remove("confirm_disabled")));
        wrong.add(wrong("sign_level", r -> r.getJSONObject("hardware").put("sign_level", "SOFTWARE")));
        wrong.add(wrong("agree_level", r -> r.getJSONObject("hardware").remove("agree_level")));
        wrong.add(wrong("strongbox_present", r -> r.remove("hardware")));
        wrong.add(wrong("vectors", r -> r.remove("vectors")));
        wrong.add(wrong("vectors", r -> r.getJSONObject("vectors").put("ran", r.getJSONObject("vectors").getInt("ran") - 1)));
        wrong.add(wrong("vectors", r -> r.getJSONObject("vectors").put("failed", new JSONArray().put("one"))));
        wrong.add(wrong("agreement invalidated-agree", r -> r.getJSONObject("agreements")
                .getJSONObject("invalidated-agree").put("key", "AAAA")));
        return wrong;
    }
}
