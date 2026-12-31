package dev.handsal.devicetest;

import dev.handsal.signer.Answer;
import dev.handsal.signer.Progress;
import dev.handsal.signer.PublicKeys;
import dev.handsal.signer.RenderText;
import dev.handsal.signer.Signed;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * The steps of the guided run, as run.json states them: what each one asks of the signer, what it has to answer and how
 * far it has to get. The app shows buttons for them; verify.py reads the same file and judges the report.
 */
public final class GuidedRun {
    /** The signer as the steps use it. */
    public interface Port {
        Answer<PublicKeys> keygen(byte[] input);

        Answer<PublicKeys> pubkey();

        Answer<RenderText> render(byte[] input);

        Answer<Signed> sign(byte[] input);

        Answer<String> agree(byte[] input);
    }

    /** The files the build put in the app. */
    public interface Assets {
        InputStream open(String name) throws IOException;
    }

    /** One step's own record. */
    public static final class Outcome {
        public final String got;
        public final boolean ok;

        private Outcome(String got, boolean ok) {
            this.got = got;
            this.ok = ok;
        }
    }

    private final JSONObject run;
    private final Port port;
    private final Assets assets;
    private final Report report;

    public GuidedRun(Port port, Assets assets, Report report) throws IOException, JSONException {
        this.port = port;
        this.assets = assets;
        this.report = report;
        this.run = new JSONObject(text("run.json"));
    }

    private String text(String asset) throws IOException {
        try (InputStream file = assets.open(asset)) {
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
            byte[] part = new byte[4096];
            for (int read; (read = file.read(part)) > 0; ) {
                bytes.write(part, 0, read);
            }
            return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    public List<String> ids() throws JSONException {
        JSONArray steps = run.getJSONArray("steps");
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < steps.length(); i++) {
            ids.add(steps.getJSONObject(i).getString("id"));
        }
        return ids;
    }

    private JSONObject step(String id) throws JSONException {
        JSONArray steps = run.getJSONArray("steps");
        for (int i = 0; i < steps.length(); i++) {
            if (steps.getJSONObject(i).getString("id").equals(id)) {
                return steps.getJSONObject(i);
            }
        }
        throw new JSONException("no step " + id);
    }

    /** How long the person has to leave the app before this step asks. */
    public long delayMillis(String id) throws JSONException {
        return step(id).optLong("after_ms", 0);
    }

    /** What the person is asked about what they saw, once this step passed. */
    public List<String> questions(String id) throws JSONException {
        JSONArray ask = step(id).optJSONArray("ask");
        List<String> questions = new ArrayList<>();
        for (int i = 0; ask != null && i < ask.length(); i++) {
            questions.add(ask.getString(i));
        }
        return questions;
    }

    public void observed(String question, boolean yes) {
        report.observed(question, yes);
    }

    private byte[] signInput(JSONObject step) throws JSONException {
        return Inputs.sign(run.getString("action"), run.getString("consumer"), step.getString("subject"),
                run.getString("decision"), run.getString("expires_in_s"));
    }

    /** Line 1 of what a signing step shows: what the prompt has to carry whole. */
    public String firstLine(String id) throws JSONException {
        Answer<RenderText> answer = port.render(signInput(step(id)));
        return answer.answered() ? answer.value().firstLine : got(answer);
    }

    private static String got(Answer<?> answer) {
        return answer.answered() ? "ok" : answer.unavailable() ? "unavailable" : answer.refusal();
    }

    /** Runs one step off the UI thread and records it. */
    public Outcome run(String id) throws IOException, JSONException {
        JSONObject step = step(id);
        Progress.takeStages();
        String got;
        Throwable cause = null;
        switch (step.getString("op")) {
            case "vectors":
                try (InputStream file = assets.open("vectors.bin")) {
                    Vectors vectors = Vectors.run(file);
                    report.vectors(vectors);
                    got = vectors.failed.isEmpty() ? "ok" : "failed: " + vectors.failed;
                }
                break;
            case "keygen": {
                Answer<PublicKeys> answer = port.keygen(Inputs.keygen(run.getString("label"), run.getString("person")));
                if ("key_exists".equals(answer.refusal())) {
                    answer = port.pubkey();
                }
                got = got(answer);
                cause = answer.cause();
                if (answer.answered()) {
                    PublicKeys keys = answer.value();
                    report.keys(keys.keyClass, run.getString("person"), keys.kid, keys.sign, keys.agree);
                }
                report.hardware(Progress.hardware());
                break;
            }
            case "agree": {
                String[] asked = text("agree.txt").split("\n");
                Answer<String> answer = port.agree(Inputs.agree(asked[0], asked[2], asked[3]));
                got = got(answer);
                cause = answer.cause();
                if (answer.answered()) {
                    report.agreement(id, asked[0], asked[1], answer.value());
                    if (step.has("same_as") && !answer.value().equals(report.agreementKey(step.getString("same_as")))) {
                        got = "another key";
                    }
                }
                break;
            }
            case "render": {
                Answer<RenderText> answer = port.render(signInput(step));
                got = got(answer);
                cause = answer.cause();
                break;
            }
            case "sign": {
                Answer<Signed> answer = port.sign(signInput(step));
                got = got(answer);
                cause = answer.cause();
                if (answer.answered()) {
                    report.statement(id, answer.value().jws, answer.value().receiptId);
                }
                break;
            }
            default:
                throw new JSONException("no op " + step.getString("op"));
        }
        List<String> stages = Progress.takeStages();
        report.step(id, got, stages);
        report.hardwareErrors(Progress.hardware());
        List<String> expected = new ArrayList<>();
        for (int i = 0; i < step.getJSONArray("stages").length(); i++) {
            expected.add(step.getJSONArray("stages").getString(i));
        }
        boolean ok = got.equals(step.getString("got")) && stages.equals(expected);
        return new Outcome(got + " " + stages + (cause == null ? "" : " " + cause), ok);
    }
}
