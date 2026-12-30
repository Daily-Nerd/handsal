package dev.handsal.devicetest;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import dev.handsal.signer.Answer;
import dev.handsal.signer.HandsalSigner;
import dev.handsal.signer.PublicKeys;
import dev.handsal.signer.Signed;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The guided test on a phone: one button for each step, in order, and a report to verify on a computer. It reaches the
 * signer as any app does; it has no way to ask for a signature the person did not read.
 */
public final class MainActivity extends Activity {
    private static final String PERSON = "prueba";
    /** Longer than the screen both ways, so that the person has to scroll. */
    private static final String DECISION = decision();
    /** Time to leave the app before it asks. */
    private static final long LEAVE_MILLIS = 6_000;

    private interface Step {
        /** Runs off the UI thread and records its own result. */
        void run(String id) throws Exception;
    }

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final List<Button> buttons = new ArrayList<>();
    private final List<String> ids = new ArrayList<>();
    private final List<Step> steps = new ArrayList<>();
    private HandsalSigner signer;
    private Report report;
    private TextView log;

    private static String decision() {
        StringBuilder text = new StringBuilder("line 01 of a long decision\n");
        for (int i = 2; i <= 60; i++) {
            text.append("line ").append(i < 10 ? "0" : "").append(i).append('\n');
        }
        text.append("a long line:");
        for (int i = 0; i < 30; i++) {
            text.append(" word").append(i);
        }
        return text.append(" END\nTHE LAST LINE\n").toString();
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        signer = HandsalSigner.of(this);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        step(column, "vectors", R.string.step_vectors, this::vectors);
        step(column, "keygen", R.string.step_keygen, this::keygen);
        step(column, "agree", R.string.step_agree, this::agree);
        step(column, "render", R.string.step_render, this::render);
        step(column, "sign", R.string.step_sign, id -> sign(id, "first", "ok"));
        step(column, "sign-again", R.string.step_sign_again, id -> sign(id, "second", "ok"));
        step(column, "cancel-screen", R.string.step_cancel_screen, id -> sign(id, "cancel", "user_cancel"));
        step(column, "cancel-prompt", R.string.step_cancel_prompt, id -> sign(id, "cancel", "user_cancel"));
        step(column, "call-in-background", R.string.step_call_in_background, id -> {
            Thread.sleep(LEAVE_MILLIS);
            sign(id, "background", "no_display");
        });
        step(column, "leave-while-reading", R.string.step_leave_while_reading, id -> sign(id, "leave", "no_display"));
        // last: they need a new fingerprint, which ends the signing key for good
        step(column, "invalidated-sign", R.string.step_invalidated_sign, id -> sign(id, "after", "key_unavailable"));
        step(column, "invalidated-agree", R.string.step_invalidated_agree, this::agreeAgain);

        Button share = new Button(this);
        share.setText(R.string.share);
        share.setOnClickListener(v -> startActivity(Intent.createChooser(
                new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report.json()), null)));
        column.addView(share);
        log = new TextView(this);
        log.setTextIsSelectable(true);
        column.addView(log);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(column);
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });
        setContentView(scroll);
        load();
    }

    private void step(LinearLayout column, String id, int text, Step step) {
        TextView what = new TextView(this);
        what.setText(text);
        what.setPadding(16, 24, 16, 0);
        column.addView(what);
        Button run = new Button(this);
        run.setText(id);
        run.setAllCaps(false);
        run.setOnClickListener(v -> start(id, step));
        column.addView(run);
        buttons.add(run);
        ids.add(id);
        steps.add(step);
    }

    private void load() {
        try {
            java.io.File file = new java.io.File(getFilesDir(), "report.json");
            report = file.exists()
                    ? Report.resume(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8))
                    : new Report(Build.MODEL + ", Android " + Build.VERSION.RELEASE, ids.toArray(new String[0]));
        } catch (IOException | org.json.JSONException e) {
            // a report that cannot be read is kept as it is and nothing is run over it
            say("report.json: " + e);
            buttons.forEach(b -> b.setEnabled(false));
        }
    }

    private void start(String id, Step step) {
        buttons.forEach(b -> b.setEnabled(false));
        say(id + " ...");
        worker.execute(() -> {
            try {
                step.run(id);
            } catch (Throwable thrown) {
                record(id, thrown.toString(), false);
                Log.e("handsal-devicetest", id, thrown);
            }
            main.post(() -> buttons.forEach(b -> b.setEnabled(true)));
        });
    }

    private void say(String line) {
        main.post(() -> log.setText(line + "\n" + log.getText()));
    }

    private void record(String id, String got, boolean ok) {
        report.step(id, got, ok);
        try {
            Files.write(new java.io.File(getFilesDir(), "report.json").toPath(),
                    report.json().getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            say("report.json: " + e);
        }
        say(id + ": " + (ok ? "OK" : "FAIL") + " (" + got + ")");
    }

    private static String got(Answer<?> answer) {
        String got = answer.answered() ? "ok" : answer.unavailable() ? "unavailable" : answer.refusal();
        return answer.cause() == null ? got : got + " " + answer.cause();
    }

    private void vectors(String id) throws IOException {
        try (InputStream file = getAssets().open("vectors.bin")) {
            Vectors vectors = Vectors.run(file);
            report.vectors(vectors);
            record(id, vectors.ran + " vectors, failed " + vectors.failed, vectors.failed.isEmpty());
        }
    }

    private void keygen(String id) {
        Answer<PublicKeys> answer = signer.keygen(Inputs.keygen("celular", PERSON));
        if ("key_exists".equals(answer.refusal())) {
            answer = signer.pubkey();
        }
        if (answer.answered()) {
            PublicKeys keys = answer.value();
            report.keys(keys.keyClass, PERSON, keys.kid, keys.sign, keys.agree);
        }
        record(id, got(answer), answer.answered());
    }

    /** The context and the fixture peer the build took from the repository: context, label, x, y. */
    private String[] agreeAsset() throws IOException {
        try (InputStream file = getAssets().open("agree.txt")) {
            byte[] bytes = new byte[4096];
            int length = 0;
            for (int read; (read = file.read(bytes, length, bytes.length - length)) > 0; ) {
                length += read;
            }
            return new String(bytes, 0, length, StandardCharsets.UTF_8).split("\n");
        }
    }

    private void agree(String id) throws IOException {
        String[] asset = agreeAsset();
        Answer<String> answer = signer.agree(Inputs.agree(asset[0], asset[2], asset[3]));
        if (answer.answered()) {
            report.agreement(asset[0], asset[1], answer.value());
        }
        record(id, got(answer), answer.answered());
    }

    private void agreeAgain(String id) throws IOException {
        String[] asset = agreeAsset();
        Answer<String> answer = signer.agree(Inputs.agree(asset[0], asset[2], asset[3]));
        boolean same = answer.answered() && answer.value().equals(report.firstAgreementKey());
        record(id, same ? "ok, the same key" : got(answer), same);
    }

    private void render(String id) {
        Answer<?> answer = signer.render(Inputs.sign("render", DECISION));
        record(id, got(answer), answer.answered());
    }

    private void sign(String id, String subject, String expected) {
        Answer<Signed> answer = signer.sign(Inputs.sign(subject, DECISION));
        if (answer.answered()) {
            report.statement(answer.value().jws, answer.value().receiptId, subject, DECISION);
        }
        String got = answer.answered() ? "ok" : answer.unavailable() ? "unavailable" : answer.refusal();
        record(id, got(answer), got.equals(expected));
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }
}
