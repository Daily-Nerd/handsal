package dev.handsal.devicetest;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import dev.handsal.signer.Answer;
import dev.handsal.signer.HandsalSigner;
import dev.handsal.signer.PublicKeys;
import dev.handsal.signer.RenderText;
import dev.handsal.signer.Signed;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONException;

/**
 * The guided test on a phone: one button for each step of run.json, in order, and a report to verify on a computer. It
 * reaches the signer as any app does; it has no way to ask for a signature the person did not read.
 */
public final class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final List<Button> buttons = new ArrayList<>();
    private Report report;
    private GuidedRun run;
    private TextView log;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        log = new TextView(this);
        log.setTextIsSelectable(true);
        try {
            report = Report.of(saved(), apkSha256(), Build.MODEL + ", Android " + Build.VERSION.RELEASE);
            run = new GuidedRun(port(HandsalSigner.of(this)), getAssets()::open, report);
            for (String id : run.ids()) {
                step(column, id);
            }
        } catch (IOException | JSONException | NoSuchAlgorithmException e) {
            // a report that cannot be read is kept as it is and nothing is run over it
            Log.e("handsal-devicetest", "start", e);
            say(e.toString());
        }

        Button share = new Button(this);
        share.setText(R.string.share);
        share.setEnabled(report != null);
        share.setOnClickListener(v -> startActivity(Intent.createChooser(
                new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report.json()), null)));
        column.addView(share);
        column.addView(log);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(column);
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });
        setContentView(scroll);
    }

    private static GuidedRun.Port port(HandsalSigner signer) {
        return new GuidedRun.Port() {
            @Override public Answer<PublicKeys> keygen(byte[] input) {
                return signer.keygen(input);
            }

            @Override public Answer<PublicKeys> pubkey() {
                return signer.pubkey();
            }

            @Override public Answer<RenderText> render(byte[] input) {
                return signer.render(input);
            }

            @Override public Answer<Signed> sign(byte[] input) {
                return signer.sign(input);
            }

            @Override public Answer<String> agree(byte[] input) {
                return signer.agree(input);
            }
        };
    }

    private File reportFile() {
        return new File(getFilesDir(), "report.json");
    }

    private String saved() throws IOException {
        File file = reportFile();
        return file.exists() ? new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8) : null;
    }

    /** The installed APK: what names this build in the report. */
    private String apkSha256() throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream apk = new FileInputStream(getApplicationInfo().sourceDir)) {
            byte[] part = new byte[65536];
            for (int read; (read = apk.read(part)) > 0; ) {
                digest.update(part, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : digest.digest()) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    private int text(String name) {
        return getResources().getIdentifier(name, "string", getPackageName());
    }

    private void step(LinearLayout column, String id) {
        TextView what = new TextView(this);
        what.setText(text("step_" + id.replace('-', '_')));
        what.setPadding(16, 24, 16, 0);
        column.addView(what);
        Button button = new Button(this);
        button.setText(id);
        button.setAllCaps(false);
        button.setOnClickListener(v -> start(id));
        column.addView(button);
        buttons.add(button);
    }

    private void enable(boolean enabled) {
        buttons.forEach(b -> b.setEnabled(enabled));
    }

    private void start(String id) {
        enable(false);
        say(id + " ...");
        worker.execute(() -> {
            try {
                Thread.sleep(run.delayMillis(id));
                GuidedRun.Outcome outcome = run.run(id);
                save();
                say(id + ": " + (outcome.ok ? "OK" : "FAIL") + " (" + outcome.got + ")");
                List<String> questions = outcome.ok ? run.questions(id) : new ArrayList<>();
                if (questions.isEmpty()) {
                    main.post(() -> enable(true));
                } else {
                    String line = run.firstLine(id);
                    main.post(() -> ask(questions, 0, line));
                }
            } catch (Throwable thrown) {
                Log.e("handsal-devicetest", id, thrown);
                say(id + ": FAIL (" + thrown + ")");
                main.post(() -> enable(true));
            }
        });
    }

    /** One question at a time about what the person saw; the buttons come back after the last. */
    private void ask(List<String> questions, int next, String line) {
        if (next == questions.size()) {
            enable(true);
            return;
        }
        String question = questions.get(next);
        android.content.DialogInterface.OnClickListener answer = (dialog, which) -> {
            run.observed(question, which == AlertDialog.BUTTON_POSITIVE);
            save();
            say(question + ": " + (which == AlertDialog.BUTTON_POSITIVE));
            ask(questions, next + 1, line);
        };
        new AlertDialog.Builder(this)
                .setMessage(getString(text("question_" + question), line))
                .setPositiveButton(R.string.yes, answer)
                .setNegativeButton(R.string.no, answer)
                .setCancelable(false)
                .show();
    }

    private void say(String line) {
        main.post(() -> log.setText(line + "\n" + log.getText()));
    }

    private void save() {
        try {
            Files.write(reportFile().toPath(), report.json().getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            say("report.json: " + e);
        }
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }
}
