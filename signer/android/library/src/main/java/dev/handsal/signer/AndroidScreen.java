package dev.handsal.signer;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import java.util.concurrent.atomic.AtomicLong;

/**
 * {@link Screen} as a {@link RenderActivity} of the library. One screen of the process is up at a time: the one
 * whose call is running, or the one a finished {@code keygen} left for the person to read.
 */
final class AndroidScreen implements Screen {
    /** How long a view may take to be on screen before it counts as not presented. */
    private static final long PRESENT_MILLIS = 5_000;
    static final String TOKEN = "dev.handsal.signer.screen";
    private static final AtomicLong TOKENS = new AtomicLong();

    /** Guarded by the class. */
    private static AndroidScreen current;

    final ScreenSession session = new ScreenSession();
    private final long token = TOKENS.incrementAndGet();
    private final Context app;
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile RenderActivity activity;
    private volatile Runnable whenGone;
    private volatile boolean asking;
    private volatile boolean closed;
    private boolean started;

    AndroidScreen(Context app) {
        this.app = app;
    }

    /** The screen an activity was started for, or {@code null}: a process that was restarted has none. */
    static synchronized AndroidScreen find(long token) {
        return current != null && current.token == token ? current : null;
    }

    private static synchronized boolean claim(AndroidScreen screen) {
        if (current == screen) {
            return true;
        }
        if (current != null && !current.closed) {
            return false;
        }
        if (current != null) {
            current.finish();
        }
        current = screen;
        return true;
    }

    @Override public boolean onUiThread() {
        return Looper.getMainLooper().isCurrentThread();
    }

    @Override public void open() throws Refusal {
        ActivityManager.RunningAppProcessInfo process = new ActivityManager.RunningAppProcessInfo();
        ActivityManager.getMyMemoryState(process);
        if (process.importance != ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND) {
            throw new Refusal("no_display");
        }
    }

    @Override public void show(String text) throws Refusal {
        if (!claim(this)) {
            throw new Refusal("no_display");
        }
        int revision = session.append(text);
        if (!started) {
            started = true;
            try {
                app.startActivity(new Intent(app, RenderActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        .putExtra(TOKEN, token));
            } catch (RuntimeException e) {
                session.lost();
                throw new Refusal("no_display", e);
            }
        } else {
            refresh();
        }
        // the platform drops a start it does not allow without a word, so presence is waited for
        if (!session.awaitPresented(revision, PRESENT_MILLIS)) {
            session.lost();
            throw new Refusal("no_display");
        }
    }

    @Override public void confirm() throws Refusal {
        asking = true;
        refresh();
        session.awaitDecision();
    }

    /** A screen that asked for a confirmation closes with its call; one that only showed text stays to be read. */
    @Override public void close() {
        closed = true;
        if (asking || !session.awaitPresented(session.revision(), 0)) {
            finish();
        } else {
            refresh();
        }
    }

    private void refresh() {
        main.post(() -> {
            RenderActivity shown = activity;
            if (shown != null) {
                shown.refresh();
            }
        });
    }

    private void finish() {
        main.post(() -> {
            RenderActivity shown = activity;
            if (shown != null) {
                shown.finish();
            }
        });
    }

    boolean asking() {
        return asking;
    }

    boolean closed() {
        return closed;
    }

    RenderActivity activity() {
        return activity;
    }

    void attach(RenderActivity shown) {
        activity = shown;
    }

    /** The view stopped being visible, or is gone. */
    void gone(RenderActivity shown) {
        if (activity != shown) {
            return;
        }
        session.lost();
        Runnable then = whenGone;
        if (then != null) {
            then.run();
        }
    }

    void whenGone(Runnable then) {
        whenGone = then;
    }
}
