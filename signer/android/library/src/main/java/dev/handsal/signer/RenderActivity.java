package dev.handsal.signer;

import android.app.Activity;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup.LayoutParams;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedDispatcher;

/**
 * The render view of SG-07: the text as given, never re-wrapped, scrolled both ways, with the confirmation offered
 * only once its ends were on screen. It is not exported and does nothing without a running call: an instance the
 * platform restores after the process died finds no screen and closes.
 *
 * <p>Public because the platform creates it. It offers nothing to a caller.
 */
public final class RenderActivity extends Activity {
    private AndroidScreen screen;
    private TextView text;
    private TextView hint;
    private ScrollView vertical;
    private HorizontalScrollView horizontal;
    private Button confirm;
    private Button cancel;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        screen = AndroidScreen.find(getIntent().getLongExtra(AndroidScreen.TOKEN, 0));
        if (screen == null) {
            finish();
            return;
        }
        text = new TextView(this);
        text.setTypeface(Typeface.MONOSPACE);
        text.setHorizontallyScrolling(true);
        // the bytes in their order, one glyph for each character
        text.setTextDirection(View.TEXT_DIRECTION_LTR);
        text.setFontFeatureSettings("'liga' 0, 'calt' 0");
        int pad = Math.round(8 * getResources().getDisplayMetrics().density);
        text.setPadding(pad, pad, pad, pad);

        horizontal = new HorizontalScrollView(this);
        horizontal.addView(text, new LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT));
        vertical = new ScrollView(this);
        vertical.addView(horizontal);
        vertical.setOnScrollChangeListener((v, x, y, oldX, oldY) -> measure());
        horizontal.setOnScrollChangeListener((v, x, y, oldX, oldY) -> measure());

        hint = new TextView(this);
        hint.setText(R.string.handsal_hint);
        hint.setPadding(pad, 0, pad, 0);
        confirm = new Button(this);
        confirm.setText(R.string.handsal_confirm);
        confirm.setOnClickListener(v -> {
            screen.session.confirm();
            refresh();
        });
        cancel = new Button(this);
        cancel.setOnClickListener(v -> back());

        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.addView(vertical, new LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, 0, 1));
        all.addView(hint);
        all.addView(confirm);
        all.addView(cancel);
        all.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });
        setContentView(all);
        // before a draw the layout is that of the text about to be drawn: only then can it count as shown
        all.getViewTreeObserver().addOnPreDrawListener(() -> {
            presented();
            return true;
        });
        setTitle(R.string.handsal_screen_title);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        }
        screen.attach(this);
        refresh();
    }

    void refresh() {
        String shown = screen.session.text();
        if (!shown.contentEquals(text.getText())) {
            text.setText(shown);
        }
        boolean asking = screen.asking() && !screen.closed();
        confirm.setVisibility(asking ? View.VISIBLE : View.GONE);
        hint.setVisibility(asking ? View.VISIBLE : View.GONE);
        cancel.setText(screen.closed() ? R.string.handsal_close : R.string.handsal_cancel);
        confirm.setEnabled(screen.session.canConfirm());
        // presented at the next draw, which an unchanged text would not ask for
        text.invalidate();
    }

    private void presented() {
        if (!hasWindowFocus() || text.getLayout() == null) {
            return;
        }
        int revision = screen.session.revision();
        if (!screen.session.text().contentEquals(text.getText())) {
            return;
        }
        screen.session.presented(revision);
        measure();
    }

    private void measure() {
        screen.session.reached(!vertical.canScrollVertically(1), !horizontal.canScrollHorizontally(1));
        confirm.setEnabled(screen.session.canConfirm());
    }

    private void back() {
        if (screen.closed()) {
            finish();
        } else {
            screen.session.cancel();
        }
    }

    /** Before 13 the platform reports back here and to no dispatcher. */
    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        back();
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        // no touch counts while another window covers this one
        return ScreenSession.covered(event.getFlags()) || super.dispatchTouchEvent(event);
    }

    @Override
    public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (focused && screen != null) {
            text.invalidate();
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (screen != null) {
            screen.gone(this);
        }
    }

    @Override
    protected void onDestroy() {
        if (screen != null) {
            screen.gone(this);
        }
        super.onDestroy();
    }
}
