package dev.handsal.signer;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import java.security.Signature;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

/** {@link Biometrics} over the platform's {@link BiometricPrompt}, on the signer's own screen. */
final class AndroidBiometrics implements Biometrics {
    private final Context app;
    private final AndroidScreen screen;

    AndroidBiometrics(Context app, AndroidScreen screen) {
        this.app = app;
        this.screen = screen;
    }

    @Override public int canAuthenticate() {
        return app.getSystemService(BiometricManager.class)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
    }

    @Override public Signature authenticate(Signature signature, String promptLine) throws Refusal {
        Activity activity = screen.activity();
        if (activity == null) {
            throw new Refusal("no_display");
        }
        CountDownLatch over = new CountDownLatch(1);
        AtomicReference<Signature> authorized = new AtomicReference<>();
        AtomicReference<Refusal> refused = new AtomicReference<>(new Refusal("internal"));
        CancellationSignal cancel = new CancellationSignal();
        new Handler(Looper.getMainLooper()).post(() -> {
            // the screen goes away on this thread only, so it cannot go between this and the registration below
            if (screen.session.isLost()) {
                refused.set(new Refusal("no_display"));
                over.countDown();
                return;
            }
            try {
                BiometricPrompt prompt = new BiometricPrompt.Builder(activity)
                        .setTitle(activity.getText(R.string.handsal_prompt_title))
                        // line 1 of the render, whole and unchanged (SG-07)
                        .setDescription(promptLine)
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .setConfirmationRequired(true)
                        .setNegativeButton(activity.getText(R.string.handsal_cancel), activity.getMainExecutor(),
                                (dialog, which) -> {
                                    refused.set(new Refusal("user_cancel"));
                                    over.countDown();
                                })
                        .build();
                prompt.authenticate(new BiometricPrompt.CryptoObject(signature), cancel, activity.getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                                authorized.set(result.getCryptoObject().getSignature());
                                over.countDown();
                            }

                            @Override
                            public void onAuthenticationError(int code, CharSequence message) {
                                refused.set(new Refusal(Outcomes.ofPromptError(code)));
                                over.countDown();
                            }
                        });
                // the platform ends a prompt whose screen is gone; this makes sure of it. Cancelled earlier than
                // this, a prompt would never answer at all.
                screen.whenGone(cancel::cancel);
            } catch (RuntimeException e) {
                refused.set(new Refusal("internal", e));
                over.countDown();
            }
        });
        try {
            over.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancel.cancel();
            throw new Refusal("internal", e);
        }
        if (authorized.get() == null) {
            throw refused.get();
        }
        return authorized.get();
    }
}
