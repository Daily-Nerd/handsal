package dev.handsal.signer;

import java.util.UUID;

/**
 * Names one screen, so that only the activity started for it finds it. An intent outlives its process: the name has
 * to be one that no other process makes again.
 */
final class ScreenToken {
    private ScreenToken() { }

    static String next() {
        return UUID.randomUUID().toString();
    }
}
