package dev.handsal.signer;

/** The signer's own channel to the person for one call (SG-07). */
interface Screen {
    /** Whether the calling thread is the one that draws: a call from it could never be answered. */
    boolean onUiThread();

    /** {@code no_display} when the person cannot be shown anything now. */
    void open() throws Refusal;

    /** Adds {@code text} as given, and returns once it is on screen. */
    void show(String text) throws Refusal;

    /** Returns once the person has seen all of the text and confirmed it. */
    void confirm() throws Refusal;

    void close();
}
