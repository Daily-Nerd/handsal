package dev.handsal.signer;

/**
 * What the signer port answered (CF-20): a value, a refusal with its SG-08 code, or no answer a signer could give.
 * There is no fourth case and no partial value.
 */
public final class Answer<T> {
    private final T value;
    private final String refusal;
    private final Throwable cause;

    private Answer(T value, String refusal, Throwable cause) {
        this.value = value;
        this.refusal = refusal;
        this.cause = cause;
    }

    static <T> Answer<T> of(T value, Throwable cause) {
        return new Answer<>(value, null, cause);
    }

    static <T> Answer<T> refused(String code, Throwable cause) {
        return new Answer<>(null, code, cause);
    }

    static <T> Answer<T> unavailableFor(Throwable cause) {
        return new Answer<>(null, null, cause);
    }

    public boolean answered() {
        return value != null;
    }

    public T value() {
        if (value == null) {
            throw new IllegalStateException("the signer gave no value: " + (refusal == null ? "unavailable" : refusal));
        }
        return value;
    }

    /** The SG-08 code, or {@code null}. */
    public String refusal() {
        return refusal;
    }

    /** {@code signer_unavailable}. */
    public boolean unavailable() {
        return value == null && refusal == null;
    }

    /** What the platform side raised on the way, for diagnosis, or {@code null}. It decides nothing. */
    public Throwable cause() {
        return cause;
    }
}
