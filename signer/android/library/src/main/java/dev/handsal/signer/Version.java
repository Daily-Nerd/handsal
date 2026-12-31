package dev.handsal.signer;

import java.util.Collections;
import java.util.List;

/** The answer of {@code version} (SG-02). */
public final class Version {
    public final String keyClass;
    public final String implementation;
    public final String spec;
    public final List<String> profiles;

    Version(String keyClass, String implementation, String spec, List<String> profiles) {
        this.keyClass = keyClass;
        this.implementation = implementation;
        this.spec = spec;
        this.profiles = Collections.unmodifiableList(profiles);
    }
}
