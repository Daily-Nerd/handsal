package dev.handsal.signer;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * How far the last calls got and what the key store said, for the device test app. This class is in the device test
 * build only. It hands out names, and nothing that changes what the signer does.
 */
public final class Progress {
    private static final List<String> STAGES = new ArrayList<>();
    private static final Map<String, String> HARDWARE = new LinkedHashMap<>();

    private Progress() { }

    static synchronized void stage(String name) {
        // one call shows several texts: that is one stage
        if (STAGES.isEmpty() || !STAGES.get(STAGES.size() - 1).equals(name)) {
            STAGES.add(name);
        }
    }

    static synchronized void hardware(String name, String value) {
        HARDWARE.put(name, value);
    }

    static synchronized void error(String what) {
        HARDWARE.merge("errors", what, (all, more) -> all + "\n" + more);
    }

    /** The stages reached since the last time this was asked. */
    public static synchronized List<String> takeStages() {
        List<String> stages = new ArrayList<>(STAGES);
        STAGES.clear();
        return stages;
    }

    public static synchronized Map<String, String> hardware() {
        return new LinkedHashMap<>(HARDWARE);
    }
}
