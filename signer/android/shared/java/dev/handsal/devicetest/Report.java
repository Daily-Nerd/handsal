package dev.handsal.devicetest;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * What a run leaves to be verified on a computer: what happened, never what should have. It names the build of the app
 * that wrote it. No secret is in it.
 */
public final class Report {
    private final JSONObject all;

    private Report(JSONObject all) {
        this.all = all;
    }

    /**
     * The report to go on with in the app whose APK hashes to {@code apk}: the saved one if this build wrote it, else
     * an empty one.
     */
    public static Report of(String saved, String apk, String device) throws JSONException {
        if (saved != null) {
            JSONObject read = new JSONObject(saved);
            if (apk.equals(read.optString("apk_sha256"))) {
                return new Report(read);
            }
        }
        return new Report(object("apk_sha256", apk, "device", device, "steps", new JSONArray(),
                "statements", new JSONObject(), "agreements", new JSONObject(), "observed", new JSONObject()));
    }

    private static JSONObject object(Object... pairs) {
        JSONObject object = new JSONObject();
        for (int i = 0; i < pairs.length; i += 2) {
            put(object, (String) pairs[i], pairs[i + 1]);
        }
        return object;
    }

    private static void put(JSONObject object, String name, Object value) {
        try {
            object.put(name, value);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private JSONObject section(String name) {
        return all.optJSONObject(name);
    }

    private static JSONObject point(byte[] point) {
        Base64.Encoder base64url = Base64.getUrlEncoder().withoutPadding();
        return object("x", base64url.encodeToString(java.util.Arrays.copyOfRange(point, 1, 33)),
                "y", base64url.encodeToString(java.util.Arrays.copyOfRange(point, 33, 65)));
    }

    void step(String id, String got, List<String> stages) {
        all.optJSONArray("steps").put(object("id", id, "got", got, "stages", new JSONArray(stages)));
    }

    void keys(String keyClass, String person, String kid, byte[] sign, byte[] agree) {
        put(all, "keys", object("class", keyClass, "person", person, "kid", kid, "sign", point(sign),
                "agree", point(agree)));
    }

    /** What was learned of the hardware while the key was made. A run that found the key made learns nothing. */
    void hardware(Map<String, String> facts) {
        if (facts.containsKey("sign_level")) {
            put(all, "hardware", new JSONObject(facts));
        }
    }

    /** Exceptions of the key store, kept even when no key came of them. */
    void hardwareErrors(Map<String, String> facts) {
        if (facts.containsKey("errors")) {
            put(all, "key_store_errors", facts.get("errors"));
        }
    }

    void statement(String step, String jws, String receiptId) {
        put(section("statements"), step, object("jws", jws, "receipt_id", receiptId));
    }

    void agreement(String step, String context, String peer, String key) {
        put(section("agreements"), step, object("context", context, "peer", peer, "key", key));
    }

    String agreementKey(String step) {
        JSONObject agreement = section("agreements").optJSONObject(step);
        return agreement == null ? null : agreement.optString("key");
    }

    void observed(String question, boolean yes) {
        put(section("observed"), question, yes);
    }

    void vectors(Vectors vectors) {
        put(all, "vectors", object("ran", vectors.ran, "failed", new JSONArray(vectors.failed)));
    }

    public String json() {
        try {
            return all.toString(1);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }
}
