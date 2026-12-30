package dev.handsal.devicetest;

import java.util.Base64;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** What a run of the tests leaves to be verified on a computer (verify.py reads it). No secret is in it. */
public final class Report {
    private final JSONObject all;

    private Report(JSONObject all) {
        this.all = all;
    }

    public Report(String device, String... planned) {
        this(object("device", device, "planned", new JSONArray(java.util.Arrays.asList(planned)), "steps", new JSONArray(),
                "statements", new JSONArray(), "agreements", new JSONArray()));
    }

    /** A report written by {@link #json}, to go on after the app was restarted. */
    public static Report resume(String json) throws JSONException {
        return new Report(new JSONObject(json));
    }

    private JSONArray list(String name) {
        return all.optJSONArray(name);
    }

    private void put(String name, Object value) {
        try {
            all.put(name, value);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The key of the first agreement, or {@code null}: what a later one has to equal. */
    public String firstAgreementKey() {
        JSONObject first = list("agreements").optJSONObject(0);
        return first == null ? null : first.optString("key");
    }

    private static JSONObject object(Object... pairs) {
        JSONObject object = new JSONObject();
        try {
            for (int i = 0; i < pairs.length; i += 2) {
                object.put((String) pairs[i], pairs[i + 1]);
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        return object;
    }

    private static JSONObject point(byte[] point) {
        Base64.Encoder base64url = Base64.getUrlEncoder().withoutPadding();
        return object("x", base64url.encodeToString(java.util.Arrays.copyOfRange(point, 1, 33)),
                "y", base64url.encodeToString(java.util.Arrays.copyOfRange(point, 33, 65)));
    }

    public void step(String id, String got, boolean ok) {
        list("steps").put(object("id", id, "got", got, "ok", ok));
    }

    public void keys(String keyClass, String person, String kid, byte[] sign, byte[] agree) {
        put("keys", object("class", keyClass, "person", person, "kid", kid, "sign", point(sign), "agree", point(agree)));
    }

    public void statement(String jws, String receiptId, String subject, String decision) {
        list("statements").put(object("jws", jws, "receipt_id", receiptId, "action", Inputs.ACTION,
                "consumer", Inputs.CONSUMER, "subject", subject, "decision_b64", Inputs.decisionBase64(decision)));
    }

    public void agreement(String context, String peer, String key) {
        list("agreements").put(object("context", context, "peer", peer, "key", key));
    }

    public void vectors(Vectors vectors) {
        put("vectors", object("ran", vectors.ran, "failed", new JSONArray(vectors.failed)));
    }

    public String json() {
        try {
            return all.toString(1);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }
}
