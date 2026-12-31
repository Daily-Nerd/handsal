package dev.handsal.signer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.json.JSONException;
import org.json.JSONObject;

/** Reads of the repository, so that no test copies a value another file owns. */
final class Repo {
    private Repo() { }

    static Path path(String relative) {
        return Paths.get(System.getProperty("handsal.repo")).resolve(relative);
    }

    static String read(String relative) {
        try {
            return new String(Files.readAllBytes(path(relative)), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** The text of the requirement {@code id} of a spec file, up to the next heading. */
    static String requirement(String file, String id) {
        String text = read(file);
        int start = text.indexOf("\n### " + id + " ");
        if (start < 0) {
            throw new AssertionError(id);
        }
        int end = text.indexOf("\n## ", start + 4);
        int next = text.indexOf("\n### ", start + 4);
        return text.substring(start, next < 0 || (end >= 0 && end < next) ? end : next);
    }

    static JSONObject json(String relative) {
        try {
            return new JSONObject(read(relative));
        } catch (JSONException e) {
            throw new AssertionError(e);
        }
    }
}
