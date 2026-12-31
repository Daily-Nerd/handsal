package dev.handsal.signer;

import static org.junit.Assert.assertEquals;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.Test;

/** The libraries built for the phone export their lists and nothing else (signer/ffi/exports). */
public class ExportsTest {
    private static List<String> exported(File library) throws Exception {
        Process nm = new ProcessBuilder(System.getProperty("handsal.nm"), "-D", "--defined-only", library.getPath())
                .redirectErrorStream(true).start();
        List<String> names = new ArrayList<>();
        try (BufferedReader out = new BufferedReader(new InputStreamReader(nm.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line = out.readLine(); line != null; line = out.readLine()) {
                String[] parts = line.trim().split("\\s+");
                names.add(parts[parts.length - 1]);
            }
        }
        assertEquals(0, nm.waitFor());
        Collections.sort(names);
        return names;
    }

    @Test public void eachLibraryOfTheApkExportsItsList() throws Exception {
        String flavor = System.getProperty("handsal.flavor");
        Map<String, List<String>> expected = new TreeMap<>();
        expected.put("libhandsal_ffi.so", Arrays.asList(Repo.read("signer/ffi/exports/" + flavor + ".txt").split("\n")));
        // the JNI files register their one method themselves
        expected.put("libhandsal_jni.so", Arrays.asList("JNI_OnLoad"));
        if (flavor.equals("devicetest")) {
            expected.put("libhandsal_conformance_jni.so", Arrays.asList("JNI_OnLoad"));
        }
        Map<String, List<String>> found = new TreeMap<>();
        for (File library : new File(System.getProperty("handsal.jniLibs"), "arm64-v8a").listFiles()) {
            found.put(library.getName(), exported(library));
        }
        assertEquals(expected, found);
    }
}
