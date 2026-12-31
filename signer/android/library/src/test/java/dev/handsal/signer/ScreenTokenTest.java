package dev.handsal.signer;

import static org.junit.Assert.assertNotEquals;

import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/** The platform restores an activity, and the token in its intent, in a process that did not make it. */
public class ScreenTokenTest {
    /** The first token of a process that has just started: the class loaded anew, with its state as at the start. */
    private static String firstOfAFreshProcess() throws Exception {
        List<URL> path = new ArrayList<>();
        for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
            path.add(new File(entry).toURI().toURL());
        }
        try (URLClassLoader fresh = new URLClassLoader(path.toArray(new URL[0]), ClassLoader.getSystemClassLoader().getParent())) {
            Method next = fresh.loadClass("dev.handsal.signer.ScreenToken").getDeclaredMethod("next");
            next.setAccessible(true);
            return (String) next.invoke(null);
        }
    }

    @Test public void noTwoProcessesMakeTheSameToken() throws Exception {
        assertNotEquals(firstOfAFreshProcess(), firstOfAFreshProcess());
    }

    @Test public void noTwoScreensOfAProcessShareOne() {
        assertNotEquals(ScreenToken.next(), ScreenToken.next());
    }
}
