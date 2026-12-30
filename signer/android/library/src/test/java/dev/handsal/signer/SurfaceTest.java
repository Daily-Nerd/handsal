package dev.handsal.signer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** What code outside the library can reach: the commands, their answers, and no way to the key. */
public class SurfaceTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    /** Whether the compiler of this JDK accepts {@code body} in a class of another package. */
    private boolean compiles(String body) throws Exception {
        java.io.File source = new java.io.File(folder.getRoot(), "Outsider.java");
        java.nio.file.Files.write(source.toPath(), ("package outsider; final class Outsider { "
                + "void use(android.content.Context c) throws Throwable { " + body + " } }").getBytes("UTF-8"));
        java.io.File log = new java.io.File(folder.getRoot(), "javac.log");
        int exit = new ProcessBuilder(System.getProperty("java.home") + "/bin/javac", "-proc:none", "-classpath",
                System.getProperty("java.class.path"), "-d", folder.getRoot().getPath(), source.getPath())
                .redirectErrorStream(true).redirectOutput(log).start().waitFor();
        String said = new String(java.nio.file.Files.readAllBytes(log.toPath()), "UTF-8");
        // a refusal has to be the one about access, not a broken test
        assertTrue(said, exit == 0 || said.contains("is not public") || said.contains("has private access") || said.contains("inaccessible class or interface")
                || said.contains("cannot be accessed from outside package"));
        return exit == 0;
    }

    @Test public void theCompilerKeepsEverythingButTheSignerPrivateToTheLibrary() throws Exception {
        assertTrue("the positive twin", compiles("dev.handsal.signer.HandsalSigner.of(c).sign(new byte[0]);"));
        for (String reach : new String[] {
                "dev.handsal.signer.KeyStoreBackend.class.getName();",
                "dev.handsal.signer.Bridge.class.getName();",
                "dev.handsal.signer.Wiring.class.getName();",
                "dev.handsal.signer.AndroidKeystore.class.getName();",
                "dev.handsal.signer.Keystore.class.getName();",
                "dev.handsal.signer.Keystore.Facts.class.getName();",
                "dev.handsal.signer.AndroidBiometrics.class.getName();",
                "new dev.handsal.signer.HandsalSigner(c);",
                "new dev.handsal.signer.Answer<String>(null, null, null);",
                "new dev.handsal.signer.Signed(\"\", \"\");",
                "new dev.handsal.signer.PublicKeys(\"\", \"\", null, null);"}) {
            assertFalse(reach, compiles(reach));
        }
    }

    private static boolean reachable(Class<?> type) {
        return Modifier.isPublic(type.getModifiers())
                && (type.getEnclosingClass() == null || reachable(type.getEnclosingClass()));
    }

    private static Set<String> publicClasses() throws Exception {
        String location = HandsalSigner.class.getProtectionDomain().getCodeSource().getLocation().getPath();
        java.util.stream.Stream<String> names;
        if (location.endsWith(".jar")) {
            try (JarFile jar = new JarFile(location)) {
                names = jar.stream().map(java.util.zip.ZipEntry::getName).collect(java.util.stream.Collectors.toList()).stream();
            }
        } else {
            java.nio.file.Path root = java.nio.file.Paths.get(location);
            names = java.nio.file.Files.walk(root).map(p -> root.relativize(p).toString());
        }
        Set<String> found = new TreeSet<>();
        for (String name : (Iterable<String>) names::iterator) {
            if (name.startsWith("dev/handsal/signer/") && name.endsWith(".class") && !name.contains("Test")
                    && !name.matches(".*/R(\\$.*)?\\.class")) {
                Class<?> type = Class.forName(name.substring(0, name.length() - 6).replace('/', '.'), false,
                        HandsalSigner.class.getClassLoader());
                // a public member of a package-private type is reachable by nobody outside
                if (reachable(type)) {
                    found.add(type.getSimpleName());
                }
            }
        }
        return found;
    }

    @Test public void thePublicClassesAreTheSignerItsAnswersAndTheScreen() throws Exception {
        // RenderActivity is public because the platform creates it; see the test of its methods
        Set<String> expected = new TreeSet<>(Arrays.asList("Answer", "HandsalSigner", "PublicKeys", "RenderActivity",
                "RenderText", "Signed", "Version"));
        // how far a call got, for the device test app; the shipped library has no such class
        if (System.getProperty("handsal.flavor").equals("devicetest")) {
            expected.add("Progress");
        }
        assertEquals(expected, publicClasses());
    }

    private static Set<String> publicMethods(Class<?> type) {
        Set<String> found = new TreeSet<>();
        for (Method method : type.getDeclaredMethods()) {
            if (Modifier.isPublic(method.getModifiers()) && !method.isSynthetic()) {
                found.add(method.getName());
            }
        }
        return found;
    }

    /** The commands of SG-01, read from the spec, but the one of the Windows host. */
    @Test public void theSignerOffersTheCommandsOfTheSpecAndNoOther() {
        String sg01 = Repo.requirement("spec/profile-part3.md", "SG-01");
        String listed = sg01.split("`handsal-sign <command>`:")[1].split("\\. ")[0];
        Set<String> commands = new TreeSet<>();
        Matcher backticked = Pattern.compile("`([a-z-]+)`").matcher(listed);
        while (backticked.find()) {
            commands.add(backticked.group(1));
        }
        assertTrue(commands.remove("pin-read"));
        commands.add("of");
        assertEquals(commands, publicMethods(HandsalSigner.class));
    }

    @Test public void theScreenOffersOnlyWhatThePlatformCalls() throws Exception {
        for (String name : publicMethods(RenderActivity.class)) {
            // every one of them overrides a method of the platform's Activity
            assertTrue(name, Arrays.stream(android.app.Activity.class.getMethods()).anyMatch(m -> m.getName().equals(name)));
        }
    }
}
