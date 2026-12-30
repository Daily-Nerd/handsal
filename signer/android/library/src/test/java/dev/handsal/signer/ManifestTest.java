package dev.handsal.signer;

import static org.junit.Assert.assertEquals;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/** The library's manifest, as merged: one permission, and nothing of the app's data leaves the device. */
public class ManifestTest {
    private static Element root(File file) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).getDocumentElement();
    }

    private static List<Element> all(Element from, String tag) {
        NodeList nodes = from.getElementsByTagName(tag);
        List<Element> out = new ArrayList<>();
        for (int i = 0; i < nodes.getLength(); i++) {
            out.add((Element) nodes.item(i));
        }
        return out;
    }

    private static Element manifest() throws Exception {
        return root(new File(System.getProperty("handsal.manifest")));
    }

    @Test public void thePermissionsAreTheBiometricOneAndHidingOverlays() throws Exception {
        List<String> asked = new ArrayList<>();
        for (Element element : all(manifest(), "uses-permission")) {
            asked.add(element.getAttribute("android:name"));
        }
        java.util.Collections.sort(asked);
        assertEquals(Arrays.asList("android.permission.HIDE_OVERLAY_WINDOWS", "android.permission.USE_BIOMETRIC"), asked);
        assertEquals(0, all(manifest(), "uses-permission-sdk-23").size());
        assertEquals(0, all(manifest(), "permission").size());
    }

    @Test public void nothingIsBackedUp() throws Exception {
        Element application = all(manifest(), "application").get(0);
        assertEquals("false", application.getAttribute("android:allowBackup"));
        assertEquals("false", application.getAttribute("android:fullBackupContent"));
        assertEquals("@xml/handsal_data_extraction_rules", application.getAttribute("android:dataExtractionRules"));
    }

    @Test public void nothingIsTransferredToAnotherDevice() throws Exception {
        // every domain the platform's rules know
        Set<String> domains = new TreeSet<>(Arrays.asList("root", "file", "database", "sharedpref", "external",
                "device_root", "device_file", "device_database", "device_sharedpref"));
        Element rules = root(Repo.path("signer/android/library/src/main/res/xml/handsal_data_extraction_rules.xml").toFile());
        assertEquals(0, all(rules, "include").size());
        for (String section : new String[] {"cloud-backup", "device-transfer"}) {
            Set<String> excluded = new TreeSet<>();
            for (Element exclude : all(all(rules, section).get(0), "exclude")) {
                assertEquals("a whole domain", "", exclude.getAttribute("path"));
                excluded.add(exclude.getAttribute("domain"));
            }
            assertEquals(section, domains, excluded);
        }
    }

    @Test public void theScreenIsNotExported() throws Exception {
        List<Element> activities = all(manifest(), "activity");
        assertEquals(1, activities.size());
        assertEquals("false", activities.get(0).getAttribute("android:exported"));
        assertEquals(0, all(manifest(), "intent-filter").size());
        assertEquals(0, all(manifest(), "service").size() + all(manifest(), "receiver").size() + all(manifest(), "provider").size());
    }
}
