package dev.handsal.signer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeFalse;

import java.nio.charset.StandardCharsets;
import org.json.JSONArray;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** The library an app links, over its own native library. */
public class ShippedRefusesTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private static boolean registered() throws Exception {
        String heading = Repo.requirement("spec/profile.md", "KC-10");
        String androidClass = heading.split("`")[1];
        JSONArray classes = Repo.json("spec/registry.json").getJSONArray("key_classes");
        for (int i = 0; i < classes.length(); i++) {
            if (classes.getJSONObject(i).getString("id").equals(androidClass)) {
                return true;
            }
        }
        return false;
    }

    @Test public void whileItsClassIsUnregisteredEveryKeyCommandIsRefusedAndNoKeyIsTouched() throws Exception {
        assumeFalse("the registry lists the class now", registered());
        FakeKeystore store = new FakeKeystore();
        FakePerson person = new FakePerson();
        Bridge bridge = new Bridge(store, person, person, folder.getRoot());
        byte[] keygen = "{\"label\":\"phone\",\"person\":\"alice\"}".getBytes(StandardCharsets.UTF_8);
        assertEquals("internal", bridge.version().refusal());
        assertEquals("internal", bridge.keygen(keygen).refusal());
        assertEquals("internal", bridge.sign(keygen).refusal());
        assertTrue(bridge.pubkey().unavailable());
        assertTrue(store.log.isEmpty() && person.log.isEmpty());
    }
}
