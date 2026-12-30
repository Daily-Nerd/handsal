package dev.handsal.signer;

import static dev.handsal.signer.Rig.value;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** Three prompts in this class: the limit is the process's, and each test class is one process. */
public class SignPathTest {
    /** One folder for the life of the class: the process's prompt lock is in the folder of its first call. */
    @ClassRule public static final TemporaryFolder FOLDERS = new TemporaryFolder();

    private File root() {
        try {
            return FOLDERS.newFolder();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test public void aKeyIsMadeAndAStatementSignedThroughThePort() throws Exception {
        Rig rig = new Rig(root());
        Rig.refused("key_unavailable", rig.bridge().pubkey());
        PublicKeys keys = rig.keygen();
        assertEquals("test-sw-p256", keys.keyClass);
        assertArrayEquals(rig.store.publicPoint(KeyStoreBackend.SIGN_ALIAS), keys.sign);
        assertArrayEquals(rig.store.publicPoint(KeyStoreBackend.AGREE_ALIAS), keys.agree);
        assertEquals(1, rig.person.shown.size());
        assertEquals(keys.kid, value(rig.bridge().pubkey()).kid);
        Rig.refused("key_exists", rig.bridge().keygen(Rig.utf8("{\"label\":\"phone\",\"person\":\"alice\"}")));

        RenderText rendered = value(rig.bridge().render(Rig.personInput("ruling-1")));
        rig.person.shown.clear();
        rig.person.log.clear();
        Signed signed = value(rig.bridge().sign(Rig.personInput("ruling-1")));

        // the whole render, then who signs, then the person's confirmation, then the prompt with line 1
        assertEquals(Arrays.asList("open", "show", "show", "confirm", "prompt", "close"), rig.person.log);
        assertEquals(rendered.text, rig.person.shown.get(0));
        assertTrue(rig.person.shown.get(1).startsWith("Signing as alice with "));
        assertEquals(Arrays.asList(rendered.firstLine), rig.person.prompts);

        String[] parts = signed.jws.split("\\.");
        byte[] raw = Rig.base64url(parts[2]);
        assertEquals(64, raw.length);
        BigInteger order = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
        assertTrue("low S", new BigInteger(1, Arrays.copyOfRange(raw, 32, 64)).compareTo(order.shiftRight(1)) <= 0);
        Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
        verifier.initVerify(Points.publicKey(keys.sign));
        verifier.update(Rig.utf8(parts[0] + "." + parts[1]));
        assertTrue(verifier.verify(raw));
        assertTrue(signed.receiptId.startsWith("uEi"));

        // the nonce is new for each signature, and so are the operation and the prompt
        Signed again = value(rig.bridge().sign(Rig.personInput("ruling-1")));
        assertTrue(!nonce(signed).equals(nonce(again)));
        assertEquals(2, rig.person.authorized.size());
        assertTrue(rig.person.authorized.get(0) != rig.person.authorized.get(1));
    }

    private static String nonce(Signed signed) throws Exception {
        return new JSONObject(new String(Rig.base64url(signed.jws.split("\\.")[1]), "UTF-8")).getString("nonce");
    }

    /** Every known answer of the spec's file, through the core's layout and the platform side's derivation. */
    @Test public void theKnownAnswersOfAgreementComeOut() throws Exception {
        JSONObject file = Repo.json("conformance/fixtures/agree-kat.json");
        JSONArray vectors = file.getJSONArray("vectors");
        assertTrue(vectors.length() > 0);
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject vector = vectors.getJSONObject(i);
            JSONObject own = vector.getJSONObject("own");
            Rig rig = new Rig(root());
            rig.store.nextAgreement = FakeKeystore.pair(own.getString("d"),
                    Points.of(Rig.base64url(own.getString("x")), Rig.base64url(own.getString("y"))));
            rig.keygen();
            JSONObject peer = vector.getJSONObject("peer");
            byte[] input = Rig.agreeInput(vector.getString("context"), peer.getString("x"), peer.getString("y"));
            assertEquals(vector.getString("id"), vector.getString("key"), value(rig.bridge().agree(input)));
            assertTrue(rig.person.prompts.isEmpty());
        }
    }

    @Test public void anInvalidatedKeySignsNothingAndStillAgrees() throws Exception {
        Rig rig = new Rig(root());
        PublicKeys keys = rig.keygen();
        Base64.Encoder base64url = Base64.getUrlEncoder().withoutPadding();
        byte[] input = Rig.agreeInput("mail/v1", base64url.encodeToString(Arrays.copyOfRange(keys.agree, 1, 33)),
                base64url.encodeToString(Arrays.copyOfRange(keys.agree, 33, 65)));
        String before = value(rig.bridge().agree(input));
        rig.store.invalidated = true;
        rig.person.log.clear();
        Rig.refused("key_unavailable", rig.bridge().sign(Rig.personInput("ruling-1")));
        assertTrue(rig.person.prompts.isEmpty());
        assertTrue(!rig.person.log.contains("confirm"));
        assertEquals(before, value(rig.bridge().agree(input)));
        Answer<String> emitted = rig.bridge().emit(Rig.utf8("{}"));
        assertEquals("schema_refused", emitted.refusal());
        assertNull(emitted.cause());
    }
}
