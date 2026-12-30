package dev.handsal.signer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.nio.file.Files;
import java.security.Signature;
import java.util.Arrays;
import java.util.function.Consumer;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class KeyStoreBackendTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private final FakeKeystore store = new FakeKeystore();
    private final FakePerson person = new FakePerson();
    private KeyStoreBackend backend;
    private static final String SIGN = KeyStoreBackend.SIGN_ALIAS;
    private static final String AGREE = KeyStoreBackend.AGREE_ALIAS;

    interface Call {
        void run() throws Refusal;
    }

    private static void refuses(String code, Call call) {
        try {
            call.run();
            fail("expected " + code);
        } catch (Refusal refusal) {
            assertEquals(code, refusal.code);
        }
    }

    @Before public void build() {
        backend = new KeyStoreBackend(store, person, person, folder.getRoot());
    }

    private KeyRecord make() throws Refusal {
        KeyStoreBackend.Points points = backend.generate();
        backend.commit("phone", "alice", "a-class", points.sign, points.agree);
        return backend.bound();
    }

    @Test public void theRecordAndBothKeysAreOneUnit() throws Exception {
        assertNull(backend.bound());
        KeyRecord record = make();
        assertEquals("alice", record.person);
        assertEquals("a-class", record.keyClass);
        assertArrayEquals(store.publicPoint(SIGN), record.sign);
        assertArrayEquals(store.publicPoint(AGREE), record.agree);
        refuses("key_exists", () -> backend.generate());
        refuses("key_exists", () -> backend.commit("phone", "mallory", "a-class", record.sign, record.agree));
        assertEquals("alice", backend.bound().person);
    }

    @Test public void keysWithNoRecordAreNoKeyAndTheNextCreationRemovesThem() throws Exception {
        backend.generate();
        assertNull("generated and never committed", backend.bound());
        byte[] orphan = store.publicPoint(SIGN);
        KeyRecord record = make();
        assertTrue(!Arrays.equals(orphan, record.sign));
    }

    @Test public void discardRemovesAHalfMadeKeyAndNeverABoundOne() throws Exception {
        backend.generate();
        backend.discard();
        assertTrue(store.keys.isEmpty());
        make();
        backend.discard();
        assertEquals(2, store.keys.size());
    }

    @Test public void aMissingSigningKeyStopsSigningAndLeavesAgreement() throws Exception {
        KeyRecord record = make();
        store.delete(SIGN);
        assertArrayEquals(record.sign, backend.bound().sign);
        refuses("key_unavailable", () -> backend.sign(new byte[] {1}, "line"));
        assertEquals(32, backend.agree(record.agree, new byte[] {1}).length);
        assertTrue(person.prompts.isEmpty());
    }

    @Test public void aMissingAgreementKeyIsKeyUnavailable() throws Exception {
        make();
        store.delete(AGREE);
        refuses("key_unavailable", () -> backend.bound());
        refuses("key_exists", () -> backend.generate());
    }

    @Test public void aKeyThatIsNotTheRecordsIsInternal() throws Exception {
        make();
        java.security.KeyPair own = store.keys.put(SIGN, FakeKeystore.pair());
        refuses("internal", () -> backend.bound());
        store.keys.put(SIGN, own);
        store.keys.put(AGREE, FakeKeystore.pair());
        refuses("internal", () -> backend.bound());
    }

    @Test public void aRecordThatCannotBeReadIsInternalAndIsNeverOverwritten() throws Exception {
        make();
        File record = new File(folder.getRoot(), KeyStoreBackend.RECORD);
        byte[] whole = Files.readAllBytes(record.toPath());
        for (byte[] bad : new byte[][] {new byte[0], Arrays.copyOf(whole, whole.length - 1), Arrays.copyOf(whole, whole.length + 1)}) {
            Files.write(record.toPath(), bad);
            refuses("internal", () -> backend.bound());
            refuses("key_exists", () -> backend.generate());
        }
    }

    @Test public void strongBoxIsUsedWhenPresentWithTheTeeAsTheFloor() throws Exception {
        store.strongBox = true;
        make();
        assertEquals(Arrays.asList("generate " + SIGN + " strongbox", "generate " + AGREE + " strongbox"), generated());
        fresh();
        store.strongBoxRefuses = true;
        make();
        assertTrue(generated().toString(), generated().contains("generate " + SIGN + " tee"));
        fresh();
        store.strongBox = false;
        make();
        assertEquals(Arrays.asList("generate " + SIGN + " tee", "generate " + AGREE + " tee"), generated());
    }

    private java.util.List<String> generated() {
        return store.log.stream().filter(line -> line.startsWith("generate")).collect(java.util.stream.Collectors.toList());
    }

    private void fresh() throws Exception {
        store.keys.clear();
        store.log.clear();
        new File(folder.getRoot(), KeyStoreBackend.RECORD).delete();
    }

    /** Every property the class states of its key is read back; a key without one of them is deleted. */
    @Test public void aKeyThatLacksAPropertyOfTheClassIsRefusedAndDeleted() throws Exception {
        java.util.List<Consumer<Keystore.Facts>> lacks = Arrays.asList(
                facts -> facts.level = Keystore.Level.SOFTWARE,
                facts -> facts.level = Keystore.Level.UNKNOWN,
                facts -> facts.generatedInside = false,
                facts -> facts.userAuthRequired = false,
                facts -> facts.authTypes = Keystore.Facts.STRONG_BIOMETRIC | 1,
                facts -> facts.authTypes = 1,
                facts -> facts.authSeconds = 30,
                facts -> facts.authEnforcedByHardware = false,
                facts -> facts.invalidatedByEnrollment = false);
        for (int i = 0; i < lacks.size(); i++) {
            store.tamper = lacks.get(i);
            refuses("key_unavailable", () -> backend.generate());
            assertTrue("case " + i + " left " + store.keys.keySet(), store.keys.isEmpty());
            assertNull(backend.bound());
        }
        store.tamper = facts -> { };
        store.agreementLevel = Keystore.Level.SOFTWARE;
        refuses("key_unavailable", () -> backend.generate());
        assertTrue(store.keys.isEmpty());
    }

    @Test public void aKeyStoreFailureNobodyNamesIsInternal() {
        store.failure = Keystore.Failure.Kind.OTHER;
        refuses("internal", () -> backend.generate());
    }

    @Test public void noKeyIsMadeWhenNoStrongBiometricCanBeAsked() {
        person.canAuthenticate = android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED;
        refuses("biometric_unavailable", () -> backend.generate());
        assertTrue(store.log.isEmpty());
    }

    @Test public void eachSignatureHasItsOwnOperationAndItsOwnPrompt() throws Exception {
        make();
        backend.sign("one".getBytes(), "line one");
        backend.sign("two".getBytes(), "line two");
        assertEquals(Arrays.asList("line one", "line two"), person.prompts);
        assertEquals(2, person.authorized.size());
        assertNotSame(person.authorized.get(0), person.authorized.get(1));
        assertEquals(Arrays.asList("confirm", "prompt", "confirm", "prompt"), person.log);
    }

    @Test public void theSignatureIsOfTheMessageUnderTheBoundKey() throws Exception {
        KeyRecord record = make();
        byte[] message = "header.payload".getBytes();
        byte[] signature = backend.sign(message, "line");
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(Points.publicKey(record.sign));
        verifier.update(message);
        assertTrue(verifier.verify(signature));
    }

    @Test public void anInvalidatedKeyIsKeyUnavailableBeforeThePersonIsAskedAnything() throws Exception {
        make();
        store.invalidated = true;
        refuses("key_unavailable", () -> backend.sign(new byte[] {1}, "line"));
        assertTrue(person.log.isEmpty());
    }
}
