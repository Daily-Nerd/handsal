import CryptoKit
import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

func scratchHome() -> String { NSTemporaryDirectory() + "handsal-test-\(UUID().uuidString)" }

/// At the file level, the one primitive both key backends publish through.
@Suite("private file primitive")
struct PrivateFileTests {
    /// A reader never observes a half-written file: the content appears at `path` whole, or not at all.
    @Test func aReaderNeverSeesAPartialFile() throws {
        let directory = scratchHome()
        let size = min(Limits.maxPayload, 900_000)
        let whole = [UInt8](repeating: 0x61, count: size)
        for round in 0..<20 {
            let path = directory + "/state-\(round).json"
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
            let done = ManagedAtomicFlag()
            var observed: [Int] = []
            let reader = Thread {
                while !done.isSet {
                    if let bytes = try? PrivateFile.read(path: path) { observed.append(bytes.count) }
                }
                if let bytes = try? PrivateFile.read(path: path) { observed.append(bytes.count) }
            }
            reader.start()
            try PrivateFile.createExclusive(path: path, bytes: whole)
            done.set()
            while !reader.isFinished { usleep(100) }
            #expect(observed.allSatisfy { $0 == size }, "round \(round) observed sizes \(Set(observed).sorted())")
        }
    }

    @Test func aPublishedFileIsOwnerOnlyAndLeavesNoTemporaryBehind() throws {
        let directory = scratchHome()
        let path = directory + "/org.json"
        try PrivateFile.createExclusive(path: path, bytes: Array("one".utf8))
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory) == ["org.json"])
    }

    @Test func publishingOverAnExistingFileIsKeyExistsAndKeepsTheFirst() throws {
        let directory = scratchHome()
        let path = directory + "/org.json"
        try PrivateFile.createExclusive(path: path, bytes: Array("first".utf8))
        #expect(throws: Refusal("key_exists")) { try PrivateFile.createExclusive(path: path, bytes: Array("second".utf8)) }
        #expect(try PrivateFile.read(path: path) == Array("first".utf8))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory) == ["org.json"], "the loser leaves no temporary")
    }

    /// A private file that a group or the world can read is not private: it is not read (key_unavailable).
    @Test func aFileWiderThanOwnerOnlyIsNotRead() throws {
        let directory = scratchHome()
        let path = directory + "/key.json"
        try PrivateFile.createExclusive(path: path, bytes: Array("secret".utf8))
        #expect(try PrivateFile.read(path: path) == Array("secret".utf8))
        for mode: mode_t in [0o644, 0o640, 0o604, 0o660, 0o666] {
            #expect(chmod(path, mode) == 0)
            #expect(throws: Refusal("key_unavailable")) { _ = try PrivateFile.read(path: path) }
        }
        #expect(chmod(path, 0o400) == 0)
        #expect(try PrivateFile.read(path: path) == Array("secret".utf8))
    }

    @Test func aLinkAtThePathIsNeverFollowedByThePublisher() throws {
        let directory = scratchHome()
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        let target = directory + "/elsewhere"
        let path = directory + "/org.json"
        // a dangling link: following it would create the target
        try FileManager.default.createSymbolicLink(atPath: path, withDestinationPath: target)
        #expect(throws: Refusal("key_exists")) { try PrivateFile.createExclusive(path: path, bytes: Array("mine".utf8)) }
        #expect(!FileManager.default.fileExists(atPath: target))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["org.json"])
    }
}

/// A flag one thread sets and another polls.
private final class ManagedAtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    var isSet: Bool { lock.withLock { flag } }
    func set() { lock.withLock { flag = true } }
}


// MARK: a file-backed signer around a temporary key directory

/// What every file-key test needs: a `FileKeyBackend` over its own key directory, a recording display, a fixed clock
/// and nonce, and the prompt lock beside the key as the software executable builds it.
struct FileRig {
    let home: String
    let backend: FileKeyBackend
    let display: RecordingDisplay
    let env: Environment

    init(home: String = scratchHome(), display: RecordingDisplay = RecordingDisplay()) {
        self.init(rawHome: home, display: display)
    }

    /// `raw` goes through the same `home` rule as the executable's environment variable does.
    init(rawHome raw: String?, display: RecordingDisplay = RecordingDisplay()) {
        let backend = FileKeyBackend(home: { try FileKeyBackend.home(raw) })
        self.home = raw ?? ""
        self.backend = backend
        self.display = display
        self.env = Environment(
            impl: "handsal-sign-software", backend: backend, display: { display },
            now: { Forms.epochSeconds(Rig.ts)! }, nonce: { Rig.nonce },
            prompts: PromptGuard(lockPath: { try backend.lockPath() }, clock: { Forms.epochSeconds(Rig.ts)! }))
    }

    var keyPath: String { home + "/key.json" }
    var orgPath: String { home + "/org.json" }

    func run(_ args: [String], _ input: JValue? = nil, context: GenesisContext = Editions.context()) -> Outcome {
        let bytes = input.flatMap { try? Emit.subset($0) } ?? []
        return CLI.run(arguments: args, readStdin: { bytes }, environment: env, context: context)
    }

    @discardableResult
    func keygen(person: String = "alice", label: String = FileKeyBackend.markerLabel + " test") -> Outcome {
        run(["keygen"], .object(["label": jstr(label), "person": jstr(person)]))
    }

    /// The key record on disk, decoded.
    func stored() throws -> StoredKey { try FileKeyStore.decode(try #require(try PrivateFile.read(path: keyPath))) }

    /// The binding on disk, `.unbound` when there is no file.
    func binding() throws -> Binding {
        guard let bytes = try PrivateFile.read(path: orgPath) else { return .unbound }
        return .bound(org: try FileKeyStore.decodeOrg(bytes))
    }

    func exists(_ path: String) -> Bool { FileManager.default.fileExists(atPath: path) }

    /// An original named `name` that lists this rig's key, so signing it is a genesis the key enters.
    func original(named name: String) throws -> JValue {
        try GenesisDocs.original(named: name, listing: try #require(try backend.bound()))
    }
}

func approveDraft(org: String) -> JValue {
    guard case .object(var members) = verdictDraft() else { return verdictDraft() }
    members["org"] = jstr(org)
    return .object(members)
}

func approveInput(org: String) -> JValue { signInput(approveDraft(org: org), .object(["request_b64": jstr(requestB64)])) }

/// The org id of a document, from its canonical bytes.
func orgOf(_ document: JValue) throws -> String { Encoding.hashstr(try Emit.subset(document)) }

/// On the file backend, the contract of `KeyBackendContractTests`, with a real directory.
@Suite("file key backend contract (KC-07)")
struct FileKeyContractTests {
    private func backend(_ home: String = scratchHome()) -> FileKeyBackend { FileKeyBackend(home: { try FileKeyBackend.home(home) }) }
    private let label = FileKeyBackend.markerLabel + " test"

    @Test func aFreshFileBackendHoldsNoKey() throws {
        let fresh = backend()
        #expect(try fresh.bound() == nil)
        #expect(fresh.keyClass == "apple-se-bio")
    }

    @Test func createBindsThePersonAndReturnsBothPublicKeys() throws {
        let home = scratchHome()
        let made = try backend(home).create(label: label, person: "alice") { _ in }
        #expect(made.person == "alice" && made.keyClass == "apple-se-bio" && made.kid == Encoding.thumbprint(x: made.sign.x, y: made.sign.y))
        #expect(made.sign != made.agree)
        #expect(try backend(home).bound() == made)
    }

    @Test func aRefusingAcceptLeavesNothingOnDisk() throws {
        let home = scratchHome()
        #expect(throws: Refusal("internal")) { try backend(home).create(label: label, person: "alice") { _ in throw Refusal("internal") } }
        #expect(!FileManager.default.fileExists(atPath: home))
        #expect(try backend(home).bound() == nil)
    }

    @Test func aSecondCreateIsKeyExistsAndKeepsTheFirst() throws {
        let home = scratchHome()
        let first = try backend(home).create(label: label, person: "alice") { _ in }
        #expect(throws: Refusal("key_exists")) { try backend(home).create(label: label, person: "bob") { _ in } }
        #expect(try backend(home).bound() == first)
    }

    @Test func aFileBackendSignsTheMessageUnderTheSignKey() throws {
        let file = backend()
        let made = try file.create(label: label, person: "alice") { _ in }
        for message in [Array("one".utf8), Array("a much longer message for the second signature".utf8)] {
            let raw = try file.sign(message, reason: "why")
            #expect(raw.count == 64)
            #expect(try publicKey(made).isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: Data(raw)), for: Data(message)))
        }
    }

    @Test func aFileBackendAgreesUnderTheAgreementKeyAndNotTheSigningKey() throws {
        let file = backend()
        let made = try file.create(label: label, person: "alice") { _ in }
        let peer = P256.KeyAgreement.PrivateKey()
        let raw = [UInt8](peer.publicKey.x963Representation)
        let point = Point(x: Encoding.base64url(Array(raw[1..<33])), y: Encoding.base64url(Array(raw[33..<65])))
        let info = try #require(Agreement.info(own: made.agree, peer: point, context: "mail/v1"))
        let key = try file.agree(peer: point, info: info)
        #expect(key.count == 32)
        // the sender derives the same bytes against the device's agreement point
        let x = try #require(Encoding.base64urlDecode(made.agree.x)), y = try #require(Encoding.base64urlDecode(made.agree.y))
        let other = try P256.KeyAgreement.PublicKey(x963Representation: Data([0x04] + x + y))
        let theirs = Agreement.key(from: try peer.sharedSecretFromKeyAgreement(with: other), info: info)
        #expect(key == theirs)
    }
}

/// The key directory and the key record.
@Suite("file key directory and record")
struct FileKeyBackendTests {
    @Test func modesAreOwnerOnly() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: rig.home) == ["key.json"])
        func mode(_ path: String) throws -> Int? { try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int }
        #expect(try mode(rig.home) == 0o700)
        #expect(try mode(rig.keyPath) == 0o600)
    }

    @Test func keygenNeverOverwrites() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let before = try Data(contentsOf: URL(fileURLWithPath: rig.keyPath))
        let again = rig.keygen(person: "bob")
        #expect(again.exit == 2 && lineText(again) == errorLine("key_exists"))
        #expect(try Data(contentsOf: URL(fileURLWithPath: rig.keyPath)) == before)
    }

    @Test func keygenRefusesAHomeThatOnlyHoldsABinding() throws {
        let rig = FileRig()
        try PrivateFile.createExclusive(path: rig.orgPath, bytes: try FileKeyStore.encode(org: hsh("some org")))
        let out = rig.keygen()
        #expect(out.exit == 2 && lineText(out) == errorLine("key_exists"))
        #expect(!rig.exists(rig.keyPath))
    }

    @Test func symlinksAreNeverFollowed() throws {
        let rig = FileRig()
        try FileManager.default.createDirectory(atPath: rig.home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let target = rig.home + "/elsewhere"
        FileManager.default.createFile(atPath: target, contents: Data("planted".utf8), attributes: [.posixPermissions: 0o600])
        try FileManager.default.createSymbolicLink(atPath: rig.keyPath, withDestinationPath: target)
        let made = rig.keygen()
        #expect(made.exit == 3 && lineText(made) == errorLine("key_unavailable"))
        #expect(try String(contentsOfFile: target, encoding: .utf8) == "planted")
        #expect(lineText(rig.run(["pubkey"])) == errorLine("key_unavailable"))
        // the binding path the same way
        let linked = FileRig()
        #expect(linked.keygen().exit == 0)
        try FileManager.default.createSymbolicLink(atPath: linked.orgPath, withDestinationPath: linked.keyPath)
        #expect(throws: Refusal("key_unavailable")) { try linked.backend.authorize(.entry(org: hsh("o"), name: "tmp-acme")) }
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: linked.orgPath) == linked.keyPath)
    }

    /// C4: an existing directory is used as it is (no new rule on the directory). A file that a group or the world can
    /// read is not read: `PrivateFile.read` refuses it.
    @Test func widerModesAreRefused() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        #expect(chmod(rig.keyPath, 0o644) == 0)
        #expect(lineText(rig.run(["pubkey"])) == errorLine("key_unavailable"))
        #expect(chmod(rig.keyPath, 0o600) == 0)
        #expect(rig.run(["pubkey"]).exit == 0)
        try PrivateFile.createExclusive(path: rig.orgPath, bytes: try FileKeyStore.encode(org: hsh("o")))
        #expect(chmod(rig.orgPath, 0o666) == 0)
        #expect(throws: Refusal("key_unavailable")) { try rig.backend.authorize(.act(method: Methods.approve, org: hsh("o"))) }
    }

    @Test func theKeyOutlivesTheProcess() throws {
        let home = scratchHome()
        let first = FileRig(home: home)
        let made = resultObject(first.keygen())
        // a new backend, new environment, same directory: what a later process sees
        let later = FileRig(home: home)
        #expect(resultObject(later.run(["pubkey"])) == made)
        let material = try #require(try later.backend.bound())
        let signature = try later.backend.sign(Array("m".utf8), reason: "r")
        #expect(try publicKey(material).isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: Data(signature)), for: Data("m".utf8)))
    }

    @Test func aDamagedOrInconsistentKeyRecordIsKeyUnavailable() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let good = try Data(contentsOf: URL(fileURLWithPath: rig.keyPath))
        let text = String(decoding: good, as: UTF8.self)
        let stored = try rig.stored()
        let other = try otherStoredKey()
        let damaged: [[UInt8]] = [
            [], Array("{}".utf8), Array("[]".utf8), Array(text.dropLast().utf8), [UInt8](good) + [0x0A, 0x0A],
            Array(text.replacingOccurrences(of: #""v":"1""#, with: #""v":"2""#).utf8),
            Array(text.replacingOccurrences(of: #""person":"alice""#, with: #""person":"A""#).utf8),
            Array(text.replacingOccurrences(of: "apple-se-bio", with: "").utf8),
            // the public points no longer belong to the scalars
            Array(text.replacingOccurrences(of: Encoding.base64url(stored.signScalar), with: Encoding.base64url(other.signScalar)).utf8),
            Array(text.replacingOccurrences(of: Encoding.base64url(stored.agreeScalar), with: Encoding.base64url(other.agreeScalar)).utf8),
        ]
        for bytes in damaged {
            #expect(throws: Refusal("key_unavailable")) { try FileKeyStore.decode(bytes) }
        }
        // and through the signer: a damaged file is a key it will not use
        try Data(damaged[8]).write(to: URL(fileURLWithPath: rig.keyPath))
        #expect(chmod(rig.keyPath, 0o600) == 0)
        #expect(lineText(rig.run(["pubkey"])) == errorLine("key_unavailable"))
        #expect(lineText(rig.run(["sign"], approveInput(org: hsh("org")))) == errorLine("key_unavailable"))
    }

    @Test func theKeyRecordHoldsExactlyTheDocumentedMembers() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        guard case .object(let members) = try TestJSON.parse([UInt8](try Data(contentsOf: URL(fileURLWithPath: rig.keyPath)))) else {
            Issue.record("key.json is not an object"); return
        }
        #expect(Set(members.keys) == ["agree", "agree_scalar", "class", "label", "person", "sign", "sign_scalar", "v"])
        #expect(members["v"] == jstr("1") && members["class"] == jstr("apple-se-bio"))
    }
}

/// A second, independent key record, so a test can mix the halves of two.
func otherStoredKey() throws -> StoredKey {
    let fresh = FileRig()
    fresh.keygen()
    return try fresh.stored()
}

/// A key enters an existing throwaway org through the proof of possession of its own device.add: the first act it
/// signs binds it, once.
@Suite("a software key entering an org by proof of possession")
struct FileKeyPopTests {
    /// The input of `sign` for the proof of possession of `rig`'s key, as a device of `name`, and the org it enters.
    private func pop(_ rig: FileRig, name: String) throws -> (input: JValue, org: String) {
        let key = try #require(try rig.backend.bound())
        let document = try GenesisDocs.original(named: name)
        let org = try orgOf(document)
        let add = try Introductions.primary(Methods.deviceAdd, body: Introductions.deviceBody(key, person: key.person),
                                            org: org, by: Rig(person: "bob"))
        return (Introductions.attaching(Introductions.endorsement(of: add, org: org), "original", document), org)
    }

    @Test func aPopBindsAnUnboundKey() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let (input, org) = try pop(rig, name: "tmp-acme")
        let out = rig.run(["sign"], input)
        #expect(out.exit == 0, "\(lineText(out))")
        #expect(try rig.binding() == .bound(org: org))
        let mode = try FileManager.default.attributesOfItem(atPath: rig.orgPath)[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }

    @Test func aSecondPopForAnotherOrgIsRefusedAndStateIsUnchanged() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let (first, org) = try pop(rig, name: "tmp-acme")
        #expect(rig.run(["sign"], first).exit == 0)
        let before = try Data(contentsOf: URL(fileURLWithPath: rig.orgPath))
        let shown = rig.display.shown.count
        let (second, _) = try pop(rig, name: "tmp-beta")
        let out = rig.run(["sign"], second)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display.shown.count == shown, "nothing is shown for a refusal")
        #expect(try Data(contentsOf: URL(fileURLWithPath: rig.orgPath)) == before)
        #expect(try rig.binding() == .bound(org: org))
    }

    @Test func aRetriedPopForTheSameOrgSigns() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let (input, org) = try pop(rig, name: "tmp-acme")
        #expect(rig.run(["sign"], input).exit == 0)
        #expect(rig.run(["sign"], input).exit == 0)
        #expect(try rig.binding() == .bound(org: org))
    }

    @Test func aPopWithoutTheOriginalDoesNotBind() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let (input, _) = try pop(rig, name: "tmp-acme")
        guard case .object(var top) = input, case .object(var attachments)? = top["attachments"] else { return }
        attachments["original"] = nil
        top["attachments"] = .object(attachments)
        let out = rig.run(["sign"], .object(top))
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(try rig.binding() == .unbound && !rig.exists(rig.orgPath))
    }

    @Test func aPopWhoseOriginalIsNotTmpDoesNotBind() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let (input, _) = try pop(rig, name: "acme")
        let out = rig.run(["sign"], input)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(try rig.binding() == .unbound && !rig.exists(rig.orgPath))
    }
}
