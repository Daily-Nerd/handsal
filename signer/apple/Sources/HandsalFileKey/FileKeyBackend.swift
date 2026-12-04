import CryptoKit
import Foundation
import HandsalCore

/// The key backend of `handsal-sign-software`: a plain file key that is bound to one throwaway org.
///
/// It exists so an org whose name starts with `tmp-` can keep signing after it is minted, which the minting tool alone
/// could not do (its keys died with its process). It is not a way to run a real org: a key made here signs for exactly
/// one org, which it enters by signing its own original genesis or the proof of possession of its own device.add, and
/// `handsal-sign-software` is never installed or released.
///
/// The key directory is `HANDSAL_SIGN_SOFTWARE_HOME` (see `home`), holding `key.json` (written once at keygen), `org.json`
/// (the binding, written once, absent while the key is unbound) and `prompt.lock`. Each file is 0600, and an existing
/// directory is used as it is.
///
/// Invariant: a software key signs for at most one org and never signs freely. `authorize` is the one place
/// that holds the rule (`Binding.decide`); the signer core only asks (step 4a of `sign`) and has no software-only branch.
/// The binding is published before the signature exists. Binding after signing would leave a window in which a
/// signature for org X exists while the key is still unbound. Binding first can only leave "bound to X, no signature",
/// for example after a refused prompt or an internal failure at the last step, and X is the hash of a complete, rendered
/// throwaway document: being bound to it is the intended state and a retry of the same document is allowed. The same
/// holds for a proof of possession: after a crash between the binding and the signature the key is bound to the org
/// whose device.add names it, and the same proof can be signed again.
///
/// The honest limit: this gate guards mistakes, not someone who reads the key files. A process that can read `key.json`
/// holds the scalars and can sign anything with them; the binding keeps a tool that is pointed at the wrong key
/// directory from signing for the wrong org, nothing more. The same limit holds for the proof of possession: the
/// signer reads the attached device.add without any key (`Acts.parse` checks forms only), so it cannot tell who signed
/// it. A caller that fabricates a device.add naming this key can bind it to any `tmp-` org it can show the original of,
/// and the key then signs only for that throwaway org. The genesis-change path has the same limit: a `genesis.sign` of
/// an attached change document binds the key to the org of any valid original that is attached beside it, as long as
/// the change document lists the key, and nothing proves the change was ever made by anyone.
///
/// Deviations from the signer profile, each made on purpose (KC-07 style):
/// - SG-02: `impl` is `handsal-sign-software` and the class is declared, not attested (see `keyClass`).
/// - SG-03: the private scalars are in a plain 0600 file, not bound to hardware.
/// - SG-05: there is no fresh user verification per signature, so `sign` ignores its `reason` and nothing is prompted.
/// - SG-07: the render goes to stderr (`/dev/stderr`), not to `/dev/tty`: the process has no controlling terminal of its own.
/// - SG-08: step 4a, the org binding, is added between the render and the display. It is a no-op for the hardware backend.
///
/// The prompt guard is the shipped one (SG-10), with its lock in the key directory. Each run of the executable is one
/// process, so the limit of 5 prompts per 60 seconds binds only inside one run and never across runs; across runs only
/// the lock does, and it refuses a sign that overlaps another on the same key directory (`prompt_refused`, exit 4).
///
/// Failure modes, each a `Refusal` with an SG-08 code: `key_unavailable` (no home, no key, a damaged or inconsistent
/// record, a record a group or the world can read), `key_exists`, `schema_refused` (a label without the marker),
/// `identity_mismatch` (the binding refuses an act), `internal`.
public struct FileKeyBackend: KeyBackend {
    /// Every label this backend accepts starts with it, so no key it makes can pass for anything else.
    public static let markerLabel = "throwaway software key"

    public let keyClass = "apple-se-bio"   // TODO(root-cause): class is declared, not attested (L7, KC-08)

    /// The key directory, asked for where a key is read or written and nowhere else: `version` and `emit` never ask, so
    /// they answer with the variable unset.
    private let resolve: @Sendable () throws -> String

    public init(home: @escaping @Sendable () throws -> String) { self.resolve = home }

    /// The rule that turns the value of `HANDSAL_SIGN_SOFTWARE_HOME` into the key directory: it must be set, non-empty,
    /// absolute, hold no NUL and no `.` or `..` component. Anything else is `key_unavailable` (no key is bound, exit 3):
    /// the variable is the caller's mistake and not the signer being faulty.
    public static func home(_ raw: String?) throws -> String {
        guard let raw, raw.hasPrefix("/"), !raw.utf8.contains(0) else { throw Refusal("key_unavailable") }
        guard !raw.split(separator: "/", omittingEmptySubsequences: true).contains(where: { $0 == "." || $0 == ".." }) else {
            throw Refusal("key_unavailable")
        }
        return raw
    }

    /// The prompt lock beside the key, as fallible as the directory.
    public func lockPath() throws -> String { try resolve() + "/prompt.lock" }
    private func keyPath() throws -> String { try resolve() + "/key.json" }
    private func orgPath() throws -> String { try resolve() + "/org.json" }

    private func stored() throws -> StoredKey? {
        guard let bytes = try PrivateFile.read(path: try keyPath()) else { return nil }
        return try FileKeyStore.decode(bytes)
    }

    public func bound() throws -> KeyMaterial? {
        guard let key = try stored() else { return nil }
        return KeyMaterial(keyClass: key.keyClass, person: key.person, sign: key.sign, agree: key.agree)
    }

    public func create(label: String, person: String, accept: (KeyMaterial) throws -> Void) throws -> KeyMaterial {
        guard label.hasPrefix(Self.markerLabel) else { throw Refusal("schema_refused") }
        // a directory that already holds signer state is never reused
        guard try PrivateFile.read(path: try keyPath()) == nil, try PrivateFile.read(path: try orgPath()) == nil else {
            throw Refusal("key_exists")
        }
        let signing = P256.Signing.PrivateKey(), agreement = P256.KeyAgreement.PrivateKey()
        let record = StoredKey(keyClass: keyClass, label: label, person: person,
                               signScalar: [UInt8](signing.rawRepresentation), agreeScalar: [UInt8](agreement.rawRepresentation))
        let material = KeyMaterial(keyClass: keyClass, person: person, sign: record.sign, agree: record.agree)
        // the profile's key rule runs before anything is written: a refused pair leaves nothing
        try accept(material)
        try PrivateFile.createExclusive(path: try keyPath(), bytes: try FileKeyStore.encode(record))
        return material
    }

    public func sign(_ message: [UInt8], reason: String) throws -> [UInt8] {
        guard let record = try stored() else { throw Refusal("key_unavailable") }
        let key = try P256.Signing.PrivateKey(rawRepresentation: Data(record.signScalar))
        return [UInt8](try key.signature(for: Data(message)).rawRepresentation)
    }

    public func agree(peer: Point, info: [UInt8]) throws -> [UInt8] {
        guard let record = try stored() else { throw Refusal("key_unavailable") }
        guard let x = Encoding.base64urlDecode(peer.x), let y = Encoding.base64urlDecode(peer.y) else { throw Refusal("internal") }
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(record.agreeScalar))
        let other = try P256.KeyAgreement.PublicKey(x963Representation: Data([0x04] + x + y))
        return Agreement.key(from: try key.sharedSecretFromKeyAgreement(with: other), info: info)
    }

    private func binding() throws -> Binding {
        guard let bytes = try PrivateFile.read(path: try orgPath()) else { return .unbound }
        return .bound(org: try FileKeyStore.decodeOrg(bytes))
    }

    /// Step 4a. `.bind` publishes `org.json` before any signature exists. If another process published first
    /// (`key_exists`), the binding is read again and decided once more; it is terminal, so this cannot loop.
    public func authorize(_ scope: ActScope) throws {
        switch Binding.decide(try binding(), scope) {
        case .allow:
            return
        case .refuse:
            throw Refusal("identity_mismatch")
        case .bind(let org):
            do {
                try PrivateFile.createExclusive(path: try orgPath(), bytes: try FileKeyStore.encode(org: org))
            } catch let refusal as Refusal where refusal.code == "key_exists" {
                guard Binding.decide(try binding(), scope) == .allow else { throw Refusal("identity_mismatch") }
            }
        }
    }
}
