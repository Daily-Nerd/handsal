import CryptoKit
import Foundation
import HandsalCore

/// The software key backend of KC-07 for tests: class `test-sw-p256`, no hardware, no prompt UI.
/// It lives in the test target only. The shipped `handsal-sign` is built from targets that do not
/// contain it, and `BackendLinkTests` checks the binary.
///
/// It records every prompt (`prompts`) so a test can say how many a command showed and with what
/// words, and it can misbehave on purpose (`Mode`) so the signer's guards are exercised against
/// the faults they exist for: a cancel, a key the platform invalidated, a high-S or wrong
/// signature, a signature over a digest instead of the message.
final class SoftwareBackend: KeyBackend, @unchecked Sendable {
    enum Mode { case normal, highS, cancel, invalidatedAtSign, invalidated, doubleHash, brokenSignature, sensorUnavailable }

    let keyClass: String
    private let lock = NSLock()
    private var signing: P256.Signing.PrivateKey?
    private var agreement: P256.KeyAgreement.PrivateKey?
    private var material: KeyMaterial?
    private var behavior: Mode = .normal
    private var asked: [String] = []
    private var created = 0
    private var scopesSeen: [ActScope] = []
    private var refusal: Refusal?
    private var agreed = 0
    /// `keygen` makes the agreement key equal to the signing key: a fault the signer must refuse.
    var makesEqualPair = false
    /// The class written into the key a later `create` stores, when it is not the build's own.
    var storedClass: String?

    /// Where prompts are recorded in order with what the display shows (SG-07).
    var log = EventLog()

    /// A fixed signing scalar (the public fixture keys of KC-07) instead of a fresh random key.
    private let scalar: [UInt8]?
    /// A fixed agreement scalar, for the known answers of `agree` (SG-16).
    private let agreeScalar: [UInt8]?

    init(keyClass: String = "test-sw-p256", scalar: [UInt8]? = nil, agreeScalar: [UInt8]? = nil) {
        self.keyClass = keyClass; self.scalar = scalar; self.agreeScalar = agreeScalar
    }

    var mode: Mode {
        get { lock.withLock { behavior } }
        set { lock.withLock { behavior = newValue } }
    }

    var prompts: [String] { lock.withLock { asked } }
    /// The private scalar this backend holds, for the test that checks no output carries it (SG-03).
    var privateScalar: [UInt8]? { lock.withLock { signing.map { [UInt8]($0.rawRepresentation) } } }
    /// The agreement scalar, for the tests that check no output carries it or the secret it makes (SG-03, SG-16).
    var agreementScalar: [UInt8]? { lock.withLock { agreement.map { [UInt8]($0.rawRepresentation) } } }
    /// Every scope `authorize` was asked about, in order (step 4a of `sign`).
    var authorizations: [ActScope] { lock.withLock { scopesSeen } }
    /// What `authorize` throws, when a test wants the backend's rule to refuse.
    var authorizeRefusal: Refusal? {
        get { lock.withLock { refusal } }
        set { lock.withLock { refusal = newValue } }
    }
    var creations: Int { lock.withLock { created } }
    /// How many agreements ran. None of them asks a person, so `prompts` stays as it was.
    var agreements: Int { lock.withLock { agreed } }

    private static func point(_ key: P256.Signing.PublicKey) -> Point { point(x963: [UInt8](key.x963Representation)) }
    private static func point(_ key: P256.KeyAgreement.PublicKey) -> Point { point(x963: [UInt8](key.x963Representation)) }
    private static func point(x963 raw: [UInt8]) -> Point {
        Point(x: Encoding.base64url(Array(raw[1..<33])), y: Encoding.base64url(Array(raw[33..<65])))
    }

    func bound() throws -> KeyMaterial? {
        try lock.withLock {
            if behavior == .invalidated, material != nil { throw Refusal("key_unavailable") }
            return material
        }
    }

    /// The precheck before a prompt: a sensor that cannot verify now is refused before anything is shown.
    func ready() throws {
        try lock.withLock { if behavior == .sensorUnavailable { throw Refusal("biometric_unavailable") } }
    }

    /// The software double has no org rule of its own: it records the scope and refuses on demand.
    func authorize(_ scope: ActScope) throws {
        try lock.withLock {
            scopesSeen.append(scope)
            if let refusal { throw refusal }
        }
    }

    func create(label: String, person: String, accept: (KeyMaterial) throws -> Void) throws -> KeyMaterial {
        try lock.withLock {
            guard material == nil else { throw Refusal("key_exists") }
            let key = try scalar.map { try P256.Signing.PrivateKey(rawRepresentation: Data($0)) } ?? P256.Signing.PrivateKey()
            let agreeKey: P256.KeyAgreement.PrivateKey
            if makesEqualPair {
                agreeKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: key.rawRepresentation)
            } else {
                agreeKey = try agreeScalar.map { try P256.KeyAgreement.PrivateKey(rawRepresentation: Data($0)) } ?? P256.KeyAgreement.PrivateKey()
            }
            let made = KeyMaterial(keyClass: storedClass ?? keyClass, person: person, sign: Self.point(key.publicKey), agree: Self.point(agreeKey.publicKey))
            try accept(made)
            signing = key
            agreement = agreeKey
            material = made
            created += 1
            return made
        }
    }

    func sign(_ message: [UInt8], reason: String) throws -> [UInt8] {
        try lock.withLock {
            asked.append(reason)
            log.record(.prompt(reason))
            guard let signing else { throw Refusal("key_unavailable") }
            switch behavior {
            case .sensorUnavailable: throw Refusal("biometric_unavailable")
            case .cancel: throw Refusal("user_cancel")
            case .invalidatedAtSign, .invalidated: throw Refusal("key_unavailable")
            case .normal: return [UInt8](try signing.signature(for: Data(message)).rawRepresentation)
            case .highS: return Self.highS([UInt8](try signing.signature(for: Data(message)).rawRepresentation))
            case .doubleHash: return [UInt8](try signing.signature(for: Data(SHA256.hash(data: message))).rawRepresentation)
            case .brokenSignature:
                var raw = [UInt8](try signing.signature(for: Data(message)).rawRepresentation)
                raw[10] ^= 0x01
                return raw
            }
        }
    }

    /// SG-16 on the software key: no prompt is recorded, no sensor is asked and the signing key is not read.
    func agree(peer: Point, info: [UInt8]) throws -> [UInt8] {
        try lock.withLock {
            guard let agreement else { throw Refusal("key_unavailable") }
            guard let x = Encoding.base64urlDecode(peer.x), let y = Encoding.base64urlDecode(peer.y),
                  let other = try? P256.KeyAgreement.PublicKey(x963Representation: Data([0x04] + x + y)) else { throw Refusal("internal") }
            agreed += 1
            return Agreement.key(from: try agreement.sharedSecretFromKeyAgreement(with: other), info: info)
        }
    }

    // MARK: high-S, written out here and not shared with the signer under test

    static let order: [UInt8] = Vector.decodeHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")

    /// `n - s` for the S half of a raw signature, whichever half S was in; the result is high.
    static func highS(_ raw: [UInt8]) -> [UInt8] {
        let r = Array(raw[0..<32]), s = Array(raw[32..<64])
        let half = Vector.decodeHex("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8")
        if half.lexicographicallyPrecedes(s) { return raw }   // already above n/2
        return r + subtract(order, s)
    }

    static func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            var value = Int(a[index]) - Int(b[index]) - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            out[index] = UInt8(value)
        }
        return out
    }
}

/// What the person sees and what they are asked, in the order it happened (SG-07).
enum SignerEvent: Equatable { case shown(String), prompt(String) }

final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [SignerEvent] = []
    var events: [SignerEvent] { lock.withLock { recorded } }
    func record(_ event: SignerEvent) { lock.withLock { recorded.append(event) } }
}

/// A display channel that records what it is shown, or none at all. It can fail on one `show`, as a channel that
/// closed under the signer would.
final class RecordingDisplay: Display, @unchecked Sendable {
    private let lock = NSLock()
    private var written: [String] = []
    private var calls = 0
    var log = EventLog()
    /// The index of the `show` call that is `no_display`, counted from 0.
    var failingShow: Int?
    var shown: [String] { lock.withLock { written } }
    var text: String { shown.joined() }
    func show(_ text: String) throws {
        try lock.withLock {
            defer { calls += 1 }
            if calls == failingShow { throw Refusal("no_display") }
            written.append(text)
            log.record(.shown(text))
        }
    }
}
