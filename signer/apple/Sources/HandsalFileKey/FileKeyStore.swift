import CryptoKit
import Foundation
import HandsalCore

/// The two private records of a software key, as bytes: the key and the org it is bound to.
///
/// What a key record holds: the person, the declared class, a label, and both private scalars. The public points are
/// stored too, but never trusted: on read they are derived again from the scalars and compared, so an inconsistent
/// file cannot be represented as a usable key. Both records are one canonical-subset object with an exact key set and
/// a version tag, like the Secure Enclave key file; anything else is `key_unavailable`.
struct StoredKey: Equatable {
    let keyClass: String
    let label: String
    let person: String
    let signScalar: [UInt8]
    let agreeScalar: [UInt8]

    var sign: Point { FileKeyStore.point(of: try? P256.Signing.PrivateKey(rawRepresentation: Data(signScalar)).publicKey.x963Representation) }
    var agree: Point { FileKeyStore.point(of: try? P256.KeyAgreement.PrivateKey(rawRepresentation: Data(agreeScalar)).publicKey.x963Representation) }
}

enum FileKeyStore {
    private static let version = "1"
    private static func fail() -> Refusal { Refusal("key_unavailable") }

    static func point(of x963: Data?) -> Point {
        let raw = [UInt8](x963 ?? Data(repeating: 0, count: 65))
        return Point(x: Encoding.base64url(Array(raw[1..<33])), y: Encoding.base64url(Array(raw[33..<65])))
    }

    private static func value(_ p: Point) -> JValue { .object(["x": .string(p.x), "y": .string(p.y)]) }

    static func encode(_ key: StoredKey) throws -> [UInt8] {
        guard (try? P256.Signing.PrivateKey(rawRepresentation: Data(key.signScalar))) != nil,
              (try? P256.KeyAgreement.PrivateKey(rawRepresentation: Data(key.agreeScalar))) != nil else { throw Refusal("internal") }
        return try Emit.subset(.object([
            "agree": value(key.agree), "agree_scalar": .string(Encoding.base64url(key.agreeScalar)), "class": .string(key.keyClass),
            "label": .string(key.label), "person": .string(key.person), "sign": value(key.sign),
            "sign_scalar": .string(Encoding.base64url(key.signScalar)), "v": .string(version),
        ]))
    }

    static func decode(_ bytes: [UInt8]) throws -> StoredKey {
        guard case .success(let parsed) = Subset.parse(bytes, maxSize: Limits.maxPayload), case .object(let m) = parsed,
              Set(m.keys) == ["agree", "agree_scalar", "class", "label", "person", "sign", "sign_scalar", "v"],
              m["v"]?.str == version,
              let keyClass = m["class"]?.str, Forms.isClassId(keyClass),
              let label = m["label"]?.str, Forms.isLabel(label), let person = m["person"]?.str, Forms.isMemberId(person),
              let sign = point(m["sign"]), let agree = point(m["agree"]),
              let signScalar = scalar(m["sign_scalar"]), let agreeScalar = scalar(m["agree_scalar"]) else { throw fail() }
        let key = StoredKey(keyClass: keyClass, label: label, person: person, signScalar: signScalar, agreeScalar: agreeScalar)
        // the stored points are a claim: they must be the ones the scalars make
        guard (try? P256.Signing.PrivateKey(rawRepresentation: Data(signScalar))) != nil,
              (try? P256.KeyAgreement.PrivateKey(rawRepresentation: Data(agreeScalar))) != nil,
              key.sign == sign, key.agree == agree else { throw fail() }
        return key
    }

    private static func point(_ value: JValue?) -> Point? {
        guard case .object(let m)? = value, Set(m.keys) == ["x", "y"], let x = m["x"]?.str, let y = m["y"]?.str,
              Forms.isB64u32(x), Forms.isB64u32(y) else { return nil }
        return Point(x: x, y: y)
    }

    private static func scalar(_ value: JValue?) -> [UInt8]? {
        guard let text = value?.str, Forms.isB64u32(text) else { return nil }
        return Encoding.base64urlDecode(text)
    }

    /// `org.json`: the org a key is bound to. Absent means unbound, so a record of "unbound" does not exist.
    static func encode(org: String) throws -> [UInt8] {
        guard Forms.isHashstr(org) else { throw Refusal("internal") }
        return try Emit.subset(.object(["org": .string(org), "v": .string(version)]))
    }

    static func decodeOrg(_ bytes: [UInt8]) throws -> String {
        guard case .success(let parsed) = Subset.parse(bytes, maxSize: Limits.maxPayload), case .object(let m) = parsed,
              Set(m.keys) == ["org", "v"], m["v"]?.str == version, let org = m["org"]?.str, Forms.isHashstr(org) else { throw fail() }
        return org
    }
}
