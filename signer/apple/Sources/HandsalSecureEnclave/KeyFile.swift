import HandsalCore

/// The key a Secure Enclave backend remembers: not the private key, which never leaves the
/// hardware, but the opaque `dataRepresentation` blobs the hardware hands back (they are of no use
/// without the device and the enrolled biometrics), the public points, and the person bound at
/// keygen.
public struct StoredKey: Equatable, Sendable {
    public let label: String
    public let person: String
    public let keyClass: String
    public let sign: Point
    public let agree: Point
    public let signBlob: [UInt8]
    public let agreeBlob: [UInt8]

    public init(label: String, person: String, keyClass: String, sign: Point, agree: Point, signBlob: [UInt8], agreeBlob: [UInt8]) {
        self.label = label; self.person = person; self.keyClass = keyClass
        self.sign = sign; self.agree = agree; self.signBlob = signBlob; self.agreeBlob = agreeBlob
    }
}

/// The key file: one canonical-subset JSON object in a private directory.
///
/// Invariants: written through `PrivateFile`, so a second keygen can never overwrite the first (`key_exists`),
/// the mode is 0600 in a 0700 directory and a symbolic link at the path is never followed. The file is never
/// a keychain item. Reading anything that is not exactly the format written here is
/// `key_unavailable`: a damaged key is a key the signer will not use, not a crash and not a repair.
public enum KeyFile {
    private static let version = "1"

    private static func fail() -> Refusal { Refusal("key_unavailable") }

    public static func encode(_ key: StoredKey) throws -> [UInt8] {
        func point(_ p: Point) -> JValue { .object(["x": .string(p.x), "y": .string(p.y)]) }
        return try Emit.subset(.object([
            "agree": point(key.agree), "agree_blob": .string(Encoding.base64url(key.agreeBlob)), "class": .string(key.keyClass),
            "label": .string(key.label), "person": .string(key.person), "sign": point(key.sign),
            "sign_blob": .string(Encoding.base64url(key.signBlob)), "v": .string(version),
        ]))
    }

    public static func decode(_ bytes: [UInt8]) throws -> StoredKey {
        guard case .success(let value) = Subset.parse(bytes, maxSize: Limits.maxPayload), case .object(let m) = value,
              Set(m.keys) == ["agree", "agree_blob", "class", "label", "person", "sign", "sign_blob", "v"],
              m["v"]?.str == version,
              let keyClass = m["class"]?.str, Forms.isClassId(keyClass),
              let label = m["label"]?.str, Forms.isLabel(label), let person = m["person"]?.str, Forms.isMemberId(person),
              let sign = point(m["sign"]), let agree = point(m["agree"]),
              let signBlob = m["sign_blob"]?.str.flatMap(Encoding.base64urlDecode), !signBlob.isEmpty,
              let agreeBlob = m["agree_blob"]?.str.flatMap(Encoding.base64urlDecode), !agreeBlob.isEmpty else { throw fail() }
        return StoredKey(label: label, person: person, keyClass: keyClass, sign: sign, agree: agree, signBlob: signBlob, agreeBlob: agreeBlob)
    }

    private static func point(_ value: JValue?) -> Point? {
        guard case .object(let m)? = value, Set(m.keys) == ["x", "y"], let x = m["x"]?.str, let y = m["y"]?.str,
              Forms.isB64u32(x), Forms.isB64u32(y) else { return nil }
        return Point(x: x, y: y)
    }
}
