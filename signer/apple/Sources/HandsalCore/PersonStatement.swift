/// The person statement form (ACT-15): the one owner of what a statement of one person with no organization looks like.
///
/// A person statement is a JWS over the envelope of ACT-01 whose `ext` holds one key, `dev.handsal/person`, and whose
/// method is outside ACT-09. It is not an act: it has no `org`, no `head` and no parent, and no act parser reads it
/// (`Acts.parse` refuses its `ext`). The form is frozen with the edition that introduces it, so it lives here and not in
/// the registry, and a change to the words of an org decision cannot change it.
///
/// Invariants: the object under the key is exactly `{body, expires, kid}`; the body is exactly the three words of a decision
/// and the `profile` the statement is signed under; both parents are null; the object's `kid` is the header's.
/// Failure modes: `jws_shape`, `payload_not_canonical_subset`, `payload_too_large`, `schema`, `method_unknown`,
/// `body_schema`, in that order, a `schema` before a `body_schema` when both are defective (VR-20, steps 3 to 5).
public enum PersonStatement {
    public static let extKey = "dev.handsal/person"
    public static let method = Methods.prefix + "person.decision"
    /// The third line of the render (RN-02, RN-13): what the person reads where an act shows its org.
    public static let scopeLine = "Scope: one person, no organization"

    /// What the person decides: the words of a decision (VR-18), which a draft names and the signer never invents.
    static let words: [String: SchemaNode] = [
        "action": .leaf(.action), "consumer": .leaf(.consumerId), "subject": .leaf(.subjectId),
    ]

    /// The closed object under `extKey`. `profile` is a hashstr, so a defect of its form is `schema` (ACT-07); a defect of
    /// the words is `body_schema` (ACT-10).
    private static let node = SchemaNode.keys([
        "body": .scoped(code: "body_schema", .keys(words.merging(["profile": .leaf(.hashstr)]) { a, _ in a })),
        "expires": .leaf(.time), "kid": .leaf(.kid),
    ])

    /// Whether `payload` names this scope: its `ext` is exactly `{dev.handsal/person}`. The render and the scope of a
    /// signature both dispatch on this one test, so they cannot disagree about what a statement is.
    public static func names(_ payload: JValue) -> Bool {
        guard let ext = payload["ext"]?.dict else { return false }
        return Set(ext.keys) == [extKey]
    }

    /// VR-20 steps 4 and 5 for a payload whose envelope passed `Envelope.checkEnvelope(_, extKey:)`: the method
    /// (`method_unknown`), then the closed object with its both-null parents and its `kid` equal to the header's
    /// (`schema`), then the body (`body_schema`). Returns the object under the key.
    static func read(_ payload: [String: JValue], headerKid: String) throws -> [String: JValue] {
        guard payload["method"] == .string(method) else { throw Refusal("method_unknown") }
        guard let statement = payload["ext"]?[extKey]?.dict else { throw Refusal("schema") }
        var found = Schema.defects(node, .object(statement), .standard, code: "schema")
        if payload["parent_receipt_hash"] != .null || payload["parent_performer_id"] != .null { found.append("schema") }
        if statement["kid"] != .string(headerKid) { found.append("schema") }
        try Schema.refuse(found)
        return statement
    }

    /// A person statement read once: the JWS, the canonical payload, the envelope, the form. Nothing here reads a key, a
    /// state or a clock. The receipt id is the identity (ACT-12).
    public static func parse(_ text: String) throws -> ParsedAct {
        let opened = try Acts.open(text)
        try Envelope.checkEnvelope(opened.value, extKey: extKey)
        return try opened.parsed(act: try read(opened.payload, headerKid: opened.kid))
    }
}
