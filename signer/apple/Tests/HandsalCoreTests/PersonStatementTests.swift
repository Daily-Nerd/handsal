import Foundation
import HandsalCore
import Testing

private let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"
private let ts = "2026-11-08T11:59:00Z"
// the current edition's production hash, read from the profile table, never copied
private let profile = Profiles.standard.production

/// ACT-15: the form of a person statement and the one reader of it. The signature is not read here, so a JWS of a
/// payload with a zero signature is enough to test the form.
@Suite("person statement form (ACT-15)")
struct PersonStatementTests {
    private func payload() throws -> [String: JValue] {
        guard case .person(let draft) = try Drafted.read(personDraft()),
              case .object(let built) = try PayloadBuilder.buildPerson(
                draft: draft, attachments: .object(["decision_b64": jstr(decisionB64)]),
                fixed: Fixed(kid: kid, nonce: Rig.nonce, performer: "alice", ts: ts), profile: profile) else { throw Refusal("test input") }
        return built
    }

    private func jws(_ payload: [String: JValue], kid headerKid: String = kid) throws -> String {
        let header = Array(#"{"alg":"ES256","kid":"\#(headerKid)"}"#.utf8)
        return Encoding.base64url(header) + "." + Encoding.base64url(try Emit.subset(.object(payload))) + "." + Encoding.base64url([UInt8](repeating: 1, count: 64))
    }

    /// The payload with the person object changed by `edit`.
    private func edited(_ edit: (inout [String: JValue]) -> Void) throws -> [String: JValue] {
        var p = try payload()
        guard case .object(var ext)? = p["ext"], case .object(var statement)? = ext[PersonStatement.extKey] else { throw Refusal("test input") }
        edit(&statement)
        ext[PersonStatement.extKey] = .object(statement)
        p["ext"] = .object(ext)
        return p
    }

    private func body(_ edit: (inout [String: JValue]) -> Void) throws -> [String: JValue] {
        try edited { statement in
            guard case .object(var b)? = statement["body"] else { return }
            edit(&b)
            statement["body"] = .object(b)
        }
    }

    private func parses(_ payload: [String: JValue], kid headerKid: String = kid, as code: String? = nil) throws {
        let text = try jws(payload, kid: headerKid)
        if let code { #expect(throws: Refusal(code)) { _ = try PersonStatement.parse(text) } } else { _ = try PersonStatement.parse(text) }
    }

    @Test func aPersonStatementIsReadOnceAndKeepsItsForm() throws {
        let parsed = try PersonStatement.parse(try jws(try payload()))
        #expect(parsed.method == PersonStatement.method && parsed.performer == "alice" && parsed.kid == kid)
        #expect(parsed.parent == nil && parsed.parentPerformer == nil && parsed.head == nil)
        #expect(parsed.act["kid"] == jstr(kid) && parsed.act["expires"] == jstr("2026-11-08T12:59:00Z"))
        #expect(parsed.body["profile"] == jstr(profile) && parsed.body["subject"] == jstr("ruling-0001"))
        #expect(parsed.id == Encoding.hashstr(try Emit.subset(.object(try payload()))))
    }

    @Test func theStatementObjectIsClosed() throws {
        try parses(try edited { $0["org"] = jstr(hsh("org")) }, as: "schema")
        try parses(try edited { $0["head"] = .null }, as: "schema")
        try parses(try edited { $0["kid"] = nil }, as: "schema")
        try parses(try edited { $0["expires"] = jstr("tomorrow") }, as: "schema")
        try parses(try edited { $0["kid"] = jstr("NAjtfK8uPx9mTY3cWuF1yDIJ4DUhiXDyS8-_7hYNraY") }, as: "schema")   // not the header kid
        try parses(try payload(), kid: "NAjtfK8uPx9mTY3cWuF1yDIJ4DUhiXDyS8-_7hYNraY", as: "schema")
    }

    @Test func aProfileThatIsNoHashstrIsSchemaAndTheWordsAreBodySchema() throws {
        try parses(try body { $0["profile"] = jstr("x") }, as: "schema")
        try parses(try body { $0["profile"] = nil }, as: "body_schema")
        try parses(try body { $0["extra"] = jstr("x") }, as: "body_schema")
        try parses(try body { $0["action"] = jstr("Ratify") }, as: "body_schema")
        try parses(try body { $0["consumer"] = jstr("Notes") }, as: "body_schema")
        // schema comes first when both are defective
        try parses(try edited { statement in
            statement["org"] = jstr(hsh("org"))
            guard case .object(var b)? = statement["body"] else { return }
            b["action"] = jstr("Ratify"); statement["body"] = .object(b)
        }, as: "schema")
    }

    @Test func theParentsAreNull() throws {
        var receipt = try payload(); receipt["parent_receipt_hash"] = jstr(hsh("p"))
        try parses(receipt, as: "schema")
        var performer = try payload(); performer["parent_performer_id"] = jstr("bob")
        try parses(performer, as: "schema")
    }

    @Test func theMethodIsTheOneOfTheStatement() throws {
        var other = try payload(); other["method"] = jstr(Methods.decision)
        try parses(other, as: "method_unknown")
    }

    /// A person statement is not an act, and an act is not a person statement: each reader refuses the other's form.
    @Test func eachReaderRefusesTheOthersForm() throws {
        #expect(throws: Refusal("schema")) { _ = try Acts.parse(try jws(try payload()), registry: .standard, wanted: [PersonStatement.method]) }
        let rig = Rig(keyClass: "apple-se-bio")
        let signed = rig.run(["sign"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
        let act = try #require(resultObject(signed)["jws"]?.str)
        #expect(throws: Refusal("schema")) { _ = try PersonStatement.parse(act) }
        for bad in ["", "a.b", "a.b.c.d"] { #expect(throws: Refusal("jws_shape")) { _ = try PersonStatement.parse(bad) } }
    }

    @Test func theRenderDispatchFollowsTheExtKeyAlone() throws {
        #expect(PersonStatement.names(.object(try payload())))
        #expect(!PersonStatement.names(.object(["ext": .object([Envelope.extKey: .object([:])])])))
        #expect(!PersonStatement.names(.object(["ext": .object([PersonStatement.extKey: .object([:]), Envelope.extKey: .object([:])])])))
        #expect(!PersonStatement.names(.object([:])) && !PersonStatement.names(.null))
    }
}
