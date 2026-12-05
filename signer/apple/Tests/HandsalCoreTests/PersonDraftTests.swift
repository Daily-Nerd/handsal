import Foundation
import HandsalCore
import Testing

private let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"
private let ts = "2026-11-08T11:59:00Z"
// the current edition's production hash, read from the profile table, never copied
private let profile = Profiles.standard.production

private func members(_ draft: JValue = personDraft()) -> [String: JValue] {
    guard case .object(let m) = draft else { return [:] }
    return m
}

private func refused(_ code: String = "schema_refused", _ body: () throws -> Void) {
    #expect(throws: Refusal(code)) { try body() }
}

private func read(_ draft: [String: JValue]) throws -> Drafted { try Drafted.read(.object(draft)) }

/// SG-04, SG-08 step 1 for the second kind of draft: a decision of one person with no organization.
@Suite("person draft (SG-04)")
struct PersonDraftTests {
    @Test func aPersonDraftIsClosedAndRefusesOrg() throws {
        guard case .person(let draft) = try read(members()) else { Issue.record("a person draft read as an act"); return }
        #expect(draft.expiresInS == 3600)
        #expect(try read(members()).method == PersonStatement.method)

        // exactly {body, expires_in_s, method}: every member is needed
        for key in members().keys {
            var short = members(); short[key] = nil
            refused { _ = try read(short) }
        }
        // and nothing else is allowed: an org (even a well-formed one) and every key the signer owns
        for key in ["org", "head", "parent", "recipient", "relay", "request_id", "ts", "nonce", "kid", "performer_id",
                    "inputs_hash", "outputs_hash", "profile", "display", "extra"] {
            var wide = members(); wide[key] = jstr(hsh("x"))
            refused { _ = try read(wide) }
        }
        // a draft is an object
        for odd in [JValue.null, .string("x"), .array([])] { refused { _ = try Drafted.read(odd) } }
        // the org kind is still read as an act, with its own codes
        guard case .act(let act) = try Drafted.read(verdictDraft()) else { Issue.record("an act draft read as a person"); return }
        #expect(act.method == Methods.approve)
        refused("unsupported_method") {
            _ = try Drafted.read(.object(["body": .object([:]), "method": jstr("local:handsal.person.nope"), "org": jstr(hsh("org"))]))
        }
    }

    @Test func aProfileInTheBodyIsRefused() throws {
        let words: [String: JValue] = ["action": jstr("ratify ruling"), "consumer": jstr("notes"), "subject": jstr("ruling-0001")]
        func with(_ body: [String: JValue]) -> [String: JValue] {
            var draft = members(); draft["body"] = .object(body); return draft
        }
        var withProfile = words; withProfile["profile"] = jstr(profile)
        refused { _ = try read(with(withProfile)) }
        // the body is the closed three words of a decision, under the grammar of a decision
        refused { _ = try read(with(words.filter { $0.key != "subject" })) }
        refused { _ = try read(with(words.merging(["extra": jstr("x")]) { a, _ in a })) }
        refused { _ = try read(with(words.merging(["action": jstr("Ratify")]) { _, new in new })) }
        refused { _ = try read(with(words.merging(["consumer": jstr("Notes")]) { _, new in new })) }
        refused { _ = try read(with(words.merging(["subject": jstr("Ruling 1")]) { _, new in new })) }
        var notObject = members(); notObject["body"] = jstr("x")
        refused { _ = try read(notObject) }
        // the signer fills the profile from the current edition (SG-04): the draft that names one is a defect, and so is
        // a fixed profile on an act draft
        let input = JValue.object(["attachments": .object(["decision_b64": jstr(decisionB64)]), "draft": .object(with(withProfile)),
                                   "fixed": .object(["kid": jstr(kid), "nonce": jstr(Rig.nonce), "performer": jstr("alice"),
                                                     "profile": jstr(profile), "ts": jstr(ts)])])
        refused { _ = try SignerCommands.emit(input) }
    }

    @Test func expiresInSIsBoundedByTheEditionRule() throws {
        let bound = try #require(Registry.standard.personStatement?.maxValidityS)
        #expect(bound == 2_592_000)
        func expires(_ value: JValue) -> [String: JValue] { var draft = members(); draft["expires_in_s"] = value; return draft }
        for good in [1, 3600, bound] {
            guard case .person(let draft) = try read(expires(jstr(String(good)))) else { Issue.record("not a person draft"); return }
            #expect(draft.expiresInS == good)
        }
        for bad in ["0", String(bound + 1), "01", "-1", "", "1.5", " 1", "1 ", "abc", "9999999999"] {
            refused { _ = try read(expires(jstr(bad))) }
        }
        refused { _ = try read(expires(.number("3600"))) }
        refused { _ = try read(expires(.null)) }
    }
}

/// SG-01, SG-08: `emit` for a person draft, and the one envelope builder both kinds share (ACT-01).
@Suite("person emit (SG-01, SG-04, SG-08)")
struct PersonEmitTests {
    private func fixed(_ extra: [String: JValue] = ["profile": jstr(profile)]) -> JValue {
        .object(["kid": jstr(kid), "nonce": jstr(Rig.nonce), "performer": jstr("alice"), "ts": jstr(ts)].merging(extra) { a, _ in a })
    }

    private func emit(_ draft: JValue = personDraft(), fixed: JValue? = nil) throws -> JValue {
        try SignerCommands.emit(.object(["attachments": .object(["decision_b64": jstr(decisionB64)]), "draft": draft,
                                         "fixed": fixed ?? self.fixed()]))
    }

    @Test func aPersonDraftTakesTheProfileFromFixed() throws {
        let other = hsh("another profile")
        for named in [profile, other] {
            guard case .object(let out) = try emit(fixed: fixed(["profile": jstr(named)])), case .string(let hex)? = out["payload_hex"] else {
                Issue.record("no payload"); return
            }
            let payload = try TestJSON.parse(Vector.decodeHex(hex))
            #expect(payload["ext"]?[PersonStatement.extKey]?["body"]?["profile"] == jstr(named))
        }
    }

    @Test func fixedHasFiveMembersForAPersonDraftAndFourForAnAct() throws {
        // a person draft without its profile, or an act draft with one, is a defect of `fixed`
        refused { _ = try emit(fixed: fixed([:])) }
        let act = JValue.object(["attachments": .object([:]), "draft": chainDraft(), "fixed": fixed()])
        refused { _ = try SignerCommands.emit(act) }
        var extra = members(fixed()); extra["x"] = .null
        refused { _ = try emit(fixed: .object(extra)) }
        // the form of the profile is checked, and nothing is signed
        for bad in ["x", "", String(Encoding.hashstr([1]).dropLast())] { refused { _ = try emit(fixed: fixed(["profile": jstr(bad)])) } }
        refused { _ = try emit(fixed: fixed(["profile": .null])) }
    }

    @Test func theAttachmentIsNeededAndBindsTheInputsHash() throws {
        refused("attachment_missing") {
            _ = try SignerCommands.emit(.object(["attachments": .object([:]), "draft": personDraft(), "fixed": fixed()]))
        }
        guard case .object(let out) = try emit(), case .string(let hex)? = out["payload_hex"] else { Issue.record("no payload"); return }
        let payload = try TestJSON.parse(Vector.decodeHex(hex))
        let bytes = try #require(Encoding.base64Decode(decisionB64))
        #expect(payload["inputs_hash"] == jstr(Encoding.hashstr(bytes)))
        #expect(payload["outputs_hash"] == jstr(Encoding.hashstr(try Emit.subset(.object(["action": jstr("ratify ruling"), "subject": jstr("ruling-0001")])))))
        #expect(payload["parent_receipt_hash"] == .null && payload["parent_performer_id"] == .null)
        #expect(payload["method"] == jstr(PersonStatement.method) && payload["performer_id"] == jstr("alice"))
        #expect(payload["ext"]?[PersonStatement.extKey]?["expires"] == jstr("2026-11-08T12:59:00Z"))
        #expect(payload["ext"]?[PersonStatement.extKey]?["kid"] == jstr(kid))
    }

    /// ACT-01: the constants of the envelope are written once, so a person statement and an act cannot differ in them.
    @Test func anActAndAPersonStatementShareTheEnvelopeConstants() throws {
        let who = Fixed(kid: kid, nonce: Rig.nonce, performer: "alice", ts: ts)
        let act = try PayloadBuilder.build(draft: Draft.read(chainDraft()), attachments: .object([:]), fixed: who)
        guard case .person(let draft) = try Drafted.read(personDraft()) else { Issue.record("not a person draft"); return }
        let person = try PayloadBuilder.buildPerson(draft: draft, attachments: .object(["decision_b64": jstr(decisionB64)]), fixed: who,
                                                    profile: profile)
        for key in ["action_ref", "binding", "cost", "log_policy", "reason", "requester_id", "status", "v", "nonce", "performer_id", "ts"] {
            #expect(act[key] == person[key], Comment(rawValue: key))
        }
        // each form passes the envelope check of its own scope and of no other
        try Envelope.checkEnvelope(act, extKey: Envelope.extKey)
        try Envelope.checkEnvelope(person, extKey: PersonStatement.extKey)
        refused("schema") { try Envelope.checkEnvelope(act, extKey: PersonStatement.extKey) }
        refused("schema") { try Envelope.checkEnvelope(person, extKey: Envelope.extKey) }
    }

    /// The vectors are the oracle for the bytes (CF-04): `jcs/emit-person` is the payload, `sgn/person-*` the refusals.
    @Test("jcs/emit-person and sgn/person-* through the emit command")
    func thePersonEmitVectors() throws {
        let names: Set = ["jcs/emit-person", "sgn/person-draft-org-refused", "sgn/person-draft-profile-refused",
                          "sgn/person-expires-over-max-refused"]
        let rows = try Vector.load(commands: ["emit"]).filter { names.contains($0.name) }
        #expect(Set(rows.map(\.name)) == names)
        for row in rows { #expect(VectorAdapter.line(row) == row.anchor, Comment(rawValue: row.name)) }
    }
}
