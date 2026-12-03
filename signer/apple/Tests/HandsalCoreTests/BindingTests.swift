import Foundation
import HandsalCore
import Testing

/// Where the org check sits in the sequence of `sign`, shown on the test
/// double. The rule itself (`decide`) is covered with the file backend.
@Suite("the machine check in the sequence of sign")
struct BindingSequenceTests {
    private let context = Editions.context()

    private func refusing() -> Rig {
        let rig = Rig()
        rig.backend.authorizeRefusal = Refusal("identity_mismatch")
        return rig
    }

    /// C3: the check runs after the core has built and rendered the act (so a malformed document keeps
    /// its own code) and before anything is shown.
    @Test func theMachineRunsAfterTheCoreChecksAndBeforeTheRender() throws {
        let rig = refusing()
        let out = rig.run(["sign"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
        #expect(lineText(out) == errorLine("identity_mismatch") && out.exit == 2)
        #expect(rig.backend.authorizations.count == 1)
        #expect(rig.display?.shown.isEmpty == true, "nothing is displayed before the check")
        // `render` shows the same text the sign would, and never reaches the check
        #expect(rig.run(["render"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)]))).exit == 0)
        #expect(rig.backend.authorizations.count == 1)
    }

    @Test func coreCodesStillWinOnEarlierDefects() throws {
        let rig = refusing()
        let attachments = JValue.object(["request_b64": jstr(requestB64)])
        let cases: [(String, JValue, String)] = [
            ("schema_refused", .object(["draft": verdictDraft()]), "schema_refused"),
            ("attachment_missing", signInput(verdictDraft(), .object([:])), "attachment_missing"),
            ("unsupported_method", signInput(.object(["body": .object([:]), "method": jstr("local:handsal.nope"), "org": jstr(hsh("org"))]), attachments), "unsupported_method"),
        ]
        for (name, input, code) in cases {
            let out = rig.run(["sign"], input)
            #expect(lineText(out) == errorLine(code), Comment(rawValue: name))
        }
        #expect(rig.backend.authorizations.isEmpty)
        // a genesis of an older edition is the core's profile_not_current, before the machine
        let old = try GenesisDocs.input(try GenesisDocs.original(profile: Editions.oldProduction))
        #expect(lineText(rig.run(["sign"], old, context: context)) == errorLine("profile_not_current"))
        // no key at all is the core's key_unavailable
        let bare = Rig(person: nil)
        bare.backend.authorizeRefusal = Refusal("identity_mismatch")
        #expect(lineText(bare.run(["sign"], signInput(verdictDraft(), attachments))) == errorLine("key_unavailable"))
        #expect(rig.backend.authorizations.isEmpty && bare.backend.authorizations.isEmpty)
    }

    @Test func theBoundOrgIsDerivedFromTheAttachment() throws {
        guard case .object(var doc) = try GenesisDocs.original(profile: Editions.newProduction) else { throw Refusal("internal") }
        doc["name"] = .string("tmp-acme")
        let document = JValue.object(doc)
        let rig = Rig()
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
        // computed here from the canonical bytes, not read from the draft or the core's own derivation
        #expect(rig.backend.authorizations == [.genesis(org: Encoding.hashstr(try Emit.subset(document)), name: "tmp-acme")])

        // a draft org that disagrees with the document stays the core's attachment_mismatch
        let liar = Rig()
        let wrong = JValue.object(["attachments": .object(["document": document]),
                                   "draft": .object(["body": .object([:]), "method": jstr(Methods.genesisSign), "org": jstr(hsh("another org"))])])
        #expect(lineText(liar.run(["sign"], wrong, context: context)) == errorLine("attachment_mismatch"))
        #expect(liar.backend.authorizations.isEmpty)
    }
}
