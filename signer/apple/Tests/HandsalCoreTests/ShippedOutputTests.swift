import Foundation
import Testing

@testable import HandsalCore

/// The shipped signer reads no `original` attachment: it is not one of the names the render binds (RN-09,
/// `spec/profile-display.md:101,115,117`), and the attachments the method does not bind are never read
/// (`RenderAttach.swift:20-21,86-87`). Only the scope of step 4a looks at it, and the shipped backend ignores the scope.
/// So for one input, with an `original` that is valid, absent, of the wrong type or of another document, `render` and
/// `sign` must answer, show and ask the same, byte for byte. The signature itself is random, so it is left out.
@Suite("the shipped output does not depend on an original attachment")
struct ShippedOutputTests {
    private let context = Editions.context()

    /// What a person and a verifier get from one input: the `render` answer, the signing input and receipt id of
    /// `sign`, the text shown and the text of the prompt. A refusal is its whole answer line.
    private struct Observed: Equatable {
        var render: Outcome
        var signingInput: String?
        var receiptID: String?
        var refusal: Outcome?
        var shown: [String]
        var prompts: [String]
    }

    /// Every spelling of the attachment: none, the real original, wrong types, another document. A JSON number is not
    /// one of them: the canonical subset refuses a number anywhere in the input, before any attachment is read.
    private func variants() throws -> [(name: String, original: JValue?)] {
        [("absent", nil), ("valid", try GenesisDocs.original(named: "tmp-acme")), ("string", jstr("1")), ("null", .null),
         ("array", .array([])), ("empty object", .object([:])), ("another document", try GenesisDocs.original(named: "tmp-beta"))]
    }

    private func observe(_ rig: Rig, _ input: JValue) throws -> Observed {
        let shownBefore = rig.display?.shown.count ?? 0, promptsBefore = rig.backend.prompts.count
        let render = rig.run(["render"], input, context: context)
        let signed = rig.run(["sign"], input, context: context)
        var observed = Observed(render: render, shown: Array((rig.display?.shown ?? []).dropFirst(shownBefore)),
                                prompts: Array(rig.backend.prompts.dropFirst(promptsBefore)))
        if let jws = resultObject(signed)["jws"]?.str {
            observed.signingInput = jws.split(separator: ".", omittingEmptySubsequences: false).prefix(2).joined(separator: ".")
            observed.receiptID = resultObject(signed)["receipt_id"]?.str
        } else {
            observed.refusal = signed
        }
        return observed
    }

    /// Every variant observes what the input without the attachment observes, and that is a success.
    private func expectIdentical(_ rig: Rig, _ input: JValue) throws {
        let variants = try variants()
        let baseline = try observe(rig, Introductions.attaching(input, "unrelated", jstr("x")))
        #expect(baseline.render.exit == 0 && baseline.refusal == nil && baseline.signingInput != nil, "\(lineText(baseline.render))")
        #expect(!baseline.shown.isEmpty && baseline.prompts.count == 1)
        for (name, original) in variants {
            let seen = try observe(rig, original.map { Introductions.attaching(input, "original", $0) } ?? input)
            #expect(seen == baseline, Comment(rawValue: name))
        }
    }

    @Test func endorseOutputIsIdenticalWithAnyOriginal() throws {
        let alice = Rig(person: "alice")
        let key = try #require(alice.material)
        let document = try GenesisDocs.original(named: "tmp-acme")
        let org = try orgOf(document)
        let add = try Introductions.primary(Methods.deviceAdd, body: Introductions.deviceBody(key, person: "alice"),
                                            org: org, by: Rig(person: "bob"))
        try expectIdentical(alice, Introductions.endorsement(of: add, org: org))
    }

    @Test func genesisSignOutputIsIdenticalWithAnyOriginal() throws {
        let rig = Rig()
        let document = try GenesisDocs.original(named: "tmp-acme", listing: try #require(rig.material))
        try expectIdentical(rig, try GenesisDocs.input(document))
    }

    @Test func decisionOutputIsIdenticalWithAnyOriginal() throws {
        let rig = Rig()
        let content = Array("Ruling 0001: keep the retry limit at three.\n".utf8)
        let draft = JValue.object([
            "body": .object(["action": jstr("ratify ruling"), "consumer": jstr("notes"), "subject": jstr("ruling-0001")]),
            "expires_in_s": jstr("3600"), "head": .object(["id": jstr(hsh("h")), "kind": jstr("chain")]),
            "method": jstr(Methods.decision), "org": jstr(hsh("org")),
        ])
        try expectIdentical(rig, signInput(draft, .object(["decision_b64": jstr(Data(content).base64EncodedString())])))
    }

    @Test func aVerdictIsAlsoUnchanged() throws {
        let rig = Rig()
        try expectIdentical(rig, signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
    }
}
