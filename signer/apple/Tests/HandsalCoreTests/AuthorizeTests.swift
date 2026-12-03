import Foundation
import HandsalCore
import Testing

/// The one seam. `sign` asks the backend `authorize` once, after the
/// payload is built and rendered and before the display is opened. No other command asks.
@Suite("authorize is the one seam of sign")
struct AuthorizeTests {
    private let context = Editions.context()

    private func tmpOriginal(_ name: String) throws -> JValue {
        guard case .object(var doc) = try GenesisDocs.original(profile: Editions.newProduction) else { throw Refusal("internal") }
        doc["name"] = .string(name)
        return .object(doc)
    }

    @Test func signAsksOnceWithTheActScope() throws {
        let rig = Rig()
        let out = rig.run(["sign"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
        #expect(out.exit == 0)
        #expect(rig.backend.authorizations == [.act(method: Methods.approve, org: hsh("org"))])
    }

    @Test func aGenesisSignAsksWithTheDocumentNameAndOrg() throws {
        let rig = Rig()
        let document = try tmpOriginal("tmp-acme")
        let out = rig.run(["sign"], try GenesisDocs.input(document), context: context)
        #expect(out.exit == 0, "\(lineText(out))")
        #expect(rig.backend.authorizations == [.genesis(org: Encoding.hashstr(try Emit.subset(document)), name: "tmp-acme")])
    }

    @Test func authorizeIsNeverCalledForTheOtherCommands() throws {
        let rig = Rig()
        let attachments = JValue.object(["request_b64": jstr(requestB64)])
        #expect(rig.run(["render"], signInput(verdictDraft(), attachments)).exit == 0)
        let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"
        let emit = JValue.object(["attachments": attachments, "draft": verdictDraft(),
                                  "fixed": .object(["kid": jstr(kid), "nonce": jstr(Rig.nonce), "performer": jstr("alice"), "ts": jstr(Rig.ts)])])
        #expect(rig.run(["emit"], emit).exit == 0)
        #expect(rig.run(["pubkey"]).exit == 0)
        let material = try #require(rig.material)
        let agree = JValue.object(["context": jstr("mail/v1"), "peer": .object(["x": jstr(material.agree.x), "y": jstr(material.agree.y)])])
        #expect(rig.run(["agree"], agree).exit == 0)
        let fresh = Rig(person: nil)
        #expect(fresh.run(["keygen"], .object(["label": jstr("laptop"), "person": jstr("alice")])).exit == 0)
        #expect(rig.backend.authorizations.isEmpty && fresh.backend.authorizations.isEmpty)
    }

    @Test func authorizeIsNeverCalledAfterARefusedRender() throws {
        let rig = Rig()
        // an endorsement with no attached act is refused by the core before the render
        let draft = JValue.object(["body": .object(["act": jstr(hsh("a"))]), "head": .object(["id": jstr(hsh("h")), "kind": jstr("chain")]),
                                   "method": jstr(Methods.endorse), "org": jstr(hsh("org")),
                                   "parent": .object(["id": jstr(hsh("a")), "performer": jstr("bob")])])
        let out = rig.run(["sign"], signInput(draft, .object([:])))
        #expect(out.exit == 2 && lineText(out) == errorLine("attachment_missing"))
        #expect(rig.backend.authorizations.isEmpty)
    }

    @Test func aRefusalShowsNothingAndOpensNoPrompt() throws {
        let rig = Rig()
        rig.backend.authorizeRefusal = Refusal("identity_mismatch")
        let out = rig.run(["sign"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display?.shown.isEmpty == true && rig.backend.prompts.isEmpty)
        #expect(rig.backend.authorizations.count == 1)
    }

    @Test func authorizeRunsBeforeTheDisplayIsOpened() throws {
        let attachments = JValue.object(["request_b64": jstr(requestB64)])
        let headless = Rig(display: nil)
        headless.backend.authorizeRefusal = Refusal("identity_mismatch")
        #expect(lineText(headless.run(["sign"], signInput(verdictDraft(), attachments))) == errorLine("identity_mismatch"))
        let allowed = Rig(display: nil)
        #expect(lineText(allowed.run(["sign"], signInput(verdictDraft(), attachments))) == errorLine("no_display"))
        #expect(allowed.backend.authorizations.count == 1)
    }
}
