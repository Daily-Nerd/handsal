import Foundation
import HandsalCore
import Testing

private let hash = "uEiCwmAdoEBagBdcJhxJqKaPD78wSAoyQmX3fj-_8GlSwRQ"
private let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"

@Suite("render layout (RN-01, RN-02, RN-03)")
struct RenderCoreTests {
    @Test func shortForms() {
        #expect(Render.hash12(hash) == "CwmA doEB agBd")       // characters 3 to 14, skipping the constant uEi
        #expect(Render.kid12(kid) == "E5ua 1p9O mQf5")
    }

    /// base64url holds `-`, so the group separator must not be `-`: the kids of a real ceremony read `pbub EyWn -20K`.
    @Test func aDashOfTheAlphabetIsNeverTakenForTheSeparator() {
        let alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        #expect(!alphabet.contains(Render.groupSeparator))
        for at in 0..<12 {
            var twelve = Array("abcdefghijkl")
            twelve[at] = "-"
            let source = String(twelve)
            let want = [String(twelve[0..<4]), String(twelve[4..<8]), String(twelve[8..<12])]
            #expect(Render.kid12(source + String(repeating: "q", count: 31)).split(separator: " ", omittingEmptySubsequences: false).map(String.init) == want)
            #expect(Render.hash12("uEi" + source + String(repeating: "q", count: 28)).split(separator: " ", omittingEmptySubsequences: false).map(String.init) == want)
        }
        #expect(Render.kid12("pbubEyWn-20K" + String(repeating: "q", count: 31)) == "pbub EyWn -20K")
        #expect(Render.kid12("FpA-qzTN5X8O" + String(repeating: "q", count: 31)) == "FpA- qzTN 5X8O")
    }

    @Test func cutsFreeFieldsAtTwelve() {
        #expect(Render.cut12("abcdefghijkl") == "abcdefghijkl")
        #expect(Render.cut12("abcdefghijklm") == "abcdefghijk~")
        #expect(Render.cut12("") == "")
        #expect(Render.cut("abc", to: 3) == "abc")
        #expect(Render.cut("abcd", to: 3) == "abc~")
    }

    @Test func wrapsLongLinesIntoNinetyEightByteSegments() {
        let hundred = String(repeating: "a", count: 100)
        #expect(Render.wrap(hundred) == [hundred])
        let hundredOne = String(repeating: "a", count: 101)
        #expect(Render.wrap(hundredOne) == [String(repeating: "a", count: 98), "+ aaa"])
        let long = String(repeating: "b", count: 300)
        let lines = Render.wrap(long)
        #expect(lines.count == 4)
        #expect(lines[0].count == 98 && lines[1] == "+ " + String(repeating: "b", count: 98) && lines[3] == "+ bbbbbb")
        #expect(lines.map { $0.hasPrefix("+ ") ? String($0.dropFirst(2)) : $0 }.joined() == long)   // nothing is hidden
    }

    private func frame(scope: String = "Org: CwmA doEB agBd", body: [String] = ["Person: alice"], expires: String? = nil, parent: String? = nil, head: String? = nil,
                       sender: Bool = false) throws -> Rendered {
        try Render.frame(first: "FIRST", method: "local:handsal.device.remove", scopeLine: scope, performer: "alice", kid: kid, body: body,
                         ts: "2026-11-08T11:59:00Z", expires: expires, parent: parent, head: head, sender: sender)
    }

    @Test func frameOrdersTheLinesAndEndsWithOneLf() throws {
        let out = try frame(expires: "2026-11-08T12:59:00Z", parent: hash, head: hash, sender: true)
        #expect(out.firstLine == "FIRST")
        #expect(out.text == [
            "FIRST", "Method: local:handsal.device.remove", "Org: CwmA doEB agBd", "Signer: alice key E5ua 1p9O mQf5",
            "Person: alice", "Signed at: 2026-11-08T11:59:00Z", "Expires: 2026-11-08T12:59:00Z", "Parent: CwmA doEB agBd",
            "Head: CwmA doEB agBd", "Sender: not proven", "",
        ].joined(separator: "\n"))
        let bare = try frame()
        #expect(!bare.text.contains("Expires") && !bare.text.contains("Parent") && !bare.text.contains("Head") && !bare.text.contains("Sender"))
        #expect(bare.text.hasSuffix("Signed at: 2026-11-08T11:59:00Z\n") && !bare.text.hasSuffix("\n\n"))
    }

    /// RN-02: the third line is the scope line the caller gives, whatever the scope is.
    @Test func frameWritesTheScopeLineItIsGiven() throws {
        let out = try frame(scope: "Scope: one person, no organization")
        #expect(out.text.split(separator: "\n", omittingEmptySubsequences: false)[2] == "Scope: one person, no organization")
        #expect(!out.text.contains("Org:"))
    }

    /// RN-03, RN-13: the longest line 1 of a person statement is 80 bytes, and it is the same 80 as the decision's.
    @Test func thePersonLineOneIsAtMostEightyBytesAtMaxLengths() throws {
        let consumer = "a" + String(repeating: "b", count: 31)                       // 32 characters, cut to 12
        let action = "aaaaaaaaaaaa aaaaaaaaaaa"                                       // 24, shown whole
        let subject = "s" + String(repeating: "t", count: 63)                        // 64 characters, cut to 12
        #expect(consumer.utf8.count == 32 && action.utf8.count == 24 && subject.utf8.count == 64)
        // 2048 bytes in 32 lines is the largest block RN-12 allows, so N has four digits
        let content = [UInt8](Array(repeating: Array(String(repeating: "x", count: 63).utf8) + [0x0A], count: 32).joined())
        #expect(content.count == 2048)
        let rendered = try personRender(consumer: consumer, action: action, subject: subject, content: content)
        let first = rendered.firstLine
        #expect(first.utf8.count == 80, "\(first)")
        #expect(first.hasPrefix("SOLO " + Render.cut12(consumer) + ": " + action + " " + Render.cut12(subject) + " ("))
        #expect(first.hasSuffix(", 2048B)"))
        #expect(rendered.text.hasPrefix(first + "\n"))
        #expect(rendered.text.split(separator: "\n", omittingEmptySubsequences: false).count - 1 <= 45)   // the longest render (RN-13)
        // shorter fields and sizes are never longer
        for size in [0, 1, 10, 999, 1000] {
            let short = try personRender(consumer: "ab", action: "a", subject: "s1", content: [UInt8](repeating: 0x78, count: size))
            #expect(short.firstLine.utf8.count <= 80)
            #expect(short.firstLine.hasSuffix(", \(size)B)"))
        }
    }

    private func personRender(consumer: String, action: String, subject: String, content: [UInt8]) throws -> Rendered {
        let draft = try Drafted.read(personDraft(action: action, consumer: consumer, subject: subject))
        guard case .person(let person) = draft else { throw Refusal("test input") }
        let payload = try PayloadBuilder.buildPerson(
            draft: person, attachments: .object(["decision_b64": .string(Data(content).base64EncodedString())]),
            fixed: Fixed(kid: kid, nonce: hash, performer: "alice", ts: "2026-11-08T11:59:00Z"), profile: hash)
        return try Render.render(RenderInput(attachments: .object(["decision_b64": .string(Data(content).base64EncodedString())]), kid: kid,
                                             method: PersonStatement.method, payload: payload))
    }

    @Test func frameWrapsLongBodyLinesButNotLineOne() throws {
        let out = try frame(body: ["Relay: " + String(repeating: "r", count: 200)])
        #expect(out.text.contains("\n+ "))
    }

    @Test func frameRefusesMoreThanSeventyTwoLines() throws {
        // 4 header lines + body + Signed at: 67 body lines make 72, 68 make 73
        _ = try frame(body: Array(repeating: "x", count: 67))
        #expect(throws: Refusal("render_refused")) { _ = try frame(body: Array(repeating: "x", count: 68)) }
    }

    /// SG-17 S4: `render` and `emit` sign nothing, so a document of an older edition is rendered and emitted as before.
    @Test func aDocumentOfAnOlderEditionStillRenders() throws {
        let context = Editions.context()
        let rig = Rig()
        let older = try GenesisDocs.original(profile: Editions.oldProduction)
        let input = try GenesisDocs.input(older)
        let rendered = rig.run(["render"], input, context: context)
        #expect(rendered.exit == 0 && resultObject(rendered)["first_line"]?.str?.hasPrefix("Sign genesis of") == true, "\(lineText(rendered))")
        #expect(rig.backend.prompts.isEmpty)

        guard case .object(var top) = input else { return }
        top["fixed"] = .object(["kid": jstr(rig.material?.kid ?? ""), "nonce": jstr(Rig.nonce), "performer": jstr("alice"), "ts": jstr(Rig.ts)])
        let emitted = rig.run(["emit"], .object(top), context: context)
        #expect(emitted.exit == 0 && resultObject(emitted)["payload_hex"]?.str?.isEmpty == false, "\(lineText(emitted))")
    }

    /// A class a later edition retired still renders on `previous`, because that document is checked under its own edition.
    @Test func aPreviousDocumentOfAnOlderEditionIsCheckedUnderItsOwnTables() throws {
        let context = Editions.context()
        let rig = Rig()
        let previous = try GenesisDocs.original(profile: Editions.oldProduction, retired: true)
        let change = try GenesisDocs.change(of: previous, profile: Editions.newProduction)
        let out = rig.run(["render"], try GenesisDocs.input(change, previous: previous), context: context)
        #expect(out.exit == 0 && resultObject(out)["first_line"]?.str?.hasPrefix("Change") == true, "\(lineText(out))")
        // the same document naming no edition is read under the current tables, which do not know the class
        let stranger = try GenesisDocs.original(profile: hsh("no such edition"), retired: true)
        let refused = rig.run(["render"], try GenesisDocs.input(try GenesisDocs.change(of: stranger, profile: Editions.newProduction), previous: stranger),
                              context: context)
        #expect(refused.exit == 2 && lineText(refused) == errorLine("attachment_mismatch"))
    }
}
