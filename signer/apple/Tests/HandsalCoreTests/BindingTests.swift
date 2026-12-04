import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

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
        let rig = Rig()
        let document = try GenesisDocs.original(named: "tmp-acme", listing: try #require(rig.material))
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
        // computed here from the canonical bytes, not read from the draft or the core's own derivation
        let org = Encoding.hashstr(try Emit.subset(document))
        #expect(rig.backend.authorizations == [.entry(org: org, name: "tmp-acme")])

        // the same document without the key in it is not an entry: an act of that org
        let stranger = Rig()
        let unlisted = try GenesisDocs.original(named: "tmp-acme")
        #expect(stranger.run(["sign"], try GenesisDocs.input(unlisted), context: context).exit == 0)
        #expect(stranger.backend.authorizations == [.act(method: Methods.genesisSign, org: Encoding.hashstr(try Emit.subset(unlisted)))])

        // a draft org that disagrees with the document stays the core's attachment_mismatch
        let liar = Rig()
        let wrong = JValue.object(["attachments": .object(["document": document]),
                                   "draft": .object(["body": .object([:]), "method": jstr(Methods.genesisSign), "org": jstr(hsh("another org"))])])
        #expect(lineText(liar.run(["sign"], wrong, context: context)) == errorLine("attachment_mismatch"))
        #expect(liar.backend.authorizations.isEmpty)
    }
}

// MARK: the rule of the software key

/// A software key signs for at most one org and never signs freely.
@Suite("the org binding of a software key")
struct BindingRuleTests {
    private let context = Editions.context()
    private let a = hsh("org a"), b = hsh("org b")

    @Test func decideIsTotalOverTheTable() {
        let a = self.a, b = self.b
        let table: [(Binding, ActScope, Decision)] = [
            (.unbound, .entry(org: a, name: "tmp-acme"), .bind(a)),
            (.unbound, .entry(org: a, name: "acme"), .refuse),
            (.unbound, .entry(org: a, name: "Tmp-acme"), .refuse),
            (.unbound, .entry(org: a, name: ""), .refuse),
            (.unbound, .act(method: Methods.approve, org: a), .refuse),
            (.unbound, .act(method: Methods.deviceRemove, org: a), .refuse),
            (.bound(org: a), .entry(org: a, name: "tmp-acme"), .allow),
            (.bound(org: a), .entry(org: a, name: "acme"), .allow),
            (.bound(org: a), .entry(org: b, name: "tmp-acme"), .refuse),
            (.bound(org: a), .entry(org: b, name: "acme"), .refuse),
            (.bound(org: a), .act(method: Methods.approve, org: a), .allow),
            (.bound(org: a), .act(method: Methods.deviceRemove, org: a), .allow),
            (.bound(org: a), .act(method: Methods.approve, org: b), .refuse),
            (.bound(org: a), .act(method: Methods.endorse, org: b), .refuse),
        ]
        for (binding, scope, expected) in table {
            #expect(Binding.decide(binding, scope) == expected, Comment(rawValue: "\(binding) \(scope)"))
        }
        // over the whole product of bindings and scopes: an unbound key never allows, a bound key never binds again
        let methods = [Methods.deviceAdd, Methods.deviceRemove, Methods.memberAdd, Methods.endorse, Methods.decision,
                       Methods.approve, Methods.reject, Methods.needsInfo, Methods.resolve]
        var scopes: [ActScope] = []
        for org in [a, b] {
            for name in ["tmp-acme", "tmp-", "acme", "tmpacme"] { scopes.append(.entry(org: org, name: name)) }
            for method in methods { scopes.append(.act(method: method, org: org)) }
        }
        scopes.append(.person(method: PersonStatement.method))
        for scope in scopes {
            #expect(Binding.decide(.unbound, scope) != .allow)
            #expect(Binding.decide(.bound(org: a), scope) != .bind(a) && Binding.decide(.bound(org: a), scope) != .bind(b))
        }
    }

    /// A person statement belongs to no org, so a key that is bound to one (or to none) has no org to sign it for: the
    /// rule has a case for the scope and the case is a refusal.
    @Test func aSoftwareKeyRefusesThePersonScopeBoundOrUnbound() throws {
        let person = ActScope.person(method: PersonStatement.method)
        #expect(Binding.decide(.unbound, person) == .refuse)
        #expect(Binding.decide(.bound(org: a), person) == .refuse)
        #expect(Binding.decide(.bound(org: b), person) == .refuse)

        // unbound, through the signer: exit 2, nothing shown, no org written
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let shown = rig.display.shown.count
        let unbound = rig.run(["sign"], personInput(), context: context)
        #expect(unbound.exit == 2 && lineText(unbound) == errorLine("identity_mismatch"), "\(lineText(unbound))")
        #expect(rig.display.shown.count == shown && !rig.exists(rig.orgPath))
        #expect(try rig.binding() == .unbound)

        // bound to an org of its own: the same refusal, and the binding is as it was
        let document = try rig.original(named: "tmp-acme")
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
        let afterGenesis = rig.display.shown.count
        let bound = rig.run(["sign"], personInput(), context: context)
        #expect(bound.exit == 2 && lineText(bound) == errorLine("identity_mismatch"), "\(lineText(bound))")
        #expect(rig.display.shown.count == afterGenesis)
        #expect(try rig.binding() == .bound(org: try orgOf(document)))
        // `render` shows the statement and never reaches the rule
        #expect(rig.run(["render"], personInput(), context: context).exit == 0)
    }

    @Test func unboundRefusesEveryMethodButGenesis() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        for method in [Methods.deviceAdd, Methods.memberAdd, Methods.endorse, Methods.decision, Methods.approve, Methods.deviceRemove] {
            #expect(throws: Refusal("identity_mismatch")) { try rig.backend.authorize(.act(method: method, org: a)) }
        }
        #expect(try rig.binding() == .unbound && !rig.exists(rig.orgPath))
        // through the signer: exit 2, nothing shown, nothing signed
        let shown = rig.display.shown.count
        let out = rig.run(["sign"], approveInput(org: a))
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display.shown.count == shown && !rig.exists(rig.home + "/prompt.lock"))
    }

    @Test func unboundRefusesANonTmpGenesis() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let document = try rig.original(named: "acme")
        let shown = rig.display.shown.count
        let out = rig.run(["sign"], try GenesisDocs.input(document), context: context)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display.shown.count == shown && !rig.exists(rig.orgPath))
    }

    /// A document that does not list this key is not how the key enters an org, whatever it is named.
    @Test func aTmpGenesisThatDoesNotListTheKeyIsRefused() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let document = try GenesisDocs.original(named: "tmp-acme")
        let shown = rig.display.shown.count
        let out = rig.run(["sign"], try GenesisDocs.input(document), context: context)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display.shown.count == shown && !rig.exists(rig.orgPath))
        #expect(try rig.binding() == .unbound)
    }

    @Test func genesisOfATmpDocumentBindsTheKey() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let document = try rig.original(named: "tmp-acme")
        let out = rig.run(["sign"], try GenesisDocs.input(document), context: context)
        #expect(out.exit == 0, "\(lineText(out))")
        #expect(try rig.binding() == .bound(org: try orgOf(document)))
        let mode = try FileManager.default.attributesOfItem(atPath: rig.orgPath)[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }

    @Test func boundAcceptsActsOfItsOrg() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let document = try rig.original(named: "tmp-acme")
        let org = try orgOf(document)
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
        let out = rig.run(["sign"], approveInput(org: org), context: context)
        #expect(out.exit == 0, "\(lineText(out))")
        #expect(try rig.binding() == .bound(org: org))
        // the same genesis again is the bound org's (a non-tmp name is a different document, so a different org id: the
        // decision table above holds the bound-and-non-tmp row)
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
    }

    @Test func boundRefusesAnotherOrg() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let document = try rig.original(named: "tmp-acme")
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
        let shown = rig.display.shown.count
        let out = rig.run(["sign"], approveInput(org: b), context: context)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(rig.display.shown.count == shown, "nothing is shown for a refusal")
        #expect(try rig.binding() == .bound(org: try orgOf(document)), "state unchanged")
    }

    @Test func aSecondGenesisOfAnotherDocumentIsRefused() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let first = try rig.original(named: "tmp-acme")
        #expect(rig.run(["sign"], try GenesisDocs.input(first), context: context).exit == 0)
        let second = try rig.original(named: "tmp-other")
        let out = rig.run(["sign"], try GenesisDocs.input(second), context: context)
        #expect(out.exit == 2 && lineText(out) == errorLine("identity_mismatch"))
        #expect(try rig.binding() == .bound(org: try orgOf(first)))
    }

    @Test func agreeAndPubkeyWorkInBothStates() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        let material = try #require(try rig.backend.bound())
        let peer = JValue.object(["x": jstr(material.agree.x), "y": jstr(material.agree.y)])
        let agree = JValue.object(["context": jstr("mail/v1"), "peer": peer])
        let unboundKey = rig.run(["agree"], agree)
        #expect(rig.run(["pubkey"]).exit == 0 && unboundKey.exit == 0)
        #expect(rig.run(["sign"], try GenesisDocs.input(try rig.original(named: "tmp-acme")), context: context).exit == 0)
        #expect(rig.run(["pubkey"]).exit == 0)
        #expect(rig.run(["agree"], agree) == unboundKey)
    }

    @Test func aFailedGenesisDoesNotBind() throws {
        let rig = FileRig()
        #expect(rig.keygen().exit == 0)
        // an original of an older edition: the core's refusal, before the machine
        let old = try GenesisDocs.input(try GenesisDocs.original(profile: Editions.oldProduction))
        #expect(lineText(rig.run(["sign"], old, context: context)) == errorLine("profile_not_current"))
        // a draft whose org is not the document's
        let document = try rig.original(named: "tmp-acme")
        let wrong = JValue.object(["attachments": .object(["document": document]),
                                   "draft": .object(["body": .object([:]), "method": jstr(Methods.genesisSign), "org": jstr(hsh("not this one"))])])
        #expect(lineText(rig.run(["sign"], wrong, context: context)) == errorLine("attachment_mismatch"))
        // a document the render refuses
        guard case .object(var broken) = document else { return }
        broken["devices"] = .array([])
        #expect(rig.run(["sign"], try GenesisDocs.input(.object(broken)), context: context).exit == 2)
        #expect(try rig.binding() == .unbound && !rig.exists(rig.orgPath))
        // the key is still unbound, so the right document binds it
        #expect(rig.run(["sign"], try GenesisDocs.input(document), context: context).exit == 0)
    }

    @Test func aCorruptStateFileIsNeverUnbound() throws {
        for bytes in [Array("".utf8), Array("{}".utf8), Array("not json".utf8), Array(#"{"org":"x","v":"1"}"#.utf8), Array(#"{"org":"\#(a)","v":"2"}"#.utf8)] {
            let rig = FileRig()
            #expect(rig.keygen().exit == 0)
            let document = try rig.original(named: "tmp-acme")
            try PrivateFile.createExclusive(path: rig.orgPath, bytes: bytes)
            let shown = rig.display.shown.count
            let out = rig.run(["sign"], try GenesisDocs.input(document), context: context)
            #expect(out.exit == 3 && lineText(out) == errorLine("key_unavailable"), Comment(rawValue: String(decoding: bytes, as: UTF8.self)))
            #expect(try PrivateFile.read(path: rig.orgPath) == bytes, "a corrupt file is left as it is")
            #expect(rig.display.shown.count == shown)
        }
    }

    /// Two binders race for one key: the first publish wins, the other gets `key_exists`, re-reads and decides against the
    /// bound state. Whatever the schedule, exactly one org is bound and the other org never signs.
    @Test func aSecondBinderLosesToTheFirst() throws {
        for _ in 0..<10 {
            let rig = FileRig()
            #expect(rig.keygen().exit == 0)
            let orgs = [a, b]
            let results = Results()
            DispatchQueue.concurrentPerform(iterations: 8) { index in
                let org = orgs[index % 2]
                do { try rig.backend.authorize(.entry(org: org, name: "tmp-acme")); results.add(org, nil) }
                catch let refusal as Refusal { results.add(org, refusal.code) }
                catch { results.add(org, "other") }
            }
            let bound = try rig.binding()
            guard case .bound(let winner) = bound else { Issue.record("nobody bound"); return }
            for (org, code) in results.all {
                #expect(code == (org == winner ? nil : "identity_mismatch"), "winner \(winner == a ? "a" : "b"), got \(String(describing: code))")
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: rig.home).sorted() == ["key.json", "org.json"], "no temporary left")
        }
    }
}

private final class Results: @unchecked Sendable {
    private let lock = NSLock()
    private var rows: [(String, String?)] = []
    func add(_ org: String, _ code: String?) { lock.withLock { rows.append((org, code)) } }
    var all: [(String, String?)] { lock.withLock { rows } }
}
