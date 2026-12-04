import Foundation
import Testing

@testable import HandsalCore

/// What step 4a asks the backend about, one fact at a time. Each test builds the input of `sign` for a key (a Rig),
/// takes the payload the signer would sign and asks `ActScope.derive`. A key enters an org when the act names its
/// kid and its person as a new device and the org's original document is shown; every other act is an `.act`.
@Suite("the scope of an act (step 4a)")
struct ActScopeTests {
    private let context = Editions.context()

    // MARK: building

    /// The scope `derive` gives for the input of a `sign` by `key`. It runs on what the signer has built, and never on
    /// what the render refused, so attachments the render does not read can be anything here.
    private func derived(_ input: JValue, by key: KeyMaterial) throws -> ActScope {
        guard case .object(let top) = input, let draftValue = top["draft"], let attachments = top["attachments"] else {
            throw Refusal("test input")
        }
        let registry = context.profiles.current.registry
        let draft = try Draft.read(draftValue, registry: registry)
        let fixed = Fixed(kid: key.kid, nonce: Rig.nonce, performer: key.person, ts: Rig.ts)
        let payload = try PayloadBuilder.build(draft: draft, attachments: attachments, fixed: fixed, registry: registry)
        return try ActScope.derive(method: draft.method, payload: payload, attachments: attachments, key: key,
                                   registry: registry, context: context)
    }

    /// The facts of a proof of possession by alice's key, each one a switch. By default every fact holds, and the
    /// scope is an entry into the org of a `tmp-acme` original.
    private struct Pop {
        enum Original { case shown, absent, value(JValue) }
        var name = "tmp-acme"
        var original = Original.shown
        var orgOverride: String?
        var actOrg: String?
        var method = Methods.deviceAdd
        var bodyKey: KeyMaterial?
        var bodyPerson = "alice"
    }

    private func scope(of pop: Pop = Pop()) throws -> (scope: ActScope, org: String) {
        let alice = Rig(person: "alice"), bob = Rig(person: "bob")
        let key = try #require(alice.material)
        let document = try GenesisDocs.original(named: pop.name)
        let org = try pop.orgOverride ?? orgOf(document)
        let newKey = pop.bodyKey ?? key
        let body = pop.method == Methods.deviceRemove
            ? JValue.object(["kid": jstr(newKey.kid), "person": jstr(pop.bodyPerson)])
            : Introductions.deviceBody(newKey, person: pop.bodyPerson)
        let act = try Introductions.primary(pop.method, body: body, org: pop.actOrg ?? org, by: bob)
        var input = Introductions.endorsement(of: act, org: org)
        switch pop.original {
        case .shown: input = Introductions.attaching(input, "original", document)
        case .absent: break
        case .value(let value): input = Introductions.attaching(input, "original", value)
        }
        return (try derived(input, by: key), org)
    }

    private func isAnAct(_ scope: ActScope, org: String) -> Bool { scope == .act(method: Methods.endorse, org: org) }

    // MARK: a person statement

    /// A person payload has no org, so `derive` reads the ext key first and never reaches the org guard.
    @Test func aPersonStatementHasThePersonScopeAndNeverTheOrgInternalError() throws {
        let key = try #require(Rig().material)
        let registry = context.profiles.current.registry
        guard case .person(let draft) = try Drafted.read(personDraft(), registry: registry) else { Issue.record("not a person draft"); return }
        let attachments = JValue.object(["decision_b64": jstr(decisionB64)])
        let payload = try PayloadBuilder.buildPerson(draft: draft, attachments: attachments,
                                                     fixed: Fixed(kid: key.kid, nonce: Rig.nonce, performer: key.person, ts: Rig.ts),
                                                     profile: context.profiles.production)
        let result = try ActScope.derive(method: PersonStatement.method, payload: payload, attachments: attachments, key: key,
                                         registry: registry, context: context)
        #expect(result == .person(method: PersonStatement.method))
        // the org guard is still the guard of an act: a payload with neither ext key is a bug of the builder
        #expect(throws: Refusal("internal")) {
            _ = try ActScope.derive(method: Methods.approve, payload: .object(["ext": .object([:])]), attachments: attachments, key: key,
                                    registry: registry, context: context)
        }
    }

    // MARK: a genesis the key is listed in

    @Test func aGenesisListingTheKeyIsAnEntry() throws {
        let rig = Rig()
        let key = try #require(rig.material)
        let document = try GenesisDocs.original(named: "tmp-acme", listing: key)
        let result = try derived(try GenesisDocs.input(document), by: key)
        #expect(result == .entry(org: try orgOf(document), name: "tmp-acme"))
    }

    @Test func aGenesisNotListingTheKeyIsAnAct() throws {
        let key = try #require(Rig().material)
        let document = try GenesisDocs.original(named: "tmp-acme")
        let result = try derived(try GenesisDocs.input(document), by: key)
        #expect(result == .act(method: Methods.genesisSign, org: try orgOf(document)))
    }

    @Test func aGenesisListingTheKidWithAnotherPersonIsAnAct() throws {
        let key = try #require(Rig().material)
        guard case .object(var document) = try GenesisDocs.original(named: "tmp-acme", listing: key),
              case .array(let devices)? = document["devices"] else { throw Refusal("test input") }
        document["devices"] = .array(devices.map { device in
            guard case .object(var d) = device, d["kid"]?.str == key.kid else { return device }
            d["person"] = jstr("bob")
            return .object(d)
        })
        let listed = JValue.object(document)
        let result = try derived(try GenesisDocs.input(listed), by: key)
        #expect(result == .act(method: Methods.genesisSign, org: try orgOf(listed)))
    }

    // MARK: a proof of possession

    @Test func aPopWithTheOriginalIsAnEntry() throws {
        let (result, org) = try scope()
        #expect(result == .entry(org: org, name: "tmp-acme"))
    }

    @Test func theNameIsTheOriginalsNameWhateverItIs() throws {
        let (result, org) = try scope(of: Pop(name: "acme"))
        #expect(result == .entry(org: org, name: "acme"))
    }

    @Test func aPopWithoutOriginalIsAnAct() throws {
        let (result, org) = try scope(of: Pop(original: .absent))
        #expect(isAnAct(result, org: org))
    }

    @Test func originalAsANumberGivesAct() throws {
        let (result, org) = try scope(of: Pop(original: .value(.number("1"))))
        #expect(isAnAct(result, org: org))
        let (text, textOrg) = try scope(of: Pop(original: .value(jstr("1"))))
        #expect(isAnAct(text, org: textOrg))
    }

    @Test func originalOfAnotherOrgIsAnAct() throws {
        let other = try GenesisDocs.original(named: "tmp-beta")
        let (result, org) = try scope(of: Pop(original: .value(other)))
        #expect(isAnAct(result, org: org))
    }

    @Test func originalThatIsAChangeIsAnAct() throws {
        // the org is the hash of the change itself, so only the fact that it is a change can refuse it
        let change = try GenesisDocs.change(of: try GenesisDocs.original(named: "tmp-acme"), profile: Editions.newProduction)
        let (result, org) = try scope(of: Pop(original: .value(change), orgOverride: try orgOf(change)))
        #expect(isAnAct(result, org: org))
    }

    @Test func originalNotValidAloneIsAnAct() throws {
        guard case .object(var broken) = try GenesisDocs.original(named: "tmp-acme") else { throw Refusal("test input") }
        broken["devices"] = .array([])
        let document = JValue.object(broken)
        // the org is the hash of the broken document, so only validity can refuse it
        let (result, org) = try scope(of: Pop(original: .value(document), orgOverride: try orgOf(document)))
        #expect(isAnAct(result, org: org))
    }

    @Test func aPopForAnotherKidIsAnAct() throws {
        let other = try #require(Rig(person: "alice").material)
        let (result, org) = try scope(of: Pop(bodyKey: other))
        #expect(isAnAct(result, org: org))
    }

    @Test func aPopForAnotherPersonIsAnAct() throws {
        let (result, org) = try scope(of: Pop(bodyPerson: "carol"))
        #expect(isAnAct(result, org: org))
    }

    @Test func anEndorsedActOfAnotherOrgIsAnAct() throws {
        let (result, org) = try scope(of: Pop(actOrg: hsh("another org")))
        #expect(isAnAct(result, org: org))
    }

    @Test func anEndorsedDeviceRemoveIsAnAct() throws {
        let (result, org) = try scope(of: Pop(method: Methods.deviceRemove))
        #expect(isAnAct(result, org: org))
    }

    // MARK: member.add

    @Test func aMemberAddForTheOwnKeyIsAnEntry() throws {
        let alice = Rig(person: "alice"), bob = Rig(person: "bob")
        let key = try #require(alice.material)
        let document = try GenesisDocs.original(named: "tmp-acme")
        let org = try orgOf(document)
        let add = try Introductions.primary(Methods.memberAdd, body: Introductions.memberBody(key, member: "alice"), org: org, by: bob)
        let input = Introductions.attaching(Introductions.endorsement(of: add, org: org), "original", document)
        #expect(try derived(input, by: key) == .entry(org: org, name: "tmp-acme"))

        // another member, or another key, is not this key entering
        let other = try #require(Rig(person: "alice").material)
        for (body, why) in [(Introductions.memberBody(key, member: "carol"), "another member"), (Introductions.memberBody(other, member: "alice"), "another kid")] {
            let act = try Introductions.primary(Methods.memberAdd, body: body, org: org, by: bob)
            let result = try derived(Introductions.attaching(Introductions.endorsement(of: act, org: org), "original", document), by: key)
            #expect(result == .act(method: Methods.endorse, org: org), Comment(rawValue: why))
        }
    }

    // MARK: a genesis change (the name is the original's)

    private func change(of original: JValue, named name: String, listing key: KeyMaterial?) throws -> JValue {
        guard case .object(var doc) = try GenesisDocs.change(of: original, profile: Editions.newProduction) else { throw Refusal("test input") }
        doc["name"] = jstr(name)
        let renamed = JValue.object(doc)
        return try key.map { try GenesisDocs.listing($0, in: renamed) } ?? renamed
    }

    @Test func aChangeListingTheKeyWithTheOriginalIsAnEntry() throws {
        let key = try #require(Rig().material)
        let original = try GenesisDocs.original(named: "tmp-acme")
        let listed = try change(of: original, named: "tmp-acme", listing: key)
        let input = Introductions.attaching(try GenesisDocs.input(listed, previous: original), "original", original)
        #expect(try derived(input, by: key) == .entry(org: try orgOf(original), name: "tmp-acme"))
    }

    @Test func aChangeWithoutTheOriginalIsAnAct() throws {
        let key = try #require(Rig().material)
        let original = try GenesisDocs.original(named: "tmp-acme")
        let listed = try change(of: original, named: "tmp-acme", listing: key)
        let input = try GenesisDocs.input(listed, previous: original)
        #expect(try derived(input, by: key) == .act(method: Methods.genesisSign, org: try orgOf(original)))
    }

    @Test func aChangeRenamedTmpOfANonTmpOriginalIsNotTmp() throws {
        let key = try #require(Rig().material)
        let original = try GenesisDocs.original(named: "acme")
        let renamed = try change(of: original, named: "tmp-x", listing: key)
        let input = Introductions.attaching(try GenesisDocs.input(renamed, previous: original), "original", original)
        #expect(try derived(input, by: key) == .entry(org: try orgOf(original), name: "acme"))
    }
}
