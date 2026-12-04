/// What an act is, as far as a backend's own rule about it is concerned. The core builds it from the payload it
/// signs and the attachments the render has validated; a caller never supplies it.
public enum ActScope: Equatable, Sendable {
    /// This act is how the signing key enters `org`; `name` is the name of org's original document.
    case entry(org: String, name: String)
    /// Every other act: its method and the org the payload commits to.
    case act(method: String, org: String)
    /// A person statement (ACT-15): it belongs to no org, so no org rule can be about it.
    case person(method: String)

    /// Step 4a input, called after the render accepted everything. The org is the one the payload commits to.
    ///
    /// The key enters the org when the act introduces it, and the original document of the org is at hand to give the
    /// org's name. "Introduces" is a fact about this key and this act:
    ///   - `genesis.sign`: the attached document lists a device with the key's kid and the key's person.
    ///   - `act.endorse` (the proof of possession of the new key): the attached act is a `device.add` of the key's kid
    ///     and person, or a `member.add` of the key's kid for the key's person, in the org the endorsement is for.
    ///     The signer fills `performer_id` with its own person, and ACT-13 fixes the performer of that proof to the
    ///     person the act introduces.
    /// The original is the attached document of a genesis original, and the `original` attachment otherwise; either
    /// way it must be valid alone and hash to the org. The name is always the original's, never a later document's
    /// (a change can rename the org, the original cannot).
    ///
    /// Total: whatever is missing or malformed, the result is `.act` (and a person statement is `.person`). `original` is read only here and only to compute
    /// a scope, so nothing about it can make the signer refuse or change what it shows or signs
    /// (`spec/profile-display.md:101,115,117`, `RenderAttach.swift:20-21,86-87`). The one throw is a payload without its org, which the
    /// build always writes.
    static func derive(method: String, payload: JValue, attachments: JValue, key: KeyMaterial,
                       registry: Registry, context: GenesisContext) throws -> ActScope {
        // the scope is read from the ext key first: a person payload has no org and must never reach the guard below
        if PersonStatement.names(payload) { return .person(method: method) }
        guard let org = payload["ext"]?[Envelope.extKey]?["org"]?.str else { throw Refusal("internal") }
        let document = attachments["document"]
        let candidate = method == Methods.genesisSign && document?["prev"] == .null ? document : attachments["original"]
        guard introduces(method: method, attachments: attachments, org: org, key: key, registry: registry),
              let name = originalName(candidate, org: org, context: context) else { return .act(method: method, org: org) }
        return .entry(org: org, name: name)
    }

    /// Does this act name `key`'s kid and person as a new device of `org`?
    private static func introduces(method: String, attachments: JValue, org: String, key: KeyMaterial, registry: Registry) -> Bool {
        switch method {
        case Methods.genesisSign:
            return attachments["document"]?["devices"]?.list?.contains {
                $0["kid"]?.str == key.kid && $0["person"]?.str == key.person
            } == true
        case Methods.endorse:
            guard let text = attachments["act"]?.str,
                  let endorsed = try? Acts.parse(text, registry: registry, wanted: Methods.primaries),
                  endorsed.act["org"]?.str == org else { return false }
            switch endorsed.method {
            case Methods.deviceAdd:
                return endorsed.body["kid"]?.str == key.kid && endorsed.body["person"]?.str == key.person
            case Methods.memberAdd:
                return endorsed.body["device"]?["kid"]?.str == key.kid && endorsed.body["member"]?.str == key.person
            default:
                return false
            }
        default:
            return false
        }
    }

    /// The name of `candidate` if it is the original document of `org`: no `prev`, valid alone, and its hash is the org.
    private static func originalName(_ candidate: JValue?, org: String, context: GenesisContext) -> String? {
        guard let candidate, candidate["prev"] == .null, let name = candidate["name"]?.str,
              (try? Genesis.checkAlone(candidate, context)) != nil, (try? Genesis.docHash(candidate)) == org else { return nil }
        return name
    }
}
