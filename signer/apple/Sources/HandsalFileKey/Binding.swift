import HandsalCore

/// What a software key is bound to: nothing yet, or one org for good.
///
/// There is no third state. A key that could sign freely would be a representable state, and the rule of this
/// target is that it is not: `decide` has a case for every pair and none of them is "any org".
///
/// Invariant: an unbound key binds exactly once, to the org it enters, and only if the name of that org's original
/// document starts with `tmp-`. A bound key signs only for its org. "Enters" means the act names this key and its
/// person as a new device of the org and the original document is attached (see `ActScope.derive`, which is the one
/// place that decides it).
enum Binding: Equatable {
    case unbound
    case bound(org: String)
}

/// What the rule says about one act: let it through, bind the key to its org and let it through, or refuse it.
enum Decision: Equatable {
    case allow
    case bind(String)
    case refuse
}

extension Binding {
    /// The names a key may first be bound by: the original document of a throwaway org.
    static let throwawayPrefix = "tmp-"

    /// The one rule. Pure and total.
    ///
    ///     binding \ scope | entry, name tmp-     | entry, other name   | act                 | person statement
    ///     unbound         | bind(org)            | refuse              | refuse              | refuse
    ///     bound(o)        | allow if org == o    | allow if org == o   | allow if org == o   | refuse
    ///
    /// A person statement belongs to no org, so a key that signs only for one org (or for none yet) has no org to sign it for.
    static func decide(_ binding: Binding, _ scope: ActScope) -> Decision {
        switch (binding, scope) {
        case (_, .person):
            return .refuse
        case (.unbound, .entry(let org, let name)):
            return name.hasPrefix(throwawayPrefix) ? .bind(org) : .refuse
        case (.unbound, .act):
            return .refuse
        case (.bound(let bound), .entry(let org, _)), (.bound(let bound), .act(_, let org)):
            return org == bound ? .allow : .refuse
        }
    }
}
