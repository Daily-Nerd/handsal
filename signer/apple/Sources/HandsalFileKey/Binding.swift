import HandsalCore

/// What a software key is bound to: nothing yet, or one org for good.
///
/// There is no third state. A key that could sign freely would be a representable state, and the rule of this
/// target is that it is not: `decide` has a case for every pair and none of them is "any org".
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
    /// The names a key may be first bound by: a genesis of a throwaway org.
    static let throwawayPrefix = "tmp-"

    /// The one rule. Pure and total.
    ///
    ///     binding \ scope | genesis, name tmp-   | genesis, other name | act
    ///     unbound         | bind(org)            | refuse              | refuse
    ///     bound(o)        | allow if org == o    | allow if org == o   | allow if org == o
    static func decide(_ binding: Binding, _ scope: ActScope) -> Decision {
        switch (binding, scope) {
        case (.unbound, .genesis(let org, let name)):
            return name.hasPrefix(throwawayPrefix) ? .bind(org) : .refuse
        case (.unbound, .act):
            return .refuse
        case (.bound(let bound), .genesis(let org, _)), (.bound(let bound), .act(_, let org)):
            return org == bound ? .allow : .refuse
        }
    }
}
