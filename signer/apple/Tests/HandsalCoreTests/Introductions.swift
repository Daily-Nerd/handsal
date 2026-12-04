import HandsalCore
import Testing

@testable import HandsalCore

/// The acts of a device entering an org: the primary that names the new key, and the endorsement of it that the new
/// key signs as its proof of possession. Shared by the tests of the scope and of the file backend, so no test builds
/// its own copy.
enum Introductions {
    static let parent = hsh("parent")

    static func attaching(_ input: JValue, _ name: String, _ value: JValue) -> JValue {
        guard case .object(var top) = input, case .object(var attachments)? = top["attachments"] else { return input }
        attachments[name] = value
        top["attachments"] = .object(attachments)
        return .object(top)
    }

    static func deviceBody(_ key: KeyMaterial, person: String) -> JValue {
        .object(["agree": key.agree.value, "class": jstr("apple-se-bio"), "kid": jstr(key.kid), "label": jstr("laptop"),
                 "link_code_hash": jstr(hsh("link")), "person": jstr(person), "sign": key.sign.value])
    }

    static func memberBody(_ key: KeyMaterial, member: String) -> JValue {
        let device = JValue.object(["agree": key.agree.value, "class": jstr("apple-se-bio"), "kid": jstr(key.kid),
                                    "label": jstr("laptop"), "sign": key.sign.value])
        return .object(["device": device, "link_code_hash": jstr(hsh("link")), "member": jstr(member), "role": jstr("member")])
    }

    /// A chain act signed by `signer`, as an attachment carries it.
    static func primary(_ method: String, body: JValue, org: String, by signer: Rig) throws -> (jws: String, id: String) {
        let draft = JValue.object(["body": body, "method": jstr(method), "org": jstr(org),
                                   "parent": .object(["id": jstr(parent), "performer": jstr("bob")])])
        let out = signer.run(["sign"], signInput(draft), context: Editions.context())
        #expect(out.exit == 0, "\(lineText(out))")
        return (try #require(resultObject(out)["jws"]?.str), try #require(resultObject(out)["receipt_id"]?.str))
    }

    static func endorsement(of act: (jws: String, id: String), org: String) -> JValue {
        let draft = JValue.object(["body": .object(["act": jstr(act.id)]), "head": .object(["id": jstr(parent), "kind": jstr("chain")]),
                                   "method": jstr(Methods.endorse), "org": jstr(org),
                                   "parent": .object(["id": jstr(act.id), "performer": jstr("bob")])])
        return signInput(draft, .object(["act": jstr(act.jws)]))
    }
}
