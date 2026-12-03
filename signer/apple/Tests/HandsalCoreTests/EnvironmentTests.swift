import Foundation
import HandsalCore
import HandsalSecureEnclave
import Testing

/// No gate means no refusal. A backend with no org rule changes nothing about `sign`.
@Suite("a backend without a rule refuses nothing")
struct EnvironmentTests {
    @Test func noGateMeansNoRefusal() throws {
        let directory = NSTemporaryDirectory() + "handsal-test-\(UUID().uuidString)"
        let shipped = SecureEnclaveBackend(directory: directory)
        try shipped.authorize(.act(method: Methods.approve, org: hsh("org")))
        try shipped.authorize(.genesis(org: hsh("org"), name: "acme"))
        let rig = Rig()
        let out = rig.run(["sign"], signInput(verdictDraft(), .object(["request_b64": jstr(requestB64)])))
        #expect(out.exit == 0 && rig.backend.authorizations.count == 1)
    }
}
