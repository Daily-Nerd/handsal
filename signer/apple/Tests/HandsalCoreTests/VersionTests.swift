import Foundation
import HandsalCore
import Testing

/// `version` reports the `impl` the entry point put in the environment.
@Suite("version impl comes from the environment")
struct VersionTests {
    @Test func implIsTheSoftwareName() throws {
        let rig = Rig(person: nil, keyClass: "apple-se-bio", impl: "handsal-sign-software")
        let out = rig.run(["version"])
        #expect(out.exit == 0)
        let line = String(decoding: out.line, as: UTF8.self)
        #expect(line.contains(#""impl":"handsal-sign-software""#) && !line.contains("handsal-sign-swift"))
    }

    @Test func eachEntryPointKeepsItsOwnName() throws {
        let shipped = Rig(person: nil, keyClass: "apple-se-bio", impl: "handsal-sign-swift").run(["version"])
        #expect(String(decoding: shipped.line, as: UTF8.self).contains(#""impl":"handsal-sign-swift""#))
    }
}
