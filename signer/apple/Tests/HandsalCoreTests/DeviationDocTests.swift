import Foundation
import HandsalCore
import Testing

/// What the software signer does differently from the signer profile is written where a reader of the target
/// and a reader of the package manifest will see it, and the claim of the manifest about how an executable is chosen
/// still holds.
@Suite("deviations are documented")
struct DeviationDocTests {
    private func source(_ path: String) throws -> String {
        try String(contentsOf: Vector.root.appendingPathComponent("signer/apple/" + path), encoding: .utf8)
    }

    @Test func everyDeviationIsDocumented() throws {
        let target = try source("Sources/HandsalFileKey/FileKeyBackend.swift")
        let manifest = try source("Package.swift")
        for id in ["SG-02", "SG-03", "SG-05", "SG-07", "SG-08"] {
            #expect(target.contains(id), "the target comment does not name \(id)")
            #expect(manifest.contains(id), "the Package.swift comment does not name \(id)")
        }
        #expect(target.contains("step 4a") && manifest.contains("step 4a"))
        for phrase in ["declared, not attested", "plain 0600 file", "no fresh user verification", "stderr"] {
            #expect(target.contains(phrase), "the target comment lacks '\(phrase)'")
        }
    }

    @Test func theExecutableChoiceCommentStillHolds() throws {
        let manifest = try source("Package.swift")
        #expect(manifest.contains("never by a flag or an environment variable"))
        #expect(manifest.contains("Three executables, one core"))
        #expect(!manifest.contains("Two executables, one core"))
        #expect(manifest.contains("handsal-sign-software") && manifest.contains("never installed"))
        // the variable picks a key directory, not an executable: the product list names the file that is started
        #expect(manifest.contains(#".executable(name: "handsal-sign-software""#))
    }
}
