import Foundation
import HandsalCore
import Testing

/// The identity of an executable is chosen by its entry point. The shipped `version` line
/// is frozen byte for byte, and the core holds no implementation name of its own.
@Suite("version identity")
struct VersionGoldenTests {
    private static let core = "signer/apple/Sources/HandsalCore"

    /// The frozen part of the shipped `version` line: the key order, the shape, `class` and `impl`.
    /// A change here is a change of the shipped signer's SG-02 answer and needs its own reason.
    /// The profile hashes are not frozen here: the generated profile table owns them, so a spec
    /// edit needs no edit to this test. SG-02 pins their relation instead: `profiles` is every
    /// production hash in catalog order and `spec` is the last of them.
    private static func golden(profiles: [String], spec: String) -> String {
        let listed = profiles.map { "\"\($0)\"" }.joined(separator: ",")
        return #"{"class":"apple-se-bio","impl":"handsal-sign-swift","profiles":["# + listed + #"],"spec":""# + spec + #""}"# + "\n"
    }

    @Test func shippedVersionBytesAreFrozen() throws {
        let hashes = Profiles.standard.productionHashes
        let spec = try #require(hashes.last)
        #expect(spec == Profiles.standard.production)
        let r = try ProcessTests.run(["version"])
        #expect(r.status == 0 && r.err.isEmpty)
        #expect(String(decoding: r.out, as: UTF8.self) == Self.golden(profiles: hashes, spec: spec))
    }

    @Test func theCoreHoldsNoImplLiteral() throws {
        let directory = Vector.root.appendingPathComponent(Self.core)
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasSuffix(".swift") }
        #expect(!files.isEmpty)
        for file in files {
            let source = try String(contentsOf: directory.appendingPathComponent(file), encoding: .utf8)
            #expect(!source.contains("handsal-sign-swift"), "\(file) names a shipped implementation")
            #expect(!source.contains("handsal-sign-software"), "\(file) names an implementation")
        }
    }

    @Test func theCoreEnvironmentHoldsNoDisplayPathLiteral() throws {
        let source = try String(contentsOf: Vector.root.appendingPathComponent(Self.core + "/Environment.swift"), encoding: .utf8)
        #expect(!source.contains("standardPath") && !source.contains("/dev/tty"))
    }
}
