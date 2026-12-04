import Foundation
import HandsalCore
import Testing

/// The identity of an executable is chosen by its entry point. The shipped `version` line
/// is frozen byte for byte, and the core holds no implementation name of its own.
@Suite("version identity")
struct VersionGoldenTests {
    private static let core = "signer/apple/Sources/HandsalCore"

    /// Captured from the tree before `impl` moved out of the core. A change here is a change of the
    /// shipped signer's SG-02 answer and needs its own reason, not an edit to this string.
    private static let golden = #"{"class":"apple-se-bio","impl":"handsal-sign-swift","profiles":["uEiAz8uavexP4kqfurWMbcWjTWFbU70U-yFmnMQ26nFGUyg","uEiBtHefLSl9no6Y2bHECd8chTBH-lyUCO3mmi4SEGuyvcg","uEiBBqg-O3hmW6ubymsD_5P4ml99LV6j6_MI3Nt29Mpor9Q","uEiAQ_7uebFU-nGP_65kZ8lB7FJDu5UDxQRcbHn0VepMArw"],"spec":"uEiAQ_7uebFU-nGP_65kZ8lB7FJDu5UDxQRcbHn0VepMArw"}"# + "\n"

    @Test func shippedVersionBytesAreFrozen() throws {
        let r = try ProcessTests.run(["version"])
        #expect(r.status == 0 && r.err.isEmpty)
        #expect(String(decoding: r.out, as: UTF8.self) == Self.golden)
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
