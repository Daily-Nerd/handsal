import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

/// The class is declared, not attested. The line that says so is a labeled patch and a test keeps it so.
@Suite("declared class")
struct ClassTests {
    @Test func theDeclaredClassIsALabeledPatch() throws {
        let source = try String(contentsOf: Vector.root.appendingPathComponent("signer/apple/Sources/HandsalFileKey/FileKeyBackend.swift"), encoding: .utf8)
        let lines = source.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let declarations = lines.filter { $0.contains(#"keyClass = "apple-se-bio""#) }
        #expect(declarations.count == 1)
        let line = try #require(declarations.first)
        #expect(line.contains("TODO(root-cause)") && line.contains("L7") && line.contains("KC-08"), "\(line)")
        #expect(FileKeyBackend(home: { "/tmp/x" }).keyClass == "apple-se-bio")
    }
}
