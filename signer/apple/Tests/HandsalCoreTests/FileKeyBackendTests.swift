import Foundation
import HandsalCore
import Testing

private func scratch() -> String { NSTemporaryDirectory() + "handsal-test-\(UUID().uuidString)" }

/// At the file level, the one primitive both key backends publish through.
@Suite("private file primitive")
struct PrivateFileTests {
    /// A reader never observes a half-written file: the content appears at `path` whole, or not at all.
    @Test func aReaderNeverSeesAPartialFile() throws {
        let directory = scratch()
        let size = min(Limits.maxPayload, 900_000)
        let whole = [UInt8](repeating: 0x61, count: size)
        for round in 0..<20 {
            let path = directory + "/state-\(round).json"
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
            let done = ManagedAtomicFlag()
            var observed: [Int] = []
            let reader = Thread {
                while !done.isSet {
                    if let bytes = try? PrivateFile.read(path: path) { observed.append(bytes.count) }
                }
                if let bytes = try? PrivateFile.read(path: path) { observed.append(bytes.count) }
            }
            reader.start()
            try PrivateFile.createExclusive(path: path, bytes: whole)
            done.set()
            while !reader.isFinished { usleep(100) }
            #expect(observed.allSatisfy { $0 == size }, "round \(round) observed sizes \(Set(observed).sorted())")
        }
    }

    @Test func aPublishedFileIsOwnerOnlyAndLeavesNoTemporaryBehind() throws {
        let directory = scratch()
        let path = directory + "/org.json"
        try PrivateFile.createExclusive(path: path, bytes: Array("one".utf8))
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory) == ["org.json"])
    }

    @Test func publishingOverAnExistingFileIsKeyExistsAndKeepsTheFirst() throws {
        let directory = scratch()
        let path = directory + "/org.json"
        try PrivateFile.createExclusive(path: path, bytes: Array("first".utf8))
        #expect(throws: Refusal("key_exists")) { try PrivateFile.createExclusive(path: path, bytes: Array("second".utf8)) }
        #expect(try PrivateFile.read(path: path) == Array("first".utf8))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory) == ["org.json"], "the loser leaves no temporary")
    }

    @Test func aLinkAtThePathIsNeverFollowedByThePublisher() throws {
        let directory = scratch()
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        let target = directory + "/elsewhere"
        let path = directory + "/org.json"
        // a dangling link: following it would create the target
        try FileManager.default.createSymbolicLink(atPath: path, withDestinationPath: target)
        #expect(throws: Refusal("key_exists")) { try PrivateFile.createExclusive(path: path, bytes: Array("mine".utf8)) }
        #expect(!FileManager.default.fileExists(atPath: target))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["org.json"])
    }
}

/// A flag one thread sets and another polls.
private final class ManagedAtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    var isSet: Bool { lock.withLock { flag } }
    func set() { lock.withLock { flag = true } }
}
