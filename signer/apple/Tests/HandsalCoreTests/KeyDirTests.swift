import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

/// Where the key lives, and what is refused before anything is written.
@Suite("software key directory")
struct KeyDirTests {
    @Test func unsetHomeIsKeyUnavailable() {
        #expect(throws: Refusal("key_unavailable")) { _ = try FileKeyBackend.home(nil) }
    }

    @Test func relativeHomeIsRefusedBeforeAnyWrite() throws {
        let bad = ["", "relative/dir", "keys", ".", "..", "/tmp/a/../b", "/tmp/./b", "/tmp/a/..", "/tmp/\u{0}/b", "~/keys"]
        for raw in bad {
            #expect(throws: Refusal("key_unavailable")) { _ = try FileKeyBackend.home(raw) }
        }
        // a relative value through the signer: nothing is created, under the working directory or anywhere
        let name = "handsal-relative-\(UUID().uuidString)"
        let rig = FileRig(rawHome: name)
        let out = rig.keygen()
        #expect(out.exit == 3 && lineText(out) == errorLine("key_unavailable"))
        #expect(!FileManager.default.fileExists(atPath: name))
        #expect(!FileManager.default.fileExists(atPath: FileManager.default.currentDirectoryPath + "/" + name))
        let good = NSTemporaryDirectory() + "handsal-ok-\(UUID().uuidString)"
        #expect(try FileKeyBackend.home(good) == good)
    }

    @Test func everyKeyCommandRefusesAnUnsetHome() throws {
        let rig = FileRig(rawHome: nil)
        let peer = JValue.object(["x": jstr("axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY"), "y": jstr("T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU")])
        let commands: [(String, JValue?)] = [
            ("keygen", .object(["label": jstr(FileKeyBackend.markerLabel + " t"), "person": jstr("alice")])),
            ("pubkey", nil),
            ("render", approveInput(org: hsh("org"))),
            ("sign", approveInput(org: hsh("org"))),
            ("agree", .object(["context": jstr("mail/v1"), "peer": peer])),
        ]
        for (command, input) in commands {
            let out = rig.run([command], input)
            #expect(out.exit == 3 && lineText(out) == errorLine("key_unavailable"), Comment(rawValue: "\(command): \(lineText(out))"))
        }
        // and the two commands that need no key still answer
        #expect(rig.run(["version"]).exit == 0)
        #expect(rig.display.shown.isEmpty)
    }

    @Test func theLockLivesBesideTheKey() throws {
        let home = NSTemporaryDirectory() + "handsal-lock-\(UUID().uuidString)"
        let backend = FileKeyBackend(home: { try FileKeyBackend.home(home) })
        #expect(try backend.lockPath() == home + "/prompt.lock")
        #expect(throws: Refusal("key_unavailable")) { _ = try FileKeyBackend(home: { try FileKeyBackend.home(nil) }).lockPath() }
    }

    /// The software executable is the only place that reads the environment for a key directory, and it reads exactly the
    /// one variable it documents, in its entry point: no other name, no other file of its target.
    @Test func onlyTheSoftwareEntryPointReadsTheEnvironment() throws {
        let banned = ["getenv", "ProcessInfo", "NSHomeDirectory", "homeDirectoryForCurrentUser", "CFFIXED_USER_HOME", "\"HOME\"", "environ["]
        for target in ["HandsalFileKey", "handsal-sign-software"] {
            let directory = Vector.root.appendingPathComponent("signer/apple/Sources/" + target)
            for file in try FileManager.default.contentsOfDirectory(atPath: directory.path) where file.hasSuffix(".swift") {
                let source = try String(contentsOf: directory.appendingPathComponent(file), encoding: .utf8)
                let code = source.split(separator: "\n", omittingEmptySubsequences: false).map { $0.components(separatedBy: "//")[0] }.joined(separator: "\n")
                let reads = banned.filter { code.contains($0) }
                if target == "handsal-sign-software" && file == "main.swift" {
                    #expect(reads == ["getenv"], "main.swift reads \(reads)")
                    #expect(code.components(separatedBy: "getenv(").count == 2 && code.contains(#"getenv("HANDSAL_SIGN_SOFTWARE_HOME")"#))
                } else {
                    #expect(reads.isEmpty, "\(target)/\(file) reads the environment: \(reads)")
                }
            }
        }
    }
}
