import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

/// `handsal-sign-software` started as a process, the way a consumer starts it: a key directory in the environment, a
/// command as the one argument, stdin in, one line on stdout, the render on stderr.
enum SoftwareProcess {
    static let binary = "handsal-sign-software"
    static let variable = "HANDSAL_SIGN_SOFTWARE_HOME"

    static func run(_ args: [String], home: String?, _ input: JValue? = nil) throws -> ProcessTests.Result {
        let bytes = input.flatMap { try? Emit.subset($0) } ?? []
        return try ProcessTests.run(args, stdin: bytes, binary: binary, environment: home.map { [variable: $0] } ?? [:])
    }

    static func text(_ bytes: [UInt8]) -> String { String(decoding: bytes, as: UTF8.self) }

    static func keygen(home: String, person: String = "alice") throws -> ProcessTests.Result {
        try run(["keygen"], home: home, .object(["label": jstr(FileKeyBackend.markerLabel + " process"), "person": jstr(person)]))
    }

    /// What `sign` of a genesis would have left behind, written the way the backend writes it. A real genesis cannot be
    /// signed in a process test: the shipped profile refuses the public fixture keys of the documents the tests have.
    static func bind(home: String, org: String) throws {
        try PrivateFile.createExclusive(path: home + "/org.json", bytes: try FileKeyStore.encode(org: org))
    }
}

/// The software executable is the one core behind another entry point.
@Suite("software executable surface")
struct SurfaceTests {
    private let org = hsh("process org")

    @Test func everyCommandComesFromTheOneCore() throws {
        let home = scratchHome()
        let version = try SoftwareProcess.run(["version"], home: home)
        #expect(version.status == 0 && version.err.isEmpty && SoftwareProcess.text(version.out).hasSuffix("}\n"))

        let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"
        let emit = JValue.object(["attachments": .object(["request_b64": jstr(requestB64)]), "draft": approveDraft(org: org),
                                  "fixed": .object(["kid": jstr(kid), "nonce": jstr(Rig.nonce), "performer": jstr("alice"), "ts": jstr(Rig.ts)])])
        let emitted = try SoftwareProcess.run(["emit"], home: nil, emit)
        #expect(emitted.status == 0 && emitted.err.isEmpty && SoftwareProcess.text(emitted.out).hasPrefix(#"{"payload_hex":""#))

        let keygen = try SoftwareProcess.keygen(home: home)
        #expect(keygen.status == 0 && SoftwareProcess.text(keygen.out).hasPrefix(#"{"agree":{"x":""#))
        #expect(SoftwareProcess.text(keygen.err).hasPrefix("Key ") && SoftwareProcess.text(keygen.err).hasSuffix("class apple-se-bio\n"))
        #expect(keygen.out.filter { $0 == 0x0A }.count == 1)

        let pubkey = try SoftwareProcess.run(["pubkey"], home: home)
        #expect(pubkey.status == 0 && pubkey.out == keygen.out && pubkey.err.isEmpty)

        let input = approveInput(org: org)
        let render = try SoftwareProcess.run(["render"], home: home, input)
        #expect(render.status == 0 && render.err.isEmpty && SoftwareProcess.text(render.out).hasPrefix(#"{"first_line":""#))

        guard case .object(let material) = try TestJSON.parse(Array(pubkey.out.dropLast())), let agree = material["agree"] else {
            Issue.record("pubkey is not an object"); return
        }
        let agreed = try SoftwareProcess.run(["agree"], home: home, .object(["context": jstr("mail/v1"), "peer": agree]))
        #expect(agreed.status == 0 && agreed.err.isEmpty && SoftwareProcess.text(agreed.out).hasPrefix(#"{"key":""#))

        // an unbound key refuses to sign, before anything is shown; once bound to the org it signs
        let refused = try SoftwareProcess.run(["sign"], home: home, input)
        #expect(refused.status == 2 && SoftwareProcess.text(refused.out) == errorLine("identity_mismatch") + "\n" && refused.err.isEmpty)
        try SoftwareProcess.bind(home: home, org: org)
        let signed = try SoftwareProcess.run(["sign"], home: home, input)
        #expect(signed.status == 0 && SoftwareProcess.text(signed.out).hasPrefix(#"{"jws":""#), "\(SoftwareProcess.text(signed.out))")
    }

    @Test func aSecondArgumentIsRefusedLikeTheShippedSigner() throws {
        let software = try ProcessTests.run(["version", "extra"], binary: SoftwareProcess.binary, environment: [:])
        let shipped = try ProcessTests.run(["version", "extra"])
        #expect(software.status == 2 && software.out == shipped.out && software.err.isEmpty)
        #expect(SoftwareProcess.text(software.out) == errorLine("unsupported_command") + "\n")
        #expect(try ProcessTests.run([], binary: SoftwareProcess.binary, environment: [:]).status == 2)
    }

    @Test func versionNamesTheSoftwareExecutable() throws {
        let listed = Profiles.standard.productionHashes.map { "\"\($0)\"" }.joined(separator: ",")
        let expected = #"{"class":"apple-se-bio","impl":"handsal-sign-software","profiles":[\#(listed)],"spec":"\#(Profiles.standard.production)"}"# + "\n"
        // with the variable unset, relative, or set: the same answer, and nothing is created
        let relative = "handsal-relative-\(UUID().uuidString)"
        for home in [nil, relative, scratchHome()] {
            let r = try SoftwareProcess.run(["version"], home: home)
            #expect(r.status == 0 && r.err.isEmpty && SoftwareProcess.text(r.out) == expected)
        }
        #expect(!FileManager.default.fileExists(atPath: relative))
    }

    @Test func anUnsetOrRelativeHomeIsKeyUnavailableThroughTheProcess() throws {
        let relative = "handsal-relative-\(UUID().uuidString)"
        for home in [nil, relative, "", "/tmp/../tmp/x"] {
            for command in ["pubkey", "keygen"] {
                let input: JValue? = command == "keygen" ? .object(["label": jstr(FileKeyBackend.markerLabel), "person": jstr("alice")]) : nil
                let r = try SoftwareProcess.run([command], home: home, input)
                #expect(r.status == 3 && SoftwareProcess.text(r.out) == errorLine("key_unavailable") + "\n", Comment(rawValue: "\(command) \(String(describing: home))"))
            }
        }
        #expect(!FileManager.default.fileExists(atPath: relative))
    }
}
