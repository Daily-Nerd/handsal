import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

/// SG-07: the display channel is the controlling terminal; no channel is `no_display`.
@Suite("display channel (SG-07)")
struct DisplayTests {
    private func tempFile() -> String { NSTemporaryDirectory() + "handsal-display-\(UUID().uuidString).txt" }

    @Test func writesExactlyWhatItIsShownToItsPath() throws {
        let path = tempFile()
        FileManager.default.createFile(atPath: path, contents: nil)
        let display = try TTYDisplay.open(path: path)
        try display.show("line one\n")
        try display.show("Signing as alice with E5ua 1p9O mQf5\n")
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "line one\nSigning as alice with E5ua 1p9O mQf5\n")
    }

    @Test func aChannelThatCannotBeOpenedIsNoDisplay() {
        #expect(throws: Refusal("no_display")) { try TTYDisplay.open(path: "/nonexistent-directory/tty") }
        #expect(throws: Refusal("no_display")) { try TTYDisplay.open(path: "") }
    }

    @Test func theLiveChannelIsDevTtyAndAFailureIsNoDisplay() {
        #expect(TTYDisplay.standardPath == "/dev/tty")
        // Under a test run without a controlling terminal this is the no-display case; with one it opens.
        do { _ = try TTYDisplay.open(path: TTYDisplay.standardPath) } catch let refusal as Refusal { #expect(refusal == Refusal("no_display")) } catch { Issue.record("\(error)") }
    }

    @Test func aDirectoryIsNotADisplay() {
        #expect(throws: Refusal("no_display")) { try TTYDisplay.open(path: NSTemporaryDirectory()) }
    }

    // MARK: the software executable shows its render on stderr

    /// One `sign` run, and the render of what it signed. The signer fills `ts` and `expires` from its own clock, so a
    /// separate `render` process would show another second's text; the render is a pure function of the signed bytes
    /// and their attachments (RN-01), so it is derived from the payload this very run put in its JWS.
    private func signedProcess() throws -> (render: String, run: ProcessTests.Result) {
        let home = scratchHome()
        let org = hsh("display org")
        let made = try SoftwareProcess.keygen(home: home)
        #expect(made.status == 0)
        try SoftwareProcess.bind(home: home, org: org)
        let input = approveInput(org: org)
        let run = try SoftwareProcess.run(["sign"], home: home, input)
        guard case .object(let key) = try TestJSON.parse(Array(made.out.dropLast())), let kid = key["kid"]?.str,
              case .object(let sent) = input, let attachments = sent["attachments"], let method = sent["draft"]?["method"]?.str,
              case .object(let answer) = try TestJSON.parse(Array(run.out.dropLast())), let jws = answer["jws"]?.str,
              let body = jws.split(separator: ".").dropFirst().first, let bytes = Encoding.base64urlDecode(String(body)) else {
            Issue.record("sign did not answer a jws: \(SoftwareProcess.text(run.out))"); return ("", run)
        }
        let payload = try TestJSON.parse(bytes)
        return (try Render.render(RenderInput(attachments: attachments, kid: kid, method: method, payload: payload)).text, run)
    }

    @Test func renderGoesToStderrOnly() throws {
        let (text, run) = try signedProcess()
        #expect(run.status == 0, "\(SoftwareProcess.text(run.out))")
        let shown = SoftwareProcess.text(run.err)
        #expect(shown.hasPrefix(text) && !text.isEmpty)
        #expect(shown.dropFirst(text.count).hasPrefix("Signing as alice with "))
        #expect(shown.hasSuffix("\n") && shown.filter { $0 == "\n" }.count == text.filter { $0 == "\n" }.count + 1)
    }

    @Test func stdoutNeverCarriesTheRender() throws {
        let (text, run) = try signedProcess()
        let out = SoftwareProcess.text(run.out)
        #expect(out.hasPrefix(#"{"jws":""#) && out.filter { $0 == "\n" }.count == 1)
        #expect(!out.contains("Signing as") && !out.contains(String(text.prefix(12))))
    }

    /// The process has no controlling terminal of its own: stderr is its display, so a headless run still has one.
    @Test func aHeadlessRunHasADisplay() throws {
        let (_, run) = try signedProcess()
        #expect(SoftwareProcess.text(run.out) != errorLine("no_display") + "\n")
        #expect(run.status == 0)
    }
}
