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

    private func signedProcess() throws -> (render: String, run: ProcessTests.Result) {
        let home = scratchHome()
        let org = hsh("display org")
        #expect(try SoftwareProcess.keygen(home: home).status == 0)
        try SoftwareProcess.bind(home: home, org: org)
        let input = approveInput(org: org)
        let render = try SoftwareProcess.run(["render"], home: home, input)
        guard case .object(let result) = try TestJSON.parse(Array(render.out.dropLast())), let text = result["text"]?.str else {
            Issue.record("render is not an object"); return ("", render)
        }
        return (text, try SoftwareProcess.run(["sign"], home: home, input))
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
