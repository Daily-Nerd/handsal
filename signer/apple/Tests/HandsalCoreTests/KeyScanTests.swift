import Foundation
import HandsalCore
import HandsalKeyScan
import Testing

@testable import HandsalFileKey

/// SG-03: no output of the software signer carries a private scalar, in any spelling.
@Suite("software signer key scan")
struct KeyScanTests {
    private let context = Editions.context()

    @Test func noOutputCarriesAScalar() throws {
        let rig = FileRig()
        var outputs: [[UInt8]] = []
        func keep(_ out: Outcome) { outputs.append(out.line) }
        let made = rig.keygen()
        keep(made)
        let document = try GenesisDocs.original(named: "tmp-acme")
        let genesis = rig.run(["sign"], try GenesisDocs.input(document), context: context)
        #expect(genesis.exit == 0, "\(lineText(genesis))")
        keep(genesis)
        let act = rig.run(["sign"], approveInput(org: try orgOf(document)), context: context)
        #expect(act.exit == 0, "\(lineText(act))")
        keep(act)
        keep(rig.run(["pubkey"]))
        keep(rig.run(["render"], approveInput(org: try orgOf(document)), context: context))
        let material = try #require(try rig.backend.bound())
        let peer = JValue.object(["x": jstr(material.agree.x), "y": jstr(material.agree.y)])
        keep(rig.run(["agree"], .object(["context": jstr("mail/v1"), "peer": peer])))
        // a refusal carries nothing either
        keep(rig.run(["sign"], approveInput(org: hsh("another org")), context: context))
        outputs.append(Array(rig.display.text.utf8))

        let stored = try rig.stored()
        #expect(stored.signScalar.count == 32 && stored.agreeScalar.count == 32 && stored.signScalar != stored.agreeScalar)
        for output in outputs {
            for scalar in [stored.signScalar, stored.agreeScalar] {
                #expect(!KeyScan.leaks(output, scalar: scalar), "an output carries a scalar")
            }
        }
    }

    @Test func theDocumentedLimitIsInTheTargetComment() throws {
        let source = try String(contentsOf: Vector.root.appendingPathComponent("signer/apple/Sources/HandsalFileKey/FileKeyBackend.swift"), encoding: .utf8)
        #expect(source.contains("guards mistakes, not someone who reads the key files"))
    }
}
