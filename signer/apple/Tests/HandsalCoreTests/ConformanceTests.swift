import Foundation
import HandsalConformance
import HandsalIJSON
import HandsalCore
import Testing

@testable import HandsalFileKey

private func run(_ args: [String], _ stdin: [UInt8] = []) -> Outcome {
    ConformanceCLI.run(arguments: args, readStdin: { stdin })
}

private func line(_ outcome: Outcome) -> String { String(decoding: outcome.line, as: UTF8.self) }

private func bytes(_ text: String) -> [UInt8] { Array(text.utf8) }

private let hs = { (seed: String) in Encoding.hashstr(Array(seed.utf8)) }

@Suite("handsal-sign-conformance (CF-04)")
struct ConformanceCommandTests {
    /// CF-04: one argument, `render` or `emit`; anything else is `unsupported_command`, exit 2.
    @Test(arguments: ["version", "keygen", "pubkey", "sign", "check-act", "fold", "subset", "kid", "pin-read", "RENDER", "", "info"])
    func everyOtherCommandIsUnsupported(command: String) {
        let out = run([command], bytes("{}"))
        #expect(out.exit == 2 && line(out) == #"{"error":"unsupported_command"}"#)
    }

    @Test func noArgumentOrTwoArgumentsIsUnsupported() {
        #expect(line(run([])) == #"{"error":"unsupported_command"}"# && run([]).exit == 2)
        #expect(line(run(["render", "emit"])) == #"{"error":"unsupported_command"}"# && run(["render", "emit"]).exit == 2)
        #expect(run(["emit", "--flag"]).exit == 2)
    }

    /// CF-03: the `render` of the checker, exit 0 for every result, errors as `{"error":code}`.
    @Test func renderTakesTheCheckerFormAndExitsZeroForEveryResult() {
        func code(_ input: String) -> String { line(run(["render"], bytes(input))) }
        func exit(_ input: String) -> Int32 { run(["render"], bytes(input)).exit }
        let cases: [(String, String)] = [
            ("{}", #"{"error":"malformed_input"}"#),
            ("[]", #"{"error":"malformed_input"}"#),
            ("null", #"{"error":"malformed_input"}"#),
            (#"{"attachments":{},"kid":"k","method":"m"}"#, #"{"error":"malformed_input"}"#),
            (#"{"attachments":{},"kid":"k","method":"m","payload":{},"x":1}"#, #"{"error":"malformed_input"}"#),
            (#"{"attachments":[],"kid":"k","method":"m","payload":{}}"#, #"{"error":"malformed_input"}"#),
            (#"{"attachments":{},"kid":1,"method":"m","payload":{}}"#, #"{"error":"malformed_input"}"#),
            (#"{"attachments":{},"kid":"k","method":"m","payload":[]}"#, #"{"error":"malformed_input"}"#),
            (#"{"attachments":{},"kid":"k","method":"m","payload":{}}"#, #"{"error":"schema"}"#),
            (#"{"attachments":{},"kid":"k","method":"m","payload":{"a":1.5e3}}"#, #"{"error":"schema"}"#),
        ]
        for (input, expected) in cases {
            #expect(code(input) == expected, "\(input)")
            #expect(exit(input) == 0, "\(input)")
        }
    }

    @Test func unparseableStdinIsAnErrorLineWithExitZero() {
        let long = [UInt8](repeating: 0x20, count: Limits.maxInput + 1)
        let inputs: [[UInt8]] = [
            bytes(#"{"a":1,"a":2}"#), bytes(#"{"a":{"b":1,"b":2}}"#), [0xFF, 0xFE], bytes("{"), bytes(""), bytes("{} {}"),
            bytes(#"{"a":"\ud800"}"#), bytes(#"{"a":"\udc00"}"#), bytes(#"{"a":"\ud800A"}"#), bytes("{\"a\":\"\u{01}\"}"),
            bytes(#"{"a":01}"#), bytes(#"{"a":+1}"#), bytes(#"{"a":1,}"#), bytes("{'a':1}"), long,
        ]
        for input in inputs {
            let out = run(["render"], input)
            #expect(out.exit == 0 && line(out) == #"{"error":"unparseable_input"}"#, "\(input.prefix(20))")
        }
    }

    /// CF-03: arrays and objects count together, the root is 1, exactly MAX_NESTING levels pass the reader and
    /// meet the command's own checks, one more is `unparseable_input` (cli/stdin-nesting-*).
    @Test func nestingIsBoundedAtMaxNestingWithTheRootCountingAsOne() {
        let max = Registry.standard.number("MAX_NESTING")
        #expect(max == 64)
        func arrays(_ n: Int) -> [UInt8] { bytes(String(repeating: "[", count: n) + String(repeating: "]", count: n)) }
        func objects(_ n: Int) -> [UInt8] { bytes(String(repeating: #"{"a":"#, count: n - 1) + "{}" + String(repeating: "}", count: n - 1)) }
        for build in [arrays, objects] {
            #expect(line(run(["render"], build(1))) == #"{"error":"malformed_input"}"#)
            #expect(line(run(["render"], build(max - 1))) == #"{"error":"malformed_input"}"#)
            #expect(line(run(["render"], build(max))) == #"{"error":"malformed_input"}"#)
            #expect(line(run(["render"], build(max + 1))) == #"{"error":"unparseable_input"}"#)
            #expect(run(["render"], build(max + 1)).exit == 0)
        }
        // mixed arrays and objects count together
        let mixed = bytes(String(repeating: #"[{"a":"#, count: 32) + "0" + String(repeating: "}]", count: 32))
        #expect(line(run(["render"], mixed)) == #"{"error":"malformed_input"}"#)
        let mixedOver = bytes("[" + String(repeating: #"[{"a":"#, count: 32) + "0" + String(repeating: "}]", count: 32) + "]")
        #expect(line(run(["render"], mixedOver)) == #"{"error":"unparseable_input"}"#)
        // a hostile input stops at the bound
        #expect(line(run(["render"], arrays(1_000_000))) == #"{"error":"unparseable_input"}"#)
    }

    @Test func whitespaceAndEscapesAreReadAsJson() {
        // The harness writes ordinary JSON, not the canonical subset: spaces, escapes, any key order.
        let spaced = #" { "payload" : { } , "method" : "m", "kid" : "k" , "attachments" : { } } "# + "\n"
        #expect(line(run(["render"], bytes(spaced))) == #"{"error":"schema"}"#)
        let pair = bytes(#"{"attachments":{},"kid":"k","method":"m","payload":{"a":"😀"}}"#)
        #expect(line(run(["render"], pair)) == #"{"error":"schema"}"#)
    }

    /// `emit` is the shipped emit: same input, same output line, same exit code (CF-04).
    @Test func emitIsTheShippedEmit() throws {
        let kid = "E5ua1p9OmQf5slKxgDSGQT1dJ-UuJ49b_T2ouEqyrrI"
        let draft = JValue.object(["body": .object(["kid": .string("NAjtfK8uPx9mTY3cWuF1yDIJ4DUhiXDyS8-_7hYNraY"), "person": .string("carol")]),
                                   "method": .string("local:handsal.device.remove"), "org": .string(hs("org")),
                                   "parent": .object(["id": .string(hs("p")), "performer": .string("bob")])])
        let good = JValue.object(["attachments": .object([:]), "draft": draft,
                                  "fixed": .object(["kid": .string(kid), "nonce": .string(hs("n")), "performer": .string("alice"), "ts": .string("2026-11-08T11:59:00Z")])])
        var bad = good
        if case .object(var members) = good { members["extra"] = .null; bad = .object(members) }
        for input in [good, bad] {
            let stdin = try Emit.subset(input) + [0x0A]
            let shipped = CLI.emit(readStdin: { stdin })
            let conformance = run(["emit"], stdin)
            #expect(conformance == shipped)
        }
        let ok = run(["emit"], try Emit.subset(good))
        #expect(ok.exit == 0 && line(ok).hasPrefix(#"{"payload_hex":""#))
        let refused = run(["emit"], try Emit.subset(bad))
        #expect(refused.exit == 2 && line(refused) == #"{"error":"schema_refused"}"#)
    }

    @Test func emitOverMaxInputIsSchemaRefusedWithExitTwo() {
        let out = run(["emit"], [UInt8](repeating: 0x20, count: Limits.maxInput + 1))
        #expect(out.exit == 2 && line(out) == #"{"error":"schema_refused"}"#)
    }

    @Test func outputIsDeterministic() {
        let input = bytes(#"{"attachments":{},"kid":"k","method":"m","payload":{}}"#)
        #expect(run(["render"], input) == run(["render"], input))
    }
}

@Suite("I-JSON reader of the conformance executable")
struct IJSONTests {
    @Test func readsNestedValuesWithEscapes() {
        let value = IJSON.parse(bytes(#"{"b":[1,true,null,"x\né\"\\\/"],"a":{"c":-0.5e+2}}"#))
        #expect(value == .object(["a": .object(["c": .number("-0.5e+2")]),
                                  "b": .array([.number("1"), .bool(true), .null, .string("x\n\u{E9}\"\\/")])]))
    }

    @Test func refusesWhatIJsonRefuses() {
        for bad in [#"{"a":1,"a":2}"#, #"{"a":"\ud800"}"#, #"{"a":"\udfff"}"#, #"{"a":1"#, #"{"a":.5}"#, #"{"a":-}"#, #"{"a":1e}"#,
                    #"{"a":tru}"#, #"[1,]"#, #"{"a" 1}"#, "{\"a\":\"x\ty\"}", #"{"a":"\x"}"#, "nul"] {
            #expect(IJSON.parse(bytes(bad)) == nil, "\(bad)")
        }
        #expect(IJSON.parse([0x22, 0xC3, 0x28, 0x22]) == nil)
        #expect(IJSON.parse([0x22, 0xED, 0xA0, 0x80, 0x22]) == nil)  // a lone surrogate encoded in UTF-8
        #expect(IJSON.parse(bytes(String(repeating: "[", count: 600) + String(repeating: "]", count: 600))) == nil)
        #expect(IJSON.parse(bytes(String(repeating: "[", count: 20) + String(repeating: "]", count: 20))) != nil)
    }

    @Test func leadingAndTrailingWhitespaceIsAllowed() {
        #expect(IJSON.parse(bytes(" \t\r\n{}\n ")) == .object([:]))
        #expect(IJSON.parse(bytes("{}x")) == nil)
    }
}


/// The software signer meets the same conformance the shipped one does.
@Suite("software signer conformance")
struct SoftwareSignerConformanceTests {
    private static func keys() throws -> JValue {
        try TestJSON.parse([UInt8](try Data(contentsOf: Vector.root.appendingPathComponent("conformance/fixtures/keys.json"))))
    }

    /// A file key made of fixture scalars (public test material), written the way keygen writes one.
    private static func install(in rig: FileRig, sign: [UInt8], agree: [UInt8], person: String = "alice") throws {
        let record = StoredKey(keyClass: "apple-se-bio", label: FileKeyBackend.markerLabel + " fixture", person: person,
                               signScalar: sign, agreeScalar: agree)
        try PrivateFile.createExclusive(path: rig.keyPath, bytes: try FileKeyStore.encode(record))
    }

    /// CF-07 through the file backend: the output of `sign` passes `check-act` of the reference checker. The key is the
    /// fixture key of alice, bound (as a genesis would bind it) to the org of the vector's own act.
    @Test func aSoftwareSignPassesCheckAct() throws {
        let checker = Vector.root.appendingPathComponent("checker/python/.venv/bin/handsal-check-conformance")
        let python = Vector.root.appendingPathComponent("checker/python/.venv/bin/python")
        let stand = Vector.root.appendingPathComponent("checker/python/tests/data/fake_vitni_cli.py")
        for url in [checker, python] {
            #expect(FileManager.default.isExecutableFile(atPath: url.path), "missing \(url.path): run `uv sync --project checker/python` first")
        }
        let vector = try #require(try Vector.load(commands: ["check-act"]).first { $0.name == "ok/approve" })
        guard case .json(.object(var input)) = vector.input else { Issue.record("ok/approve is not a JSON input"); return }
        let keys = try Self.keys()
        let signScalar = Vector.decodeHex(try #require(keys["keys"]?["alice.sign"]?["d"]?.str))
        let agreeScalar = Vector.decodeHex(try #require(keys["keys"]?["alice.agree"]?["d"]?.str))

        let theirJws = try #require(input["jws"]?.str)
        let theirs = try #require(SplitJWS(theirJws))
        let payload = try TestJSON.parse(theirs.payload)
        guard case .object(let act)? = payload["ext"]?["dev.handsal/act"] else { Issue.record("no act"); return }
        var draft: [String: JValue] = ["body": .object([:]), "expires_in_s": jstr("3600"), "method": jstr(Methods.approve)]
        for name in ["head", "org", "recipient", "relay", "request_id"] { draft[name] = act[name] }

        let rig = FileRig()
        try Self.install(in: rig, sign: signScalar, agree: agreeScalar)
        try PrivateFile.createExclusive(path: rig.orgPath, bytes: try FileKeyStore.encode(org: try #require(act["org"]?.str)))
        let out = rig.run(["sign"], signInput(.object(draft), .object(["request_b64": try #require(input["request_b64"])])))
        #expect(out.exit == 0, "\(lineText(out))")
        let mine = try #require(resultObject(out)["jws"])

        input["jws"] = mine
        let answer = try SignTests.checkAct(.object(input), checker: checker, python: python, verifier: stand)
        #expect(answer["valid"] == .bool(true) && answer["reason"] == jstr("ok"), "check-act said \(answer)")
        #expect(answer["receipt_id"] == resultObject(out)["receipt_id"])
        #expect(answer["class"] == jstr("apple-se-bio"))

        // the same key, not bound to that org, signs nothing
        let other = FileRig()
        try Self.install(in: other, sign: signScalar, agree: agreeScalar)
        try PrivateFile.createExclusive(path: other.orgPath, bytes: try FileKeyStore.encode(org: hsh("a different org")))
        let refused = other.run(["sign"], signInput(.object(draft), .object(["request_b64": try #require(input["request_b64"])])))
        #expect(refused.exit == 2 && lineText(refused) == errorLine("identity_mismatch"))
    }

    /// SG-16 on the file key: the known answers of `conformance/fixtures/agree-kat.json`.
    @Test func agreeMatchesTheKnownAnswers() throws {
        let signScalar = Vector.decodeHex(try #require(try Self.keys()["keys"]?["alice.sign"]?["d"]?.str))
        let vectors = try Known.all()
        #expect(vectors.count >= 5)
        for known in vectors {
            let rig = FileRig()
            try Self.install(in: rig, sign: signScalar, agree: known.scalar)
            #expect(try rig.backend.bound()?.agree == known.own, "\(known.id): the agreement key is the fixture's")
            let peer = JValue.object(["x": jstr(known.peer.x), "y": jstr(known.peer.y)])
            let out = rig.run(["agree"], .object(["context": jstr(known.context), "peer": peer]))
            #expect(out.exit == 0 && lineText(out) == #"{"key":"\#(known.key)"}"#, "\(known.id)")
        }
    }
}
