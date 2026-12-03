// swift-tools-version:5.9
import PackageDescription

// macOS 13 is the floor Swift Testing needs for its macro expansion.
// Test runs go through scripts/test.sh, the one place that knows how to find
// the test frameworks on a machine with Command Line Tools only.
//
// Three executables, one core (CF-04). `handsal-sign` is the shipped signer and depends on the core and the Secure
// Enclave target alone. `handsal-sign-conformance` runs the `render` and `emit` vectors, holds no key and is never
// installed. `handsal-sign-software` holds a plain-file key bound to one throwaway org, is never installed or released,
// and is the signer a `tmp-` org keeps using after it is minted. Each is its own product with its own entry point, so
// which one a process is decided by the file that was started, never by a flag or an environment variable: the
// environment variable of the software executable picks a key directory, not which executable runs.
//
// `HandsalFileKey` deviates from the signer profile on purpose, and says so in its target comment: SG-02 (`impl` is
// `handsal-sign-software` and the class is declared, not attested), SG-03 (the scalars are in a plain 0600 file, not
// bound to hardware), SG-05 (no fresh user verification), SG-07 (the render goes to stderr, not to /dev/tty) and SG-08
// (a step 4a between the render and the display, where the org binding is decided; a no-op for the hardware backend).
let package = Package(
    name: "handsal-sign",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "HandsalCore", targets: ["HandsalCore"]),
        .executable(name: "handsal-sign", targets: ["handsal-sign"]),
        .executable(name: "handsal-sign-conformance", targets: ["handsal-sign-conformance"]),
        .executable(name: "handsal-sign-software", targets: ["handsal-sign-software"]),
        .executable(name: "handsal-pin", targets: ["handsal-pin"]),
        .executable(name: "handsal-link", targets: ["handsal-link"]),
        .executable(name: "handsal-ceremony", targets: ["handsal-ceremony"]),
    ],
    targets: [
        .target(name: "HandsalCore"),
        // Test support, not a product: the scan every SG-03 test uses to look for key material in an output.
        .target(name: "HandsalKeyScan", dependencies: ["HandsalCore"], path: "Tests/HandsalKeyScan"),
        .target(name: "HandsalIJSON", dependencies: ["HandsalCore"]),
        .target(name: "HandsalConformance", dependencies: ["HandsalCore", "HandsalIJSON"]),
        .target(name: "HandsalSecureEnclave", dependencies: ["HandsalCore"]),
        .target(name: "HandsalFileKey", dependencies: ["HandsalCore"]),
        .target(name: "HandsalPinCore", dependencies: ["HandsalCore"]),
        .target(name: "HandsalLinkCore", dependencies: ["HandsalCore"]),
        .target(name: "HandsalCeremonyCore", dependencies: ["HandsalCore", "HandsalIJSON", "HandsalPinCore"]),
        .executableTarget(name: "handsal-ceremony", dependencies: ["HandsalCore", "HandsalCeremonyCore"]),
        .testTarget(name: "HandsalCeremonyTests", dependencies: ["HandsalCore", "HandsalCeremonyCore", "HandsalKeyScan"]),
        .executableTarget(name: "handsal-link", dependencies: ["HandsalCore", "HandsalLinkCore"]),
        .testTarget(name: "HandsalLinkTests", dependencies: ["HandsalCore", "HandsalLinkCore", "HandsalKeyScan"]),
        .executableTarget(name: "handsal-pin", dependencies: ["HandsalCore", "HandsalPinCore"]),
        .testTarget(name: "HandsalPinTests", dependencies: ["HandsalCore", "HandsalPinCore", "HandsalKeyScan"]),
        .executableTarget(name: "handsal-sign", dependencies: ["HandsalCore", "HandsalSecureEnclave"]),
        .executableTarget(name: "handsal-sign-conformance", dependencies: ["HandsalCore", "HandsalConformance"]),
        .executableTarget(name: "handsal-sign-software", dependencies: ["HandsalCore", "HandsalFileKey"]),
        .testTarget(name: "HandsalCoreTests", dependencies: ["HandsalCore", "HandsalConformance", "HandsalIJSON", "HandsalSecureEnclave", "HandsalFileKey", "HandsalKeyScan"]),
    ]
)
