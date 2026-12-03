import Darwin

/// What the signer owns and a caller never supplies: its key, its display, its clock, its
/// randomness and its prompt guard (SG-04, SG-05, SG-07, SG-10).
///
/// One value, built once at the entry point. Tests build theirs with a software backend and a
/// recording display; the shipped binary builds `live`. Nothing else decides who the signer signs
/// as: the person is the one bound to the key at keygen.
public struct Environment: Sendable {
    /// The `impl` of SG-02: which executable this is. Chosen by the entry point, required, with no
    /// default: a default would let a new entry point claim to be the shipped signer.
    public let impl: String
    public var backend: any KeyBackend
    /// Opens the display channel, or throws `no_display`.
    public var display: @Sendable () throws -> any Display
    public var now: @Sendable () -> Int
    public var nonce: @Sendable () -> String
    public var prompts: PromptGuard

    public init(impl: String, backend: any KeyBackend, display: @escaping @Sendable () throws -> any Display,
                now: @escaping @Sendable () -> Int, nonce: @escaping @Sendable () -> String, prompts: PromptGuard) {
        self.impl = impl; self.backend = backend; self.display = display; self.now = now; self.nonce = nonce; self.prompts = prompts
    }

    /// A signer process: the display channel the entry point names (`displayPath`), the system
    /// clock, 32 bytes from the system CSPRNG, and a prompt lock at `lockPath`. Each entry point
    /// says who it is (`impl`) and where its person reads the render; the core knows neither.
    public static func live(impl: String, backend: any KeyBackend, displayPath: String,
                            lockPath: @escaping @Sendable () throws -> String) -> Environment {
        let clock: @Sendable () -> Int = { Int(time(nil)) }
        return Environment(impl: impl, backend: backend, display: { try TTYDisplay.open(path: displayPath) },
                           now: clock, nonce: PayloadBuilder.freshNonce,
                           prompts: PromptGuard(lockPath: lockPath, clock: clock))
    }
}
