import Darwin

/// A private file in a private directory, the primitive under every key and state file of a signer.
///
/// Invariants: created exclusively, so nothing already there is ever overwritten (`key_exists`); mode 0600,
/// in directories made 0700 when absent; a symbolic link at the path is never followed. Reading anything
/// that is not a plain file of a bounded size is `key_unavailable`: a damaged file is one the signer will not use.
public enum PrivateFile {
    private static func fail() -> Refusal { Refusal("key_unavailable") }

    /// The bytes at `path`, nil when nothing is there. A symbolic link, a directory, an unreadable file or a file
    /// that a group or the world has any access to is `key_unavailable`: such a file is not private.
    public static func read(path: String) throws -> [UInt8]? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 { if errno == ENOENT { return nil }; throw fail() }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_mode & 0o077 == 0,
              info.st_size <= Int64(Limits.maxPayload) else { throw fail() }
        var data: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n < 0 { throw fail() }
            if n == 0 { break }
            data.append(contentsOf: chunk[0..<n])
        }
        return data
    }

    /// Publishes `bytes` at `path` only if nothing is there, and whole: written to a temporary file of the same
    /// directory (`O_EXCL`, `O_NOFOLLOW`, mode 0600), flushed, then linked to `path`. `link` fails with `EEXIST` when
    /// anything is at `path`, a symbolic link included and never followed, and that is `key_exists`. A reader of `path`
    /// therefore sees nothing or the whole file, never a part. Directories on the way are made 0700 when absent; an
    /// existing one is used as it is.
    ///
    /// A SIGKILL, or a power loss, between the `open` and the `unlink` leaves a `<path>.tmp-<pid>-<random>` file
    /// behind. It is harmless: every reader opens a fixed name, never a directory listing, so a leftover is never read
    /// as a key or a binding, and it holds at most the bytes the caller was about to publish, mode 0600.
    public static func createExclusive(path: String, bytes: [UInt8]) throws {
        let directory = String(path[..<(path.lastIndex(of: "/") ?? path.startIndex)])
        if !directory.isEmpty {
            var current = ""
            for part in directory.split(separator: "/", omittingEmptySubsequences: true) {
                current += "/" + part
                if mkdir(current, 0o700) != 0 && errno != EEXIST { throw Refusal("internal") }
            }
        }
        let temporary = path + ".tmp-" + String(getpid()) + "-" + String(UInt32.random(in: 0...UInt32.max), radix: 16)
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Refusal("internal") }
        defer { close(fd); unlink(temporary) }
        var offset = 0
        while offset < bytes.count {
            let n = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw Refusal("internal") }
            offset += n
        }
        guard fsync(fd) == 0 else { throw Refusal("internal") }
        guard link(temporary, path) == 0 else { throw Refusal(errno == EEXIST ? "key_exists" : "internal") }
    }
}
