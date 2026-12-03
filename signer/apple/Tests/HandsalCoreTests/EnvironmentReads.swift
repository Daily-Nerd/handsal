/// The words that read the environment or a home directory from it. One list for every scan of the sources, so two
/// scans cannot drift on what counts as a read.
enum EnvironmentReads {
    static let banned = ["getenv", "ProcessInfo", "NSHomeDirectory", "homeDirectoryForCurrentUser", "CFFIXED_USER_HOME", "\"HOME\"", "environ["]
}
