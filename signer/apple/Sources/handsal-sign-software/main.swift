import Darwin
import HandsalCore
import HandsalFileKey

// Plumbing only: the key directory from the environment, arguments and stdin in, one line on stdout, the exit code out.
// Every decision is in `CLI.run`. The render goes to stderr: this process has no terminal of its own to ask.
let backend = FileKeyBackend(home: {
    try FileKeyBackend.home(getenv("HANDSAL_SIGN_SOFTWARE_HOME").map { String(cString: $0) })
})
let environment = Environment.live(impl: "handsal-sign-software", backend: backend, displayPath: "/dev/stderr",
                                   lockPath: { try backend.lockPath() })
ProcessIO.finish(CLI.run(arguments: ProcessIO.arguments, readStdin: ProcessIO.readStdinBounded, environment: environment))
