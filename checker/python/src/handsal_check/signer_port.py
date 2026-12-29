"""The signer port: the key this machine holds, asked of the signer's `pubkey` (SG-03, SG-14).

The checker never holds a key and never reads the signer's key file: the signer is the single owner of the key. The
port is two layers, and the split is the point:

  SignerTransport   moves bytes and nothing else: `call(command, stdin) -> Raw(exit, line)`, for a closed `Command` (the
                    list of SG-01; there is no command that signs raw bytes). It cannot return a parsed object, and
                    `SignerPort` refuses a transport that does (`TypeError`), so no adapter can skip a check.
  SignerPort        the contract, once, over any transport: it asks for a command and judges the answer.

The spawn transport (`SpawnTransport`) is the desktop adapter; a phone's in-process adapter is another transport under
the same contract, chosen by the build, never by a flag or an input.

`SpawnTransport(path)` is the call shape of the verifier's (CF-05):

  path        fixed per host by the host table (`host.signer_path`, `SignerCli.installed`), never read from the
              environment or looked up on PATH; a test hands its own to the constructor, the one injection point
  owner check before every spawn, `adminpath.check_executable` by default (the one GP-10 owner, shared with the
              verifier): the file and every ancestor administrator-owned, so a user-writable signer is never run
  spawn       `[path, command]` with an empty environment, the stdin bytes (`/dev/null` for none) and a time limit, so
              nothing of the caller's reaches the signer and nothing waits on a person

`SignerPort.pubkey()` judges the answer:

  framing     one line and its LF, at most `MAX_LINE` bytes, and nothing else
  output      exit 0: the object `{agree, class, kid, sign}` and nothing else, in one JCS line; the two points are
              `{x, y}` of canonical 32-byte base64url, the class is a class id; the thumbprint of `sign` (ACT-11) must
              equal `kid`
  key_unavailable  exit 3 and exactly `{"error":"key_unavailable"}` and its LF: the same fact the signer states, so it
              is `KeyUnavailable` and not an unavailable signer
  anything else    `SignerUnavailable`: no signer, a transport that failed (absent, not administrator-owned, a spawn
              error, a timeout), an exit code with no mapping, any other output, a kid that is not the thumbprint

The standard library and this package only.
"""
import abc
import enum
import json
import subprocess
from typing import NamedTuple

from . import adminpath, encoding, host, ijson, schema

TIMEOUT_S = 10
MAX_LINE = 4096
_KEYS = {"agree", "class", "kid", "sign"}
_KEY_UNAVAILABLE = b'{"error":"key_unavailable"}\n'


class Command(enum.Enum):
    """The commands every signer has (SG-01). `pin-read` is one host's command, not every signer's, and has no member here."""
    VERSION = "version"
    KEYGEN = "keygen"
    PUBKEY = "pubkey"
    EMIT = "emit"
    RENDER = "render"
    SIGN = "sign"
    AGREE = "agree"


class Raw(NamedTuple):
    """What a signer said, unjudged: its exit code and the bytes it wrote to stdout."""
    exit: int
    line: bytes


class SignerUnavailable(Exception):
    """No answer from the signer: absent, not administrator-owned, spawn error, timeout, bad exit or bad output."""


class KeyUnavailable(Exception):
    """The signer says it holds no usable key (SG-08, exit 3): a fact about the key, not a failure of the call."""


class TransportFailure(Exception):
    """A transport could not move the bytes: no signer, a failed check, a spawn error or a timeout."""


def _unavailable(why):
    return SignerUnavailable(why)


class SignerTransport(abc.ABC):
    """Moves one call's bytes. It judges nothing and parses nothing."""

    @abc.abstractmethod
    def call(self, command: Command, stdin: bytes) -> Raw:
        """Run `command` with `stdin`; the signer's `Raw` answer, or `TransportFailure`."""


class SpawnTransport(SignerTransport):
    """The signer as a subprocess at a fixed path. See the module docstring."""

    def __init__(self, path, owner_check=adminpath.check_executable, timeout=TIMEOUT_S):
        if type(path) is not str or not path.startswith("/"):
            raise ValueError("a signer path is an absolute path")
        self.path = path
        self.owner_check = owner_check
        self.timeout = timeout

    def call(self, command: Command, stdin: bytes) -> Raw:
        try:
            self.owner_check(self.path)
        except adminpath.NotAdmin as err:
            raise TransportFailure("signer: %s" % err) from err
        # no input is /dev/null, so a signer that reads stdin gets end of file and never waits on the caller
        feed = {"input": stdin} if stdin else {"stdin": subprocess.DEVNULL}
        try:
            done = subprocess.run([self.path, command.value], capture_output=True, env={}, timeout=self.timeout,
                                  check=False, **feed)
        except (OSError, subprocess.SubprocessError) as err:
            raise TransportFailure("signer cannot run: %s" % err) from err
        return Raw(done.returncode, done.stdout)


def _point_ok(point):
    return (type(point) is dict and set(point) == {"x", "y"}
            and schema.is_b64u32(point["x"]) and schema.is_b64u32(point["y"]))


def _framed(line):
    if len(line) > MAX_LINE or not line.endswith(b"\n") or line.count(b"\n") != 1:
        raise _unavailable("signer output is not one short line")


def _object(stdout):
    """The `{agree, class, kid, sign}` object printed by a successful `pubkey`, or `SignerUnavailable`."""
    _framed(stdout)
    try:
        obj = ijson.loads(stdout[:-1])
    except ijson.Unparseable:
        raise _unavailable("signer output is not JSON") from None
    if (type(obj) is not dict or set(obj) != _KEYS or not _point_ok(obj["agree"]) or not _point_ok(obj["sign"])
            or not schema.is_class_id(obj["class"]) or not schema.is_kid(obj["kid"])):
        raise _unavailable("signer output is not the object of SG-03")
    if stdout[:-1] != json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii"):
        raise _unavailable("signer output is not one JCS line")
    if obj["kid"] != encoding.thumbprint(obj["sign"]["x"], obj["sign"]["y"]):
        raise _unavailable("signer kid is not the thumbprint of its signing key")
    return obj


class SignerPort:
    """The contract of the signer's answers, over a transport that only moves bytes."""

    def __init__(self, transport):
        if not isinstance(transport, SignerTransport):
            raise TypeError("a signer port is built over a SignerTransport")
        self.transport = transport

    def _ask(self, command, stdin=b""):
        try:
            raw = self.transport.call(command, stdin)
        except TransportFailure as err:
            raise _unavailable(str(err)) from err
        if type(raw) is not Raw or type(raw.exit) is not int or type(raw.line) is not bytes:
            raise TypeError("a transport answers with Raw(exit, line), never with a parsed value")
        return raw

    def pubkey(self):
        """The `{agree, class, kid, sign}` object the signer holds, checked. Raises `KeyUnavailable` for the signer's
        own `key_unavailable` and `SignerUnavailable` for every other failure."""
        raw = self._ask(Command.PUBKEY)
        if raw.exit == 3 and raw.line == _KEY_UNAVAILABLE:
            raise KeyUnavailable()
        if raw.exit != 0:
            raise _unavailable("signer exited %d" % raw.exit)
        return _object(raw.line)


class Absent(SignerPort):
    """The signer of a host that has none: it never answers."""

    class _Nothing(SignerTransport):
        def call(self, command: Command, stdin: bytes) -> Raw:
            raise TransportFailure("no signer path is fixed for this host")

    def __init__(self):
        super().__init__(self._Nothing())


class SignerCli(SignerPort):
    """The desktop signer: the port over the spawn transport. Built the way the transport is."""

    def __init__(self, path, owner_check=adminpath.check_executable, timeout=TIMEOUT_S):
        super().__init__(SpawnTransport(path, owner_check, timeout))
        self.path = path

    @classmethod
    def installed(cls, platform=None):
        """The signer the host table fixes for `platform` (the running host when none is given), or the port that never
        answers for a host the table gives no signer: `local-keys` has already refused for the probe's reason."""
        path = host.signer_path(platform) if platform is not None else host.host_signer_path()
        return cls(path) if path else Absent()
