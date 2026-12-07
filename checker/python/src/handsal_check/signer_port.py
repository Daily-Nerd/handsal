"""The signer port: the key this machine holds, asked of the installed signer's `pubkey` (SG-03, SG-14).

The checker never holds a key and never reads the signer's key file: the signer is the single owner of the key, and
`SignerCli(path).pubkey()` asks it. The call is the same shape as the verifier's (CF-05):

  path        fixed per platform (`installed`: the macOS directory of `adminpath.BIN`), never read from the environment
              or looked up on PATH; a test hands its own to the constructor, which is the one injection point
  owner check before every spawn, `adminpath.check_executable` by default (the one GP-10 owner, shared with the
              verifier): the file and every ancestor administrator-owned, so a user-writable signer is never run
  spawn       `[path, "pubkey"]` with an empty environment, no input (`/dev/null`) and a time limit, so nothing of the
              caller's reaches the signer and nothing waits on a person (SG-03: no prompt, no display channel)
  output      exit 0: one JCS line and its LF, at most `MAX_LINE` bytes, the object `{agree, class, kid, sign}` and nothing
              else; the two points are `{x, y}` of canonical 32-byte base64url, the class is a class id; the checker
              takes the thumbprint of `sign` (ACT-11) and refuses a `kid` that differs
  key_unavailable  exit 3 and exactly `{"error":"key_unavailable"}` and its LF: the same fact the signer states, so it
              is `KeyUnavailable` and not an unavailable signer
  anything else    `SignerUnavailable`: absent, not administrator-owned, a spawn error, a timeout, another exit code,
              any other output, a kid that is not the thumbprint

The standard library and this package only.
"""
import json
import subprocess
import sys

from . import adminpath, encoding, ijson, schema

TIMEOUT_S = 10
MAX_LINE = 4096
SIGNER_NAME = "handsal-sign"
_KEYS = {"agree", "class", "kid", "sign"}
_KEY_UNAVAILABLE = b'{"error":"key_unavailable"}\n'


class SignerUnavailable(Exception):
    """No answer from the signer: absent, not administrator-owned, spawn error, timeout, bad exit or bad output."""


class KeyUnavailable(Exception):
    """The signer says it holds no usable key (SG-08, exit 3): a fact about the key, not a failure of the call."""


def _unavailable(why):
    return SignerUnavailable(why)


def _point_ok(point):
    return (type(point) is dict and set(point) == {"x", "y"}
            and schema.is_b64u32(point["x"]) and schema.is_b64u32(point["y"]))


def _answer(stdout):
    """The `{agree, class, kid, sign}` object printed by a successful `pubkey`, or `SignerUnavailable`."""
    if len(stdout) > MAX_LINE or not stdout.endswith(b"\n") or stdout.count(b"\n") != 1:
        raise _unavailable("signer output is not one short line")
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


class Absent:
    """The signer of a platform that has no fixed path: it never answers."""

    def pubkey(self):
        raise _unavailable("no signer path is fixed for this platform")


class SignerCli:
    """The signer's `pubkey` as a subprocess. See the module docstring."""

    def __init__(self, path, owner_check=adminpath.check_executable, timeout=TIMEOUT_S):
        if type(path) is not str or not path.startswith("/"):
            raise ValueError("a signer path is an absolute path")
        self.path = path
        self.owner_check = owner_check
        self.timeout = timeout

    @classmethod
    def installed(cls, platform=None):
        """The signer at the SG-14 path of `platform`: macOS only (it holds the Secure Enclave key); anywhere else the
        port never answers, and `local-keys` has already refused for the probe's reason."""
        if (platform or sys.platform) == "darwin":
            return cls(adminpath.BIN["darwin"] + "/" + SIGNER_NAME)
        return Absent()

    def pubkey(self):
        """The `{agree, class, kid, sign}` object the signer holds, checked. Raises `KeyUnavailable` for the signer's
        own `key_unavailable` and `SignerUnavailable` for every other failure."""
        try:
            self.owner_check(self.path)
        except adminpath.NotAdmin as err:
            raise _unavailable("signer: %s" % err) from err
        try:
            done = subprocess.run([self.path, "pubkey"], stdin=subprocess.DEVNULL, capture_output=True, env={},
                                  timeout=self.timeout, check=False)
        except (OSError, subprocess.SubprocessError) as err:
            raise _unavailable("signer cannot run: %s" % err) from err
        if done.returncode == 3 and done.stdout == _KEY_UNAVAILABLE:
            raise KeyUnavailable()
        if done.returncode != 0:
            raise _unavailable("signer exited %d" % done.returncode)
        return _answer(done.stdout)
