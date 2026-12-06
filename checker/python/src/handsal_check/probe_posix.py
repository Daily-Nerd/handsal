"""The macOS pin probe (GP-10, GP-14): read the pin file and check who owns it, in one impure function.

`PosixProbe(root, owner_uid).read(org)` returns the `pinfile.Probe` of the file
`<root>/Library/Application Support/handsal/orgs/<hex64>.pin`. The checks are those of GP-10, in order:

  open      `adminpath.OPEN_FLAGS`: `O_NOFOLLOW` and `O_NONBLOCK` (a FIFO cannot hang the probe), read only
  fstat     the open descriptor: a regular file, owned by `owner_uid`, not group or other writable, one link
  lstat     every ancestor from `root` (the virtual `/`) down: a directory that is not a symlink,
            owned by `owner_uid`, not group or other writable
  read      at most MAX_BYTES + 1 bytes, which is enough for `pinfile.parse` to refuse an oversize file

The two ownership checks are `adminpath`'s, the one owner of the GP-10 walk; this module maps its kinds to the
probe's codes (`missing` to `pin_missing`, `not_owned` to `pin_owner`, `unreadable` to `pin_probe_unavailable`).

A failed check is `pin_owner`; an absent file is `pin_missing`, unless an ancestor that does exist
already fails its check (a dangling symlink in place of a directory is an ownership failure, not an
absent pin); any other I/O failure is `pin_probe_unavailable`. A failed probe carries no bytes.

`list()` returns the `Listing` of every pin in `orgs` for a reader with no org to ask for: the same directory
checks, then each name of 64 lowercase hex digits and `.pin` read through the same path as `read` (an absent `orgs`
is an empty listing). No command calls it yet.

`root` and `owner_uid` are constructor arguments for tests only (`root` stands for `/`, `owner_uid` for
root, which a test cannot be). The production build constructs `PosixProbe()` with neither; no command
line flag or input reaches either (GP-14, CF-08). The standard library only.
"""
import errno
import os
import re

from . import adminpath
from . import org as org_ids
from .pinfile import MAX_BYTES, Listing, Probe

PIN_DIRECTORY = ("Library", "Application Support", "handsal", "orgs")
_PIN_NAME = re.compile(r"[0-9a-f]{64}\.pin")   # a pin file: the org's hex digits and the suffix, nothing else
_REASON = {"missing": "pin_missing", "not_owned": "pin_owner", "unreadable": "pin_probe_unavailable"}


class _Failed(Exception):
    """A check of the probe failed; `reason` is the probe's reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class PosixProbe:
    def __init__(self, root="/", owner_uid=0):
        self._root = root
        self._owner_uid = owner_uid

    def _check_ancestors(self, path, tolerate_missing):
        """The walk of `adminpath` over the virtual `/` and every directory below it down to the one that holds
        `path`. An ancestor that is absent ends the walk when `tolerate_missing` (the file is absent anyway), else
        it is a failure of the probe; one that cannot be inspected is `pin_probe_unavailable`."""
        try:
            adminpath.walk(self._root, path, self._owner_uid, tolerate_missing)
        except adminpath.NotAdmin as err:
            raise _Failed(_REASON[err.kind]) from None

    def _open(self, path):
        try:
            return adminpath.open_file(path)
        except adminpath.NotAdmin as err:
            if err.kind == "missing":
                self._check_ancestors(path, tolerate_missing=True)
            raise _Failed(_REASON[err.kind]) from None

    def _checked_bytes(self, path):
        """The bytes of the pin at `path` after every ownership check, or `_Failed`."""
        fd = self._open(path)
        try:
            if not adminpath.regular_ok(os.fstat(fd), self._owner_uid, False):
                raise _Failed("pin_owner")
            self._check_ancestors(path, tolerate_missing=False)
            try:
                return os.read(fd, MAX_BYTES + 1)
            except OSError:
                raise _Failed("pin_probe_unavailable") from None
        finally:
            os.close(fd)

    def list(self):
        """The `Listing` of every pin in `orgs`, for a reader with no org to ask for (`local-keys`). The directory and
        its ancestors are judged as a read judges them (`adminpath.walk_directory`), except that an absent one is no
        failure: a machine with no pin has an empty listing. Then each name of 64 lowercase hex digits and `.pin`, in
        sorted order, is read through the one path `read` uses, so a pin that fails a check is a `Probe` with that
        check's reason, and the listing is `ok`. Parsing, and whether the name is the pin's own org, stay with
        `pinfile`: a listed probe has no org."""
        directory = os.path.join(self._root, *PIN_DIRECTORY)
        try:
            adminpath.walk_directory(self._root, directory, self._owner_uid, True)
            names = os.listdir(directory)
        except adminpath.NotAdmin as err:
            return Listing(_REASON[err.kind], ())
        except OSError as err:
            if err.errno == errno.ENOENT:   # the walk ended at an absent directory, or it went between the walk and here
                return Listing("ok", ())
            return Listing("pin_probe_unavailable", ())
        found = []
        for name in sorted(name for name in names if _PIN_NAME.fullmatch(name)):
            try:
                found.append(Probe(self._checked_bytes(os.path.join(directory, name)), name, None, True, "ok"))
            except _Failed as failed:
                found.append(Probe(b"", name, None, False, failed.reason))
        return Listing("ok", tuple(found))

    def read(self, org_id):
        """The `Probe` for the org id `org_id` (a hashstr, checked by the command)."""
        name = org_ids.pin_filename(org_id)
        try:
            raw = self._checked_bytes(os.path.join(self._root, *PIN_DIRECTORY, name))
        except _Failed as failed:
            return Probe(b"", name, org_id, False, failed.reason)
        return Probe(raw, name, org_id, True, "ok")
