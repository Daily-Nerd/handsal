"""The one owner of the administrator-owned walk (GP-10, SG-14).

Anything the checker trusts because root owns it is judged here: the vitni executable, the pin file and the
directories above it, and the signer. A reader asks this module and maps the answer to its own code; it keeps no
`lstat` chain of its own (a test fails when a module other than this one and `store_posix`, whose store is the
user's own, tests the group-and-other write mask on a stat).

  owned          the owner is `uid` and neither group nor others can write
  regular_ok     a regular file that is owned, has one link and, for an executable, the owner execute bit
  ancestors      the directories from `top` down to the one that holds a path
  walk           `lstat` of each of them, top-down: a directory, not a symlink, owned
  walk_directory the same, for a directory that is itself read (a listing)
  open_file      `OPEN_FLAGS`, the one way a file under test is opened
  check_executable   the whole check of an executable: the file, then the walk

A failure is `NotAdmin(kind)`: `missing` (absent), `not_owned` (present and wrong: a symlink, another owner, a
writable file or directory, a second link, not a regular file, not under `top`) or `unreadable` (it could not be
inspected). Top-down, so the first bad ancestor names the kind, as the pin probe's codes depend on. `BIN` is the
SG-14 directory of the helpers, one per platform: the verifier path and the signer path are read from it.
The standard library only.
"""
import errno
import os
import stat

# no symlink as the file, no block on a FIFO (`open` of one that nobody writes to waits for ever), no descriptor left
# to a child
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NOT_WRITABLE = 0o022
_NOT_A_FILE = (errno.ELOOP, errno.ENOTDIR)   # a symlink as the file, a non-directory as an ancestor

BIN = {"darwin": "/Library/Application Support/handsal/bin", "linux": "/opt/handsal/bin"}


class NotAdmin(Exception):
    """The path is not an administrator-owned file or directory; `kind` is `missing`, `not_owned` or `unreadable`."""

    def __init__(self, kind, why):
        super().__init__(why)
        self.kind = kind


def owned(info, uid):
    """Owned by `uid` and writable by neither group nor others."""
    return info.st_uid == uid and info.st_mode & _NOT_WRITABLE == 0


def regular_ok(info, uid, executable):
    """A regular file, owned by `uid`, with one link; with the owner execute bit when `executable`."""
    return (stat.S_ISREG(info.st_mode) and owned(info, uid) and info.st_nlink == 1
            and (not executable or bool(info.st_mode & stat.S_IXUSR)))


def ancestors(top, path):
    """The directories from `top` down to the one that holds `path`, `top` first. A path that is not under `top`
    is `not_owned`: the chain would never meet it."""
    top = top.rstrip("/") or "/"
    here, found = os.path.dirname(path), []
    while True:
        found.append(here)
        if here == top:
            return found[::-1]
        parent = os.path.dirname(here)
        if parent == here:   # reached the root without meeting `top`
            raise NotAdmin("not_owned", "%s is not under %s" % (path, top))
        here = parent


def walk(top, path, uid, tolerate_missing):
    """`lstat` of every directory above `path`, `top` down: each must be a directory (a symlink is not one) owned
    by `uid`. An absent one is `missing`, or ends the walk when `tolerate_missing` (the file is absent anyway); one
    that cannot be inspected is `unreadable`."""
    for directory in ancestors(top, path):
        try:
            info = os.lstat(directory)
        except OSError as err:
            if err.errno != errno.ENOENT:
                raise NotAdmin("unreadable", "%s cannot be inspected: %s" % (directory, err)) from None
            if tolerate_missing:
                return
            raise NotAdmin("missing", "%s is absent" % directory) from None
        if not stat.S_ISDIR(info.st_mode) or not owned(info, uid):
            raise NotAdmin("not_owned", "%s is not an administrator-owned directory" % directory)


def walk_directory(top, directory, uid, tolerate_missing):
    """`walk` over `directory` itself and every directory above it, for a reader that lists a directory rather than
    opening a file in it."""
    return walk(top, os.path.join(directory, ""), uid, tolerate_missing)


def open_file(path):
    """The descriptor of `path` opened with `OPEN_FLAGS`, or `NotAdmin`: `missing` for an absent file, `not_owned` for
    a symlink or a path through a non-directory, `unreadable` for any other failure."""
    try:
        return os.open(path, OPEN_FLAGS)
    except OSError as err:
        if err.errno == errno.ENOENT:
            raise NotAdmin("missing", "%s is absent" % path) from None
        kind = "not_owned" if err.errno in _NOT_A_FILE else "unreadable"
        raise NotAdmin(kind, "%s cannot be opened: %s" % (path, err)) from None


def check_executable(path, uid=0, top="/"):
    """Return None when `path` is an administrator-owned executable, else raise `NotAdmin`.

    The file, opened without following a symlink: a regular file owned by `uid`, not group or other writable, with one
    link and the owner execute bit. Then every ancestor from its directory up to `top` (`walk`). `uid` and `top` are
    root and `/` for a real installation; tests give their own."""
    if type(path) is not str or not os.path.isabs(path):
        raise NotAdmin("not_owned", "the path is not absolute")
    fd = open_file(path)
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not regular_ok(info, uid, True):
        raise NotAdmin("not_owned", "%s is not an administrator-owned executable" % path)
    walk(top, path, uid, False)
