"""The one owner of the administrator-owned walk (GP-10, SG-14): `adminpath`.

Every test builds a small tree under a temporary directory that stands for `/` and owns it by the current user, which
stands for root, as `test_probe_posix` and `test_verifier` do. Three readers rest on this module: the verifier (the
executable of vitni), the pin probe (the pin file and its directories) and, later, the signer port.
"""
import errno
import inspect
import os
import subprocess
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

from handsal_check import adminpath, signer_port, verifier

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "checker" / "python" / "src"
ME = os.getuid()


class Tree(unittest.TestCase):
    """A temporary `top` (0755) with `top/bin` (0755) holding an executable `tool` (0755)."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.top = os.path.realpath(holder.name)
        os.chmod(self.top, 0o755)
        self.dir = os.path.join(self.top, "bin")
        os.mkdir(self.dir)
        os.chmod(self.dir, 0o755)
        self.file = os.path.join(self.dir, "tool")
        with open(self.file, "w", encoding="ascii") as handle:
            handle.write("#!/bin/sh\n")
        os.chmod(self.file, 0o755)

    def kind(self, call, *args, **kw):
        with self.assertRaises(adminpath.NotAdmin) as caught:
            call(*args, **kw)
        return caught.exception.kind


class Owned(Tree):
    def test_the_owner_with_no_group_or_other_write_is_owned(self):
        for mode in (0o755, 0o700, 0o644, 0o600):
            os.chmod(self.dir, mode)
            self.assertTrue(adminpath.owned(os.lstat(self.dir), ME), oct(mode))

    def test_another_owner_is_not_owned(self):
        self.assertFalse(adminpath.owned(os.lstat(self.dir), ME + 1))

    def test_group_or_other_write_is_not_owned(self):
        for mode in (0o775, 0o757, 0o777, 0o722):
            os.chmod(self.dir, mode)
            self.assertFalse(adminpath.owned(os.lstat(self.dir), ME), oct(mode))


class RegularOk(Tree):
    def ok(self, executable):
        return adminpath.regular_ok(os.lstat(self.file), ME, executable)

    def test_a_regular_owned_file_with_one_link_is_ok(self):
        self.assertTrue(self.ok(False))
        self.assertTrue(self.ok(True))

    def test_the_owner_execute_bit_is_asked_only_of_an_executable(self):
        os.chmod(self.file, 0o644)
        self.assertTrue(self.ok(False))
        self.assertFalse(self.ok(True))

    def test_a_writable_or_foreign_file_is_not_ok(self):
        os.chmod(self.file, 0o775)
        self.assertFalse(self.ok(False))
        os.chmod(self.file, 0o755)
        self.assertFalse(adminpath.regular_ok(os.lstat(self.file), ME + 1, False))

    def test_a_second_link_is_not_ok(self):
        os.link(self.file, os.path.join(self.dir, "twin"))
        self.assertFalse(self.ok(False))

    def test_a_directory_and_a_fifo_are_not_regular(self):
        fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(fifo, 0o755)
        self.assertFalse(adminpath.regular_ok(os.lstat(self.dir), ME, False))
        self.assertFalse(adminpath.regular_ok(os.lstat(fifo), ME, False))


class Ancestors(Tree):
    def test_the_directories_from_top_down_to_the_one_that_holds_the_path(self):
        self.assertEqual(adminpath.ancestors(self.top, self.file), [self.top, self.dir])

    def test_a_path_directly_under_top_has_top_alone(self):
        self.assertEqual(adminpath.ancestors(self.top, os.path.join(self.top, "x")), [self.top])

    def test_a_trailing_slash_on_top_is_the_same_top(self):
        self.assertEqual(adminpath.ancestors(self.top + "/", self.file), [self.top, self.dir])

    def test_the_root_is_a_top(self):
        self.assertEqual(adminpath.ancestors("/", "/a/b/c")[:3], ["/", "/a", "/a/b"])

    def test_a_path_outside_top_is_not_owned(self):
        self.assertEqual(self.kind(adminpath.ancestors, self.dir, os.path.join(self.top, "x")), "not_owned")
        self.assertEqual(self.kind(adminpath.ancestors, self.dir, os.path.join(self.top, "other", "x")), "not_owned")


class Walk(Tree):
    def walk(self, tolerate_missing=False, path=None, uid=ME):
        return adminpath.walk(self.top, path or self.file, uid, tolerate_missing)

    def test_a_well_owned_chain_passes(self):
        self.assertIsNone(self.walk())

    def test_another_owner_anywhere_on_the_chain_is_not_owned(self):
        self.assertEqual(self.kind(self.walk, uid=ME + 1), "not_owned")

    def test_a_group_or_other_writable_ancestor_is_not_owned_at_every_level(self):
        for directory in (self.top, self.dir):
            os.chmod(directory, 0o775)
            self.assertEqual(self.kind(self.walk), "not_owned", directory)
            os.chmod(directory, 0o755)

    def test_a_symlink_ancestor_is_not_owned(self):
        moved = os.path.join(self.top, "moved")
        os.rename(self.dir, moved)
        os.symlink(moved, self.dir)
        self.assertEqual(self.kind(self.walk), "not_owned")

    def test_a_file_in_place_of_a_directory_is_not_owned(self):
        os.unlink(self.file)
        os.rmdir(self.dir)
        with open(self.dir, "wb"):
            pass
        os.chmod(self.dir, 0o644)
        self.assertEqual(self.kind(self.walk), "not_owned")

    def test_a_dangling_symlink_in_place_of_a_directory_is_not_owned_not_missing(self):
        os.unlink(self.file)
        os.rmdir(self.dir)
        os.symlink(os.path.join(self.top, "nowhere"), self.dir)
        self.assertEqual(self.kind(self.walk, tolerate_missing=True), "not_owned")

    def test_an_absent_directory_is_missing_unless_missing_is_tolerated(self):
        os.unlink(self.file)
        os.rmdir(self.dir)
        self.assertEqual(self.kind(self.walk), "missing")
        self.assertIsNone(self.walk(tolerate_missing=True))

    def test_the_walk_goes_top_down_so_the_first_bad_ancestor_names_the_kind(self):
        os.chmod(self.top, 0o775)   # not owned, above a directory that is absent
        os.unlink(self.file)
        os.rmdir(self.dir)
        self.assertEqual(self.kind(self.walk), "not_owned")

    def test_an_ancestor_that_cannot_be_inspected_is_unreadable(self):
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertEqual(self.kind(self.walk), "unreadable")
            self.assertEqual(self.kind(self.walk, tolerate_missing=True), "unreadable")

    def test_an_ancestor_that_cannot_be_searched_is_unreadable(self):
        if ME == 0:
            self.skipTest("running as root")
        self.addCleanup(os.chmod, self.dir, 0o755)
        os.chmod(self.dir, 0o000)
        self.assertEqual(self.kind(self.walk, path=os.path.join(self.dir, "sub", "tool")), "unreadable")


class WalkDirectory(Tree):
    """`walk_directory` is `walk` over a directory itself and every directory above it: a listing reads the directory,
    so the directory is judged too."""

    def test_a_directory_is_judged_where_a_walk_over_a_path_in_it_is_not_judged_by_it_alone(self):
        os.chmod(self.dir, 0o775)
        self.assertIsNone(adminpath.walk(self.top, self.dir, ME, False))
        self.assertEqual(self.kind(adminpath.walk_directory, self.top, self.dir, ME, False), "not_owned")

    def test_the_directory_and_each_ancestor_must_be_owned_directories(self):
        self.assertIsNone(adminpath.walk_directory(self.top, self.dir, ME, False))
        moved = self.dir + "-moved"
        os.rename(self.dir, moved)
        os.symlink(moved, self.dir)
        self.assertEqual(self.kind(adminpath.walk_directory, self.top, self.dir, ME, False), "not_owned")

    def test_an_absent_directory_is_missing_or_ends_the_walk_where_missing_is_tolerated(self):
        os.unlink(self.file)
        os.rmdir(self.dir)
        self.assertEqual(self.kind(adminpath.walk_directory, self.top, self.dir, ME, False), "missing")
        self.assertIsNone(adminpath.walk_directory(self.top, self.dir, ME, True))

    def test_a_directory_outside_top_is_not_owned(self):
        self.assertEqual(self.kind(adminpath.walk_directory, self.dir, self.top, ME, False), "not_owned")


class CheckExecutable(Tree):
    def check(self, path=None, **kw):
        return adminpath.check_executable(path or self.file, **{"uid": ME, "top": self.top, **kw})

    def test_a_well_formed_chain_passes(self):
        self.assertIsNone(self.check())

    def test_the_kinds_of_each_failure(self):
        cases = []
        os.symlink(self.file, os.path.join(self.dir, "link"))
        cases.append(("not_owned", os.path.join(self.dir, "link"), {}))
        cases.append(("missing", os.path.join(self.dir, "absent"), {}))
        cases.append(("not_owned", self.file, {"uid": ME + 1}))
        cases.append(("not_owned", self.dir, {}))               # a directory
        cases.append(("not_owned", "relative/tool", {}))        # not absolute
        for kind, path, kw in cases:
            with self.subTest(path=path):
                self.assertEqual(self.kind(self.check, path, **kw), kind)

    def test_a_group_or_other_writable_file_is_not_owned(self):
        for mode in (0o775, 0o757):
            os.chmod(self.file, mode)
            self.assertEqual(self.kind(self.check), "not_owned")

    def test_a_non_executable_file_is_not_owned(self):
        os.chmod(self.file, 0o644)
        self.assertEqual(self.kind(self.check), "not_owned")

    def test_a_second_link_is_not_owned(self):
        os.link(self.file, os.path.join(self.dir, "twin"))
        self.assertEqual(self.kind(self.check), "not_owned")

    def test_a_symlink_or_writable_ancestor_is_not_owned(self):
        os.chmod(self.dir, 0o775)
        self.assertEqual(self.kind(self.check), "not_owned")

    def test_a_file_outside_top_is_not_owned(self):
        self.assertEqual(self.kind(self.check, top=self.dir + "/nowhere"), "not_owned")

    def test_a_file_that_cannot_be_opened_for_another_reason_is_unreadable(self):
        if ME == 0:
            self.skipTest("running as root")
        os.chmod(self.file, 0o000)
        self.assertEqual(self.kind(self.check), "unreadable")

    def test_the_defaults_are_root_and_the_filesystem_root(self):
        if ME == 0:
            self.skipTest("running as root")
        self.assertEqual(self.kind(adminpath.check_executable, self.file), "not_owned")

    def test_a_fifo_at_the_path_is_refused_and_does_not_block(self):
        """`open` of a FIFO that no one writes to blocks for ever unless it is opened `O_NONBLOCK`: the one answer
        the old verifier walk got wrong. The child is the only thing that can hang, so it carries the time limit."""
        os.unlink(self.file)
        os.mkfifo(self.file, 0o755)
        code = ("import sys\nfrom handsal_check import adminpath, signer_port, verifier\n"
                "args = (sys.argv[1],)\n"
                "try:\n    adminpath.check_executable(*args, uid=int(sys.argv[2]), top=sys.argv[3])\n"
                "except adminpath.NotAdmin as err:\n    print('adminpath', err.kind)\n"
                "try:\n    verifier.check_admin_owned(*args, uid=int(sys.argv[2]), top=sys.argv[3])\n"
                "except verifier.VerifierUnavailable:\n    print('verifier unavailable')\n")
        done = subprocess.run([sys.executable, "-I", "-c", code, self.file, str(ME), self.top],
                              capture_output=True, timeout=20, check=False)
        self.assertEqual(done.stdout.decode().split("\n")[:2], ["adminpath not_owned", "verifier unavailable"], done.stderr)


class Flags(unittest.TestCase):
    def test_one_open_flags_constant_for_every_reader(self):
        self.assertEqual(adminpath.OPEN_FLAGS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


class Bin(unittest.TestCase):
    """The SG-14 directories are written once, here, and the spec names the same files."""

    @staticmethod
    def section(text, heading, stop):
        start = text.index(heading)
        return text[start:text.index(stop, start + len(heading))]

    def test_the_table_is_the_two_directories_of_sg_14(self):
        self.assertEqual(adminpath.BIN, {"darwin": "/Library/Application Support/handsal/bin", "linux": "/opt/handsal/bin"})

    def test_sg_14_names_the_vitni_and_signer_paths_the_table_makes(self):
        text = (ROOT / "spec" / "profile-part3.md").read_text(encoding="utf-8")
        sg14 = self.section(text, "### SG-14 ", "\n### ")
        for path in (adminpath.BIN["darwin"] + "/vitni-verify", adminpath.BIN["darwin"] + "/handsal-sign",
                     adminpath.BIN["linux"] + "/vitni-verify"):
            self.assertIn("`%s`" % path, sg14)

    def test_cf_05_names_the_vitni_paths_the_table_makes(self):
        text = (ROOT / "spec" / "profile-interfaces.md").read_text(encoding="utf-8")
        cf05 = self.section(text, "### CF-05 ", "\n### ")
        for path in (adminpath.BIN["darwin"] + "/vitni-verify", adminpath.BIN["linux"] + "/vitni-verify"):
            self.assertIn("`%s`" % path, cf05)

    def test_the_verifier_paths_are_derived_from_the_table(self):
        self.assertEqual(verifier.INSTALLED, {name: [directory + "/vitni-verify"] for name, directory in adminpath.BIN.items()})


def offenders(sources):
    """The modules of `sources` (`{name: text}`) that walk a path for ownership themselves: an `os.lstat` or
    `os.fstat` call and the group-and-other write mask `0o022` in one module, other than the two that own such a
    check (`adminpath`: administrator-owned; `store_posix`: user-owned, 0700, CF-09)."""
    return sorted(name for name, text in sources.items()
                  if name not in ("adminpath.py", "store_posix.py")
                  and ("os.lstat(" in text or "os.fstat(" in text) and "0o022" in text)


class OneWalk(unittest.TestCase):
    def test_no_package_module_but_the_two_owners_checks_group_or_other_write_on_a_stat(self):
        sources = {path.name: path.read_text(encoding="utf-8") for path in (SRC / "handsal_check").glob("*.py")}
        self.assertEqual(offenders(sources), [])

    def test_a_fourth_copy_is_found(self):
        planted = "import os\ninfo = os.lstat(p)\nbad = info.st_mode & 0o022\n"
        self.assertEqual(offenders({"copy.py": planted, "adminpath.py": planted, "store_posix.py": planted}), ["copy.py"])
        self.assertEqual(offenders({"copy.py": "info = os.fstat(fd)\nx = 0o022\n"}), ["copy.py"])

    def test_a_module_that_only_stats_or_only_names_the_mask_is_not_found(self):
        self.assertEqual(offenders({"a.py": "os.lstat(p)\n", "b.py": "MASK = 0o022\n"}), [])

    def test_the_probe_and_the_verifier_call_the_owner(self):
        for name in ("probe_posix.py", "verifier.py"):
            self.assertIn("adminpath.", (SRC / "handsal_check" / name).read_text(encoding="utf-8"), name)

    def test_one_check_serves_the_verifier_and_the_signer(self):
        self.assertIs(inspect.signature(signer_port.SignerCli).parameters["owner_check"].default,
                      adminpath.check_executable)
        self.assertIs(inspect.signature(verifier.VitniCli).parameters["owner_check"].default,
                      verifier.check_admin_owned)
        self.assertIn("adminpath.check_executable(", inspect.getsource(verifier.check_admin_owned))
        with tempfile.TemporaryDirectory() as holder:
            top = os.path.realpath(holder)
            os.chmod(top, 0o755)
            os.mkdir(os.path.join(top, "bin"), 0o755)
            path = os.path.join(top, "bin", "tool")
            with open(path, "w", encoding="ascii") as handle:
                handle.write("#!/bin/sh\n")
            for label, damage in (("a group-writable file", lambda: os.chmod(path, 0o775)),
                                  ("a file that does not execute", lambda: os.chmod(path, 0o644)),
                                  ("a writable ancestor", lambda: os.chmod(os.path.dirname(path), 0o777)),
                                  ("a second link", lambda: os.link(path, path + "2"))):
                os.chmod(path, 0o755)
                os.chmod(os.path.dirname(path), 0o755)
                if os.path.exists(path + "2"):
                    os.unlink(path + "2")
                damage()
                refused = []
                for owner in (partial(verifier.check_admin_owned, uid=ME, top=top),
                              partial(adminpath.check_executable, uid=ME, top=top)):
                    try:
                        owner(path)
                        refused.append(False)
                    except (verifier.VerifierUnavailable, adminpath.NotAdmin):
                        refused.append(True)
                self.assertEqual(refused, [True, True], label)
                signer = signer_port.SignerCli(path, owner_check=partial(adminpath.check_executable, uid=ME, top=top))
                with self.assertRaises(signer_port.SignerUnavailable, msg=label):
                    signer.pubkey()


if __name__ == "__main__":
    unittest.main()
