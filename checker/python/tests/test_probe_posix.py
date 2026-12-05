"""T3.53 the macOS pin probe (GP-10, GP-14): one impure function that returns the probe object as data.

Every test builds a small tree under a temporary directory that stands for `/` (the constructor's test
only `root`) and owns it by the current user (the constructor's `owner_uid`, the stand-in for root:wheel).
The default owner is uid 0, so the production constructor takes no argument at all.
"""
import base64
import errno
import os
import stat
import tempfile
import unittest
from unittest import mock

from handsal_check import encoding, org, pinfile, probe_posix

ORG = encoding.hashstr(b"an org")
OTHER_ORG = encoding.hashstr(b"another org")
LINE = pinfile.line(encoding.hashstr(b"genesis"), ORG, encoding.hashstr(b"spec"))
DIRS = ("Library", "Application Support", "handsal", "orgs")
ME = os.getuid()


class Tree(unittest.TestCase):
    """A temporary `/` with the pin directories, 0755, and a pin file for ORG, 0644."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = os.path.realpath(holder.name)
        os.chmod(self.root, 0o755)
        self.dirs = [self.root]
        for name in DIRS:
            self.dirs.append(os.path.join(self.dirs[-1], name))
            os.mkdir(self.dirs[-1])
            os.chmod(self.dirs[-1], 0o755)
        self.pin_dir = self.dirs[-1]
        self.path = os.path.join(self.pin_dir, org.pin_filename(ORG))
        self.write(LINE)

    def write(self, data, mode=0o644):
        if os.path.exists(self.path):
            os.chmod(self.path, 0o600)
        with open(self.path, "wb") as handle:
            handle.write(data)
        os.chmod(self.path, mode)

    def probe(self, org_id=ORG, owner_uid=ME):
        return probe_posix.PosixProbe(root=self.root, owner_uid=owner_uid).read(org_id)

    def assertFails(self, reason, **kw):
        got = self.probe(**kw)
        self.assertEqual((got.owner_ok, got.reason), (False, reason))
        self.assertEqual(got.raw, b"")   # nothing unproven is handed on
        return got


class Passing(Tree):
    def test_a_well_owned_pin_is_returned_as_data(self):
        got = self.probe()
        self.assertIsInstance(got, pinfile.Probe)
        self.assertEqual((got.raw, got.filename, got.org, got.owner_ok, got.reason),
                         (LINE, org.pin_filename(ORG), ORG, True, "ok"))

    def test_the_result_is_the_wire_object_of_gp_14(self):
        got = self.probe()
        wire = {"bytes_b64": base64.b64encode(got.raw).decode(), "filename": got.filename, "org": got.org,
                "owner_ok": got.owner_ok, "reason": got.reason}
        self.assertEqual(pinfile.Probe.from_json(wire), got)

    def test_the_org_asked_for_is_echoed_with_the_file_name_it_opened(self):
        got = self.assertFails("pin_missing", org_id=OTHER_ORG)
        self.assertEqual((got.org, got.filename), (OTHER_ORG, org.pin_filename(OTHER_ORG)))

    def test_the_default_owner_is_root(self):
        if ME == 0:
            self.skipTest("running as root")
        got = probe_posix.PosixProbe(root=self.root).read(ORG)
        self.assertEqual((got.owner_ok, got.reason), (False, "pin_owner"))

    def test_only_the_first_513_bytes_are_read(self):
        self.write(b"x" * 100000)
        self.assertEqual(len(self.probe().raw), pinfile.MAX_BYTES + 1)


class Missing(Tree):
    def test_an_absent_file_is_pin_missing(self):
        os.unlink(self.path)
        self.assertFails("pin_missing")

    def test_an_absent_directory_is_pin_missing(self):
        os.unlink(self.path)
        os.rmdir(self.pin_dir)
        self.assertFails("pin_missing")


class Owner(Tree):
    def test_a_file_of_another_owner_is_pin_owner(self):
        self.assertFails("pin_owner", owner_uid=ME + 1)

    def test_a_group_or_world_writable_file_is_pin_owner(self):
        for mode in (0o664, 0o646, 0o666):
            self.write(LINE, mode)
            self.assertFails("pin_owner")

    def test_a_group_or_world_writable_ancestor_is_pin_owner(self):
        for index in range(len(self.dirs)):   # the virtual `/` itself and every directory below it
            for mode in (0o775, 0o757):
                os.chmod(self.dirs[index], mode)
                self.assertFails("pin_owner")
                os.chmod(self.dirs[index], 0o755)
        self.assertTrue(self.probe().owner_ok)

    def test_a_file_with_two_links_is_pin_owner(self):
        os.link(self.path, os.path.join(self.root, "second-name"))
        self.assertFails("pin_owner")

    def test_a_file_that_is_a_symlink_is_pin_owner(self):
        real = os.path.join(self.root, "real.pin")
        os.rename(self.path, real)
        os.symlink(real, self.path)
        self.assertFails("pin_owner")

    def test_an_ancestor_that_is_a_symlink_is_pin_owner(self):
        moved = os.path.join(self.root, "moved-orgs")
        os.rename(self.pin_dir, moved)
        os.symlink(moved, self.pin_dir)
        self.assertFails("pin_owner")

    def test_a_dangling_ancestor_symlink_is_pin_owner_not_pin_missing(self):
        os.unlink(self.path)
        os.rmdir(self.pin_dir)
        os.symlink(os.path.join(self.root, "nowhere"), self.pin_dir)
        self.assertFails("pin_owner")

    def test_a_directory_in_place_of_the_file_is_pin_owner(self):
        os.unlink(self.path)
        os.mkdir(self.path)
        os.chmod(self.path, 0o755)
        self.assertFails("pin_owner")

    def test_a_fifo_in_place_of_the_file_is_pin_owner_and_does_not_block(self):
        os.unlink(self.path)
        os.mkfifo(self.path, 0o644)
        self.assertFails("pin_owner")

    def test_a_file_in_place_of_a_directory_is_pin_owner(self):
        os.unlink(self.path)
        os.rmdir(self.pin_dir)
        with open(self.pin_dir, "wb") as handle:
            handle.write(b"")
        os.chmod(self.pin_dir, 0o644)
        self.assertFails("pin_owner")


class Unreadable(Tree):
    def test_an_ancestor_that_cannot_be_searched_is_pin_probe_unavailable(self):
        if ME == 0:
            self.skipTest("running as root")
        self.addCleanup(os.chmod, self.pin_dir, 0o755)
        os.chmod(self.pin_dir, 0o000)
        self.assertFails("pin_probe_unavailable")

    def test_an_ancestor_that_cannot_be_inspected_after_the_open_is_pin_probe_unavailable_not_a_crash(self):
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertFails("pin_probe_unavailable")

    def test_an_ancestor_that_vanishes_after_the_open_is_pin_missing(self):
        with mock.patch.object(os, "lstat", side_effect=OSError(errno.ENOENT, "gone")):
            self.assertFails("pin_missing")

    def test_a_file_that_cannot_be_read_is_pin_probe_unavailable(self):
        if ME == 0:
            self.skipTest("running as root")
        self.write(LINE, 0o000)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0)
        self.assertFails("pin_probe_unavailable")


class Listing(Tree):
    """`list()`: every pin of `orgs` as data (GP-10, GP-14), for a command that has no org to ask for. Each pin is read
    by the one path `read` uses, so it is judged by the same checks; the directory and its ancestors are judged first,
    as a read judges them."""

    def listed(self, **kw):
        return probe_posix.PosixProbe(root=self.root, owner_uid=kw.pop("owner_uid", ME)).list()

    def add_pin(self, org_id, data=LINE, mode=0o644):
        path = os.path.join(self.pin_dir, org.pin_filename(org_id))
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, mode)
        return path

    def test_a_listing_is_a_reason_and_the_probes_in_file_name_order(self):
        self.assertEqual(pinfile.Listing._fields, ("reason", "probes"))
        got = self.listed()
        self.assertEqual(got, pinfile.Listing("ok", (pinfile.Probe(LINE, org.pin_filename(ORG), None, True, "ok"),)))

    def test_every_pin_is_listed_sorted_by_name_whatever_the_order_they_were_made_in(self):
        orgs = [encoding.hashstr(b"org %d" % n) for n in range(5)] + [ORG]
        for org_id in reversed(orgs):
            self.add_pin(org_id)
        names = [probe.filename for probe in self.listed().probes]
        self.assertEqual(names, sorted(org.pin_filename(org_id) for org_id in orgs))
        self.assertEqual(len(names), len(orgs))

    def test_a_listed_pin_has_no_org_because_the_file_name_is_all_the_probe_knows(self):
        self.assertEqual({probe.org for probe in self.listed().probes}, {None})

    def test_only_a_name_of_64_lowercase_hex_digits_and_pin_is_listed(self):
        good = org.pin_filename(ORG)
        stem = good[:-len(".pin")]
        for name in (stem + ".lock", stem, stem.upper() + ".pin", stem[:-1] + ".pin", stem + "0.pin", "x" + good,
                     good + "~", good + ".tmp", ".DS_Store", "lock", "g" * 64 + ".pin", good[:-4] + ".PIN"):
            with open(os.path.join(self.pin_dir, name), "wb") as handle:
                handle.write(LINE)
            os.chmod(os.path.join(self.pin_dir, name), 0o644)
        self.assertEqual([probe.filename for probe in self.listed().probes], [good])

    def test_a_pin_is_read_through_the_checks_of_a_read_and_a_bad_one_is_a_probe_with_its_reason(self):
        two = encoding.hashstr(b"two links")
        three = encoding.hashstr(b"writable")
        four = encoding.hashstr(b"a symlink")
        five = encoding.hashstr(b"a directory")
        path = self.add_pin(two)
        os.link(path, os.path.join(self.root, "second-name"))
        self.add_pin(three, mode=0o666)
        real = os.path.join(self.root, "real.pin")
        with open(real, "wb") as handle:
            handle.write(LINE)
        os.chmod(real, 0o644)
        os.symlink(real, os.path.join(self.pin_dir, org.pin_filename(four)))
        os.mkdir(os.path.join(self.pin_dir, org.pin_filename(five)), 0o755)
        got = {probe.filename: probe for probe in self.listed().probes}
        for org_id in (two, three, four, five):
            self.assertEqual(got[org.pin_filename(org_id)],
                             pinfile.Probe(b"", org.pin_filename(org_id), None, False, "pin_owner"), org_id)
        self.assertEqual(got[org.pin_filename(ORG)].owner_ok, True)
        self.assertEqual(self.listed().reason, "ok")   # one bad pin is that pin's reason, not the listing's

    def test_a_pin_that_cannot_be_read_is_that_probes_pin_probe_unavailable(self):
        if ME == 0:
            self.skipTest("running as root")
        other = encoding.hashstr(b"unreadable")
        self.add_pin(other, mode=0o000)
        got = {probe.filename: probe for probe in self.listed().probes}
        self.assertEqual(got[org.pin_filename(other)],
                         pinfile.Probe(b"", org.pin_filename(other), None, False, "pin_probe_unavailable"))
        self.assertTrue(got[org.pin_filename(ORG)].owner_ok)

    def test_a_pin_in_a_file_named_for_another_org_is_listed_as_it_is_and_left_to_pinfile(self):
        other = encoding.hashstr(b"another org")
        self.add_pin(other, pinfile.line(encoding.hashstr(b"genesis"), ORG, encoding.hashstr(b"spec")))
        got = {probe.filename: probe for probe in self.listed().probes}
        self.assertEqual(got[org.pin_filename(other)].raw, pinfile.line(encoding.hashstr(b"genesis"), ORG, encoding.hashstr(b"spec")))
        self.assertTrue(got[org.pin_filename(other)].owner_ok)

    def test_a_missing_orgs_directory_is_an_empty_listing_not_a_failure(self):
        os.unlink(self.path)
        os.rmdir(self.pin_dir)
        self.assertEqual(self.listed(), pinfile.Listing("ok", ()))

    def test_a_missing_ancestor_is_an_empty_listing_too(self):
        os.unlink(self.path)
        os.rmdir(self.pin_dir)
        os.rmdir(self.dirs[-2])
        os.rmdir(self.dirs[-3])
        self.assertEqual(self.listed(), pinfile.Listing("ok", ()))

    def test_an_orgs_directory_with_no_pin_is_an_empty_listing(self):
        os.unlink(self.path)
        self.assertEqual(self.listed(), pinfile.Listing("ok", ()))

    def test_the_list_checks_orgs_and_its_ancestors_as_a_read_does(self):   # GP-10
        def broken(mutate):
            self.setUp()
            mutate()
            read = self.probe()
            got = self.listed()
            self.assertEqual((got.reason, got.probes), (read.reason, ()))
            return read.reason

        def group_writable(index):
            return lambda: os.chmod(self.dirs[index], 0o775)

        def symlinked(index):
            def mutate():
                moved = self.dirs[index] + "-moved"
                os.rename(self.dirs[index], moved)
                os.symlink(moved, self.dirs[index])
            return mutate

        for index in range(len(self.dirs)):   # the virtual `/` and every directory below it, `orgs` last
            with self.subTest(writable=index):
                self.assertEqual(broken(group_writable(index)), "pin_owner")
        for index in range(1, len(self.dirs)):
            with self.subTest(symlink=index):
                self.assertEqual(broken(symlinked(index)), "pin_owner")
        with self.subTest("another owner"):
            self.setUp()
            self.assertEqual((self.listed(owner_uid=ME + 1).reason, self.probe(owner_uid=ME + 1).reason), ("pin_owner",) * 2)
        with self.subTest("a file in place of orgs"):
            def mutate():
                os.unlink(self.path)
                os.rmdir(self.pin_dir)
                with open(self.pin_dir, "wb"):
                    pass
                os.chmod(self.pin_dir, 0o644)
            self.assertEqual(broken(mutate), "pin_owner")

    def test_an_ancestor_that_cannot_be_inspected_is_pin_probe_unavailable_as_for_a_read(self):
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertEqual(self.listed(), pinfile.Listing("pin_probe_unavailable", ()))
            self.assertEqual(self.probe().reason, "pin_probe_unavailable")

    def test_an_orgs_directory_that_cannot_be_read_is_pin_probe_unavailable(self):
        if ME == 0:
            self.skipTest("running as root")
        self.addCleanup(os.chmod, self.pin_dir, 0o755)
        os.chmod(self.pin_dir, 0o000)
        self.assertEqual(self.listed(), pinfile.Listing("pin_probe_unavailable", ()))

    def test_a_directory_that_vanishes_between_the_check_and_the_listing_is_an_empty_listing(self):
        with mock.patch.object(os, "listdir", side_effect=OSError(errno.ENOENT, "gone")):
            self.assertEqual(self.listed(), pinfile.Listing("ok", ()))

    def test_a_listing_writes_nothing(self):
        before = sorted(os.listdir(self.pin_dir))
        self.listed()
        self.assertEqual(sorted(os.listdir(self.pin_dir)), before)


if __name__ == "__main__":
    unittest.main()
