"""signer/apple/scripts/test.sh asks the active developer directory where the test frameworks and the macro plugin live.

The runner's active toolchain is full Xcode while a Command Line Tools install also sits on disk, so paths named after
Command Line Tools say nothing about the toolchain that builds. A fake `swift` records the arguments the script passes.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "signer" / "apple" / "scripts" / "test.sh"
PACKAGE = str(ROOT / "signer" / "apple")
SH = shutil.which("sh")


def run(developer_dir, *arguments):
    with tempfile.TemporaryDirectory() as scratch:
        # The script calls `xcode-select`, `swift` and `dirname`. The PATH holds only these three, so no host tool
        # (Linux has no `xcode-select`) can change the result, and the fake `xcode-select` names the developer directory.
        bin_dir = Path(scratch)
        swift = bin_dir / "swift"
        swift.write_text('#!/bin/sh\nfor a in "$@"; do echo "$a"; done\n', encoding="utf-8")
        swift.chmod(0o755)
        select = bin_dir / "xcode-select"
        select.write_text("#!/bin/sh\necho '%s'\n" % developer_dir, encoding="utf-8")
        select.chmod(0o755)
        (bin_dir / "dirname").symlink_to(shutil.which("dirname"))
        env = {"PATH": str(bin_dir)}
        done = subprocess.run([SH, str(SCRIPT), *arguments], env=env, capture_output=True, text=True)
    return done.returncode, done.stdout.splitlines(), done.stderr


def make(base, *parts):
    path = Path(base).joinpath(*parts)
    path.mkdir(parents=True, exist_ok=True)
    return path


class DeveloperDirectoryLayouts(unittest.TestCase):
    def test_full_xcode_runs_plain_swift_test_with_no_framework_flags(self):
        with tempfile.TemporaryDirectory() as dev:
            make(dev, "Platforms", "MacOSX.platform")
            code, args, _ = run(dev, "--filter", "x")
        self.assertEqual(code, 0)
        self.assertEqual(args, ["test", "--package-path", PACKAGE, "--filter", "x"])

    def test_xcode_wins_even_when_command_line_tools_paths_are_absent(self):
        with tempfile.TemporaryDirectory() as dev:
            make(dev, "Platforms", "MacOSX.platform")
            code, args, err = run(dev)
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn("-rpath", args)
        self.assertNotIn("-plugin-path", args)

    def test_command_line_tools_get_framework_and_library_flags_from_the_developer_dir(self):
        with tempfile.TemporaryDirectory() as dev:
            frameworks = make(dev, "Library", "Developer", "Frameworks")
            make(frameworks, "Testing.framework")
            libs = make(dev, "Library", "Developer", "usr", "lib")
            plugins = make(dev, "usr", "lib", "swift", "host", "plugins", "testing")
            code, args, _ = run(dev)
        self.assertEqual(code, 0)
        self.assertEqual(args.count(str(frameworks)), 3)
        self.assertIn(str(libs), args)
        # SwiftPM only sometimes hands the compiler the Swift Testing macro plugin on Command Line Tools.
        self.assertEqual(args[args.index("-plugin-path") - 1], "-Xswiftc")
        self.assertEqual(args[args.index("-plugin-path") + 1:][:2], ["-Xswiftc", str(plugins)])
        self.assertEqual(args[:3], ["test", "--package-path", PACKAGE])

    def test_command_line_tools_without_the_library_dir_fail_naming_it(self):
        with tempfile.TemporaryDirectory() as dev:
            make(dev, "Library", "Developer", "Frameworks", "Testing.framework")
            make(dev, "usr", "lib", "swift", "host", "plugins", "testing")
            code, args, err = run(dev)
            expected = os.path.join(dev, "Library", "Developer", "usr", "lib")
        self.assertEqual((code, args), (1, []))
        self.assertIn(expected + " is missing", err)

    def test_command_line_tools_without_the_macro_plugin_dir_fail_naming_it(self):
        with tempfile.TemporaryDirectory() as dev:
            make(dev, "Library", "Developer", "Frameworks", "Testing.framework")
            make(dev, "Library", "Developer", "usr", "lib")
            code, args, err = run(dev)
            expected = os.path.join(dev, "usr", "lib", "swift", "host", "plugins", "testing")
        self.assertEqual((code, args), (1, []))
        self.assertIn(expected + " is missing", err)

    def test_a_developer_dir_with_no_test_frameworks_fails_naming_it(self):
        with tempfile.TemporaryDirectory() as dev:
            code, args, err = run(dev)
            expected = os.path.join(dev, "Library", "Developer", "Frameworks", "Testing.framework")
        self.assertEqual((code, args), (1, []))
        self.assertIn(expected + " is missing", err)


if __name__ == "__main__":
    unittest.main()
