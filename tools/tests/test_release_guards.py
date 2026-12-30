"""Release guards for the profile set (GP-22, CF-09, SG-17).

A founding release must not ship without three things that nothing else would notice missing: the tests that
prove the foreign-successor rule, the catalog prefix test in the tag job, and the Rust obligation that `sign`
resolves profiles (SG-17). Each guard is a function over text, so it is seen red against a planted drift in a
throwaway copy (a test renamed, a step dropped, a `sign` without the obligation) and then run over the
real files.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

SPEC = "spec/profile-interfaces.md"
SYNC_TESTS = "checker/python/tests/test_sync.py"
SET_TESTS = "checker/python/tests/test_profile_set.py"
WORKFLOW = ".github/workflows/linux-server.yml"
SIGNER_SPEC = "spec/profile-part3.md"
RUST_SIGN = "signer/windows/core/sign.rs"
RUST_PROFILES = "signer/windows/core/profiles.rs"
RUST_SIGN_TESTS = "signer/windows/tests/sign.rs"
PREFIX_TESTS = ("test_a_release_keeps_every_edition_the_previous_tag_listed",
                "test_this_release_extends_the_catalog_of_the_previous_tag")
FOREIGN_SCENARIOS = range(29, 36)   # CF-09 S29 to S35, the foreign-successor rule


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def foreign_successor_tests(spec):
    """The `test_sync.py` names that CF-09 S29 to S35 cite, from the spec text itself (no second list)."""
    names = []
    for number in FOREIGN_SCENARIOS:
        line = re.search(r"^- S%d:.*$" % number, spec, re.M)
        names += re.findall(r"checker/python/tests/test_sync\.py::(\w+)", line.group(0)) if line else []
    return names


def missing_definitions(names, source):
    """The names that `source` does not define as a test function."""
    return [n for n in names if not re.search(r"^\s*def %s\(" % re.escape(n), source, re.M)]


def tag_job_problems(workflow, set_tests):
    """What the tag job lacks: the `--tags` run, each catalog prefix test by name, and the test it names."""
    problems = []
    if not re.search(r"conformance/run\.py .*--tags\b", workflow):
        problems.append("no step runs conformance/run.py --tags")
    for name in PREFIX_TESTS:
        if not re.search(r"^\s*-k %s\s*$" % name, workflow, re.M):
            problems.append("the job does not run %s" % name)
    problems += ["%s is not defined" % n for n in missing_definitions(PREFIX_TESTS, set_tests)]
    return problems


def sg17_tests(spec):
    """The sign tests SG-17 cites, under the snake_case name a Rust twin carries (no second list)."""
    section = re.search(r"^### SG-17 .*?(?=^##|\Z)", spec, re.M | re.S)
    cited = re.findall(r"SignTests\.swift::(\w+)", section.group(0)) if section else []
    return [re.sub(r"(?=[A-Z])", "_", name).lower() for name in cited]


def rust_sign_problems(spec, sign, profiles, tests):
    """The Rust obligation: `sign` answers `profile_not_current` from `is_current_production`, which resolves the hash
    through `Profiles::resolve`, and every SG-17 scenario that has a sign test has its twin here."""
    problems = []
    if not re.search(r"is_current_production\(\w+\)", sign) or "profile_not_current" not in sign:
        problems.append("the Rust sign does not refuse an original that is not of the current production profile")
    body = re.search(r"fn is_current_production\(.*?\n    \}", profiles, re.S)
    if not body or "self.resolve(" not in body.group(0):
        problems.append("is_current_production does not resolve the hash through Profiles::resolve")
    cited = sg17_tests(spec)
    if not cited:
        problems.append("SG-17 cites no sign test")
    problems += ["no Rust twin of %s" % n for n in cited if not re.search(r"#\[test\]\nfn %s\(" % n, tests)]
    return problems


class ForeignSuccessorTests(unittest.TestCase):
    def test_the_seven_cf09_names_exist_in_test_sync(self):
        names = foreign_successor_tests(read(SPEC))
        self.assertEqual(len(names), 7, names)
        self.assertEqual(missing_definitions(names, read(SYNC_TESTS)), [])

    def test_a_renamed_or_deleted_test_is_seen(self):
        names = foreign_successor_tests(read(SPEC))
        source = read(SYNC_TESTS)
        renamed = source.replace("def %s(" % names[0], "def %s_renamed(" % names[0])
        self.assertEqual(missing_definitions(names, renamed), [names[0]])
        self.assertEqual(missing_definitions(names, source.replace("def %s(" % names[3], "def x(")), [names[3]])
        self.assertEqual(missing_definitions(names, "# " + " ".join(names)), names, "a comment is no definition")

    def test_a_spec_that_cites_fewer_than_seven_is_seen(self):
        spec = read(SPEC)
        thin = re.sub(r"(^- S31:.*?)T: .*$", r"\1T: none", spec, flags=re.M)
        self.assertNotEqual(len(foreign_successor_tests(thin)), 7)


class TagJob(unittest.TestCase):
    def test_the_tag_job_runs_the_tag_sets_and_the_catalog_prefix_tests(self):
        self.assertEqual(tag_job_problems(read(WORKFLOW), read(SET_TESTS)), [])

    def test_a_dropped_step_or_a_renamed_test_is_seen(self):
        workflow, set_tests = read(WORKFLOW), read(SET_TESTS)
        plants = {
            "the tag run dropped": (workflow.replace("--role checker --tags", "--role checker"), set_tests),
            "a prefix test dropped from the job": (workflow.replace("-k %s\n" % PREFIX_TESTS[1], ""), set_tests),
            "a prefix test renamed in the job": (workflow.replace(PREFIX_TESTS[0], PREFIX_TESTS[0] + "_x"), set_tests),
            "a prefix test renamed in the suite": (workflow, set_tests.replace("def %s(" % PREFIX_TESTS[1], "def other(")),
        }
        for what, (flow, tests) in plants.items():
            with self.subTest(what):
                self.assertNotEqual(tag_job_problems(flow, tests), [])


class RustSignObligation(unittest.TestCase):
    def files(self):
        return [read(SIGNER_SPEC), read(RUST_SIGN), read(RUST_PROFILES), read(RUST_SIGN_TESTS)]

    def test_the_rust_sign_resolves_profiles_and_has_the_sg17_twins(self):
        self.assertEqual(rust_sign_problems(*self.files()), [])

    def test_a_dropped_refusal_resolution_or_twin_is_seen(self):
        spec, sign, profiles, tests = self.files()
        twin = sg17_tests(spec)[0]
        plants = {
            "the edition check dropped": (spec, sign.replace("is_current_production(", "any_hash("), profiles, tests),
            "the refusal renamed": (spec, sign.replace("profile_not_current", "internal"), profiles, tests),
            "a hash compared outside resolve": (spec, sign, profiles.replace("self.resolve(hash)", "self.first(hash)"), tests),
            "a twin renamed": (spec, sign, profiles, tests.replace("fn %s(" % twin, "fn renamed(")),
            "a twin no longer a test": (spec, sign, profiles, tests.replace("#[test]\nfn %s(" % twin, "fn %s(" % twin)),
            "the spec section gone": (spec.replace("### SG-17 ", "### gone "), sign, profiles, tests),
        }
        for what, files in plants.items():
            with self.subTest(what):
                self.assertNotEqual(files, (spec, sign, profiles, tests))
                self.assertNotEqual(rust_sign_problems(*files), [])


if __name__ == "__main__":
    unittest.main()
