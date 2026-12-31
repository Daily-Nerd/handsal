"""The phase of every step of tools/release/final-proof.sh (indep or vec) is true to what the step reads.

The invariant: after the PRODK key draw, only a check that depends on the drawn vectors can fail. A test module that
reads the real conformance/vectors/prod ran on an empty directory before the draw, so a vec step has to run it again
after the install. This test finds those modules by reading them, so a new one cannot be forgotten."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROOF = (ROOT / "tools" / "release" / "final-proof.sh").read_text(encoding="utf-8")
TEST_DIRS = ["tools/tests", "checker/python/tests", "conformance/tests", "conformance/vectors/_gen/tests", "tools/throwaway/tests"]
# a line that names the prod directory under the real tree (a path built on ROOT or the vectors directory), not a
# temporary one a test builds for itself
READS_PROD = re.compile(r"""ROOT\s*/\s*["'][^"']*vectors/prod|VECTORS\s*/\s*["']prod["']|vectors\.glob\(["']prod/""")
TEMPORARY = re.compile(r"tmp|Temporary|tempfile|mkdtemp|self\.root|self\.tmp|make_tree|repo\.vectors", re.IGNORECASE)


def step_lines():
    return [l for l in PROOF.splitlines() if re.match(r"\s*(step|step_last|step_harness|missing) ", l)]


def reading_modules():
    found = {}
    for d in TEST_DIRS:
        for path in sorted((ROOT / d).glob("test_*.py")):
            if path.name == Path(__file__).name:
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if READS_PROD.search(line) and not TEMPORARY.search(line) and not line.lstrip().startswith("#") and '"""' not in line:
                    found.setdefault(d, set()).add(path.name)
    return found


class FinalProofPhases(unittest.TestCase):
    def test_every_step_names_its_phase(self):
        lines = step_lines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^\s*(step|step_last|step_harness|missing) (indep|vec) ", line)

    def test_a_step_of_phase_indep_names_no_vector_or_manifest_command(self):
        for line in step_lines():
            if re.match(r"\s*\w+ indep ", line):
                self.assertNotRegex(line, r"vectors/prod|manifest\.py|check_catalog|repin\.py", line)

    def test_every_test_module_that_reads_the_prod_vectors_is_run_again_by_a_vec_step(self):
        vec = "\n".join(l for l in step_lines() if re.match(r"\s*\w+ vec ", l))
        modules = reading_modules()
        self.assertTrue(modules, "no module reads the prod vectors: the pattern of this test found nothing")
        for d, names in modules.items():
            for name in sorted(names):
                self.assertIn("-s %s " % d, vec + " ", "no vec step runs %s" % d)
                self.assertRegex(vec, r"-s %s .*-p %s\b" % (re.escape(d), re.escape(name)),
                                 "%s/%s reads conformance/vectors/prod and no vec step of final-proof.sh runs it" % (d, name))


class ProofScriptTestsEnvironment(unittest.TestCase):
    def test_the_proof_script_tests_drop_the_job_limit_of_the_caller_before_their_first_nested_run(self):
        lines = (ROOT / "tools" / "release" / "test-prodk.sh").read_text(encoding="utf-8").splitlines()
        # a call, never the definition `name() {`; `run` starts prodk.sh, which runs the proof too
        first_run = next(i for i, line in enumerate(lines) if re.match(r"\s*(run|proof_run|mkproof) ", line))
        before = [line for line in lines[:first_run] if not line.lstrip().startswith("#")]
        self.assertTrue("unset FINAL_PROOF_JOBS" in before,
                        "test-prodk.sh starts a nested proof run without unsetting FINAL_PROOF_JOBS")
        self.assertNotRegex("\n".join(before), r"\$\{?FINAL_PROOF_JOBS")


if __name__ == "__main__":
    unittest.main()
