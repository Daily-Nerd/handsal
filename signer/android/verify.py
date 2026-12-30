"""Verifies on a computer what the device test app reported, with the repository's checker and the installed
vitni-verify. Exit 0 only when every planned step passed and every statement and agreement holds.

Run: uv run --project checker/python python signer/android/verify.py <report.json>
"""
import base64
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "conformance" / "vectors" / "_gen"))
sys.path.insert(0, str(REPO / "conformance"))

import run  # noqa: E402
from lib import agree  # noqa: E402

from handsal_check import verifier  # noqa: E402

METHOD = "local:handsal.person.decision"
CHECKER = [sys.executable, "-c", "import sys; from handsal_check.production import main; sys.exit(main())"]


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def check_statement(statement, keys):
    """The faults of one statement: by `check-person` as installed, and by vitni's `verify` directly."""
    sign = keys["sign"]
    question = {"action": statement["action"], "consumer": statement["consumer"],
                "decision_b64": statement["decision_b64"], "jws": statement["jws"],
                "set": {"keys": [{"class": keys["class"], "person": keys["person"], "sign": sign}]},
                "subject": statement["subject"]}
    done = subprocess.run(CHECKER + ["check-person"], input=json.dumps(question).encode(), capture_output=True)
    faults = []
    answer = json.loads(done.stdout) if done.stdout else {}
    if answer.get("reason") != "ok" or answer.get("receipt_id") != statement["receipt_id"]:
        faults.append("check-person answered %s" % (done.stdout or done.stderr).decode("utf-8", "replace").strip())
    keys_map = {keys["person"]: {keys["kid"]: verifier.key_entry(sign, "active")}}
    reason = verifier.VitniBatch.installed().verify(statement["jws"], keys_map, METHOD)
    if verifier.classify(reason) != "ok":
        faults.append("vitni-verify answered %s" % reason)
    return faults


def check_agreement(agreement, keys):
    """The same key from the other side: the published fixture scalar and the device's public point."""
    fixtures = json.loads((REPO / "conformance" / "fixtures" / "keys.json").read_text("utf-8"))["keys"]
    key, _ = agree.derive(fixtures[agreement["peer"]], keys["agree"], agreement["context"])
    return [] if b64u(key) == agreement["key"] else ["agreement %s: the keys differ" % agreement["context"]]


def signer_vectors():
    return sum(run.role_selects("signer", v["command"]) for v in run.load_vectors(REPO / "conformance" / "vectors"))


def faults_of(report):
    faults = []
    passed = {step["id"] for step in report["steps"] if step["ok"]}
    for ident in report["planned"]:
        if ident not in passed:
            got = [s["got"] for s in report["steps"] if s["id"] == ident]
            faults.append("step %s: %s" % (ident, got[-1] if got else "not run"))
    vectors = report.get("vectors")
    if not vectors or vectors["ran"] != signer_vectors() or vectors["failed"]:
        faults.append("vectors: %s, expected %d and no failure" % (vectors, signer_vectors()))
    if not report["statements"]:
        faults.append("no statement to verify")
    for statement in report["statements"]:
        faults += check_statement(statement, report["keys"])
    if not report["agreements"]:
        faults.append("no agreement to verify")
    for agreement in report["agreements"]:
        faults += check_agreement(agreement, report["keys"])
    return faults


def main(path):
    report = json.loads(Path(path).read_text("utf-8"))
    faults = faults_of(report)
    for fault in faults:
        print("FAIL", fault)
    if faults:
        return 1
    print("ok: %d steps, %d statements, %d agreements, %d vectors" % (
        len(report["planned"]), len(report["statements"]), len(report["agreements"]), report["vectors"]["ran"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
