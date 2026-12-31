"""Judges on a computer what the device test app reported.

What a complete run is comes from here and from shared/run.json, never from the report: every step with its answer and
how far it got, the statements on their subjects and decision (by the repository's checker and the installed
vitni-verify), the agreements, the vectors, the hardware the keys are in, what the person saw, and the exact build of
the app. Exit 0 only when all of it holds.

Run: uv run --project checker/python python signer/android/verify.py <report.json> [--apk <the installed APK>]
"""
import argparse
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "conformance" / "vectors" / "_gen"))
sys.path.insert(0, str(REPO / "conformance"))

import run as harness  # noqa: E402
from lib import agree  # noqa: E402

from handsal_check import verifier  # noqa: E402

DEFINITION = REPO / "signer" / "android" / "shared" / "run.json"
APK = REPO / "signer" / "android" / "devicetest" / "build" / "outputs" / "apk" / "debug" / "devicetest-debug.apk"
METHOD = "local:handsal.person.decision"
CHECKER = [sys.executable, "-c", "import sys; from handsal_check.production import main; sys.exit(main())"]
HARDWARE_LEVELS = ("TRUSTED_ENVIRONMENT", "STRONGBOX")


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def check_statement(statement, keys, subject, definition):
    """The faults of one statement: by `check-person` as installed, and by vitni's `verify` directly."""
    sign = keys["sign"]
    question = {"action": definition["action"], "consumer": definition["consumer"],
                "decision_b64": base64.b64encode(definition["decision"].encode()).decode("ascii"),
                "jws": statement["jws"], "subject": subject,
                "set": {"keys": [{"class": keys["class"], "person": keys["person"], "sign": sign}]}}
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
    return [] if b64u(key) == agreement["key"] else ["the keys differ"]


def signer_vectors():
    vectors = harness.load_vectors(REPO / "conformance" / "vectors")
    return sum(harness.role_selects("signer", vector["command"]) for vector in vectors)


def check_steps(report, definition):
    faults = []
    stated = {step["id"] for step in definition["steps"]}
    faults += ["step %s: the run has no such step" % r["id"] for r in report["steps"] if r["id"] not in stated]
    for step in definition["steps"]:
        records = [r for r in report["steps"] if r["id"] == step["id"]]
        # a step may be done again after a slip; one record has to be exactly as stated
        if not any(r["got"] == step["got"] and r["stages"] == step["stages"] for r in records):
            last = "%s %s" % (records[-1]["got"], records[-1]["stages"]) if records else "not run"
            faults.append("step %s: expected %s %s, got %s" % (step["id"], step["got"], step["stages"], last))
    return faults


def faults_of(report, definition, apk_sha256):
    if report.get("apk_sha256") != apk_sha256:
        return ["the report is from another build of the app than the APK given"]
    faults = check_steps(report, definition)
    vectors = report.get("vectors")
    if not vectors or vectors["ran"] != signer_vectors() or vectors["failed"]:
        faults.append("vectors: %s, expected %d and no failure" % (vectors, signer_vectors()))

    hardware = report.get("hardware", {})
    for level in ("sign_level", "agree_level"):
        if hardware.get(level) not in HARDWARE_LEVELS:
            faults.append("%s: %s" % (level, hardware.get(level)))
    if hardware.get("strongbox_present") not in ("true", "false"):
        faults.append("strongbox_present: not recorded")

    for step in definition["steps"]:
        for question in step.get("ask", []):
            if report["observed"].get(question) is not True:
                faults.append("%s: the person did not say yes" % question)

    keys = report.get("keys")
    if not keys:
        return faults + ["no key"]
    signed = {s["id"]: s for s in definition["steps"] if s["op"] == "sign" and s["got"] == "ok"}
    for ident in report["statements"]:
        if ident not in signed:
            faults.append("statement %s: no step signs it" % ident)
    for ident, step in signed.items():
        statement = report["statements"].get(ident)
        if statement is None:
            faults.append("statement %s: missing" % ident)
            continue
        faults += ["statement %s: %s" % (ident, fault)
                   for fault in check_statement(statement, keys, step["subject"], definition)]

    for step in (s for s in definition["steps"] if s["op"] == "agree"):
        agreement = report["agreements"].get(step["id"])
        if agreement is None:
            faults.append("agreement %s: missing" % step["id"])
            continue
        faults += ["agreement %s: %s" % (step["id"], fault) for fault in check_agreement(agreement, keys)]
    return faults


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("--apk", type=Path, default=APK)
    args = parser.parse_args(argv)
    report = json.loads(args.report.read_text("utf-8"))
    definition = json.loads(DEFINITION.read_text("utf-8"))
    print("device: %s" % report.get("device"))
    print("hardware: %s" % report.get("hardware"))
    if report.get("key_store_errors"):
        print("key store errors:\n%s" % report["key_store_errors"])
    faults = faults_of(report, definition, hashlib.sha256(args.apk.read_bytes()).hexdigest())
    for fault in faults:
        print("FAIL", fault)
    if faults:
        return 1
    print("ok: %d steps, %d statements, %d agreements, %d vectors" % (
        len(definition["steps"]), len(report["statements"]), len(report["agreements"]), report["vectors"]["ran"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
