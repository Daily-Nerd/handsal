#!/bin/sh
# The final local proof of a PRODK run (CF-08, T8.6, T15.10): every suite, the conformance harness for the checker
# and both signers with both vitni verifiers (each also under every earlier tag), the closed-list checks, and the tests of the release scripts. One line per
# step with its status and its seconds, then RESULT. Full output of every step: PROOFDIR/NN-name.log.
#
#   sh tools/release/final-proof.sh OUT                  every step, the tag check must show 0 holes (a release that
#                                                        draws no keys, or a last look at a finished run); PROOFDIR is OUT/proof
#   sh tools/release/final-proof.sh --before-prodk OUT   every step, before the key draw: the tag check must show exactly
#                                                        one hole per pending owner-signed id (conformance/vector-ids.json);
#                                                        PROOFDIR is OUT/proof-before
#   sh tools/release/final-proof.sh --after-draw OUT     after the key draw and the install: only the steps of phase vec,
#                                                        the ones that read the drawn vectors or the bundle manifest;
#                                                        PROOFDIR is OUT/proof
#
# One rule decides what runs when: after the keys are drawn, only a check that depends on the drawn vectors may fail.
# So every step names its phase where it is defined: `indep` (reads nothing the key draw writes) or `vec` (reads
# conformance/vectors/prod or the bundle manifest). prodk.sh runs --before-prodk ahead of the draw, then --after-draw.

# OUT is the output directory of tools/release/prodk.sh, or of tools/release/proof-verifiers.sh for a release that
# signs nothing: where the verifiers were built (OUT/vitni). It must not hold the proof directory of the mode
# already (status 2): a proof of an earlier run is never mixed with this one. Runs in the repo working tree and
# changes nothing in it (build outputs stay in ignored build directories). No elevated rights, no password. About 18 to 28
# minutes: two harness runs and the Swift and Rust suites take most of it.
set -u

pl_tool=final-proof
here=$(cd "$(dirname "$0")" && pwd)
. "$here/proof-lib.sh"
repo=$(cd "$here/../.." && pwd)

mode=after
proofname=proof
case ${1:-} in
    --before-prodk) mode=before; proofname=proof-before; shift ;;
    --after-draw) mode=afterdraw; shift ;;
esac
[ $# -eq 1 ] || pl_refuse "usage: final-proof.sh [--before-prodk | --after-draw] OUT"
case $1 in
    -*) pl_refuse "the argument starts with a dash: $1" ;;
esac
[ -d "$1" ] || pl_refuse "$1 is not a directory (it is the output directory of prodk.sh or proof-verifiers.sh)"
out=$(cd "$1" && pwd -P)
pl_use_verifiers "$out" || pl_refuse "$out holds no verifiers (vitni/vitni-verify-go, vitni/src/ts/dist/cli.js, and node on PATH)"
proof=$out/$proofname
[ ! -e "$proof" ] || pl_refuse "$proof exists from an earlier run: use a new output directory"
mkdir "$proof"
summary=$proof/summary.txt
: >"$summary"
cd "$repo" || pl_die "no repo at $repo"
pending=$(pl_owner_signed_count "$repo")

n=0
bad=0
# Every step names its phase first: indep (reads nothing the key draw writes) or vec (reads conformance/vectors/prod
# or the bundle manifest). Under --after-draw a step of phase indep is not run: it ran, on the same tree, before
# the draw. want PHASE: whether this run executes a step of that phase.
want() { [ "$mode" != afterdraw ] || [ "$1" = vec ]; }
# begin PHASE NAME: the log of the step, its number and its start time; fails when this run skips the step
begin() {
    want "$1" || return 1
    name=$2
    n=$((n + 1))
    log=$proof/$(printf '%02d' "$n")-$name.log
    t0=$(date +%s)
}
secs() { printf '%ss' "$(($(date +%s) - t0))"; }
# step PHASE NAME CMD...: run CMD, log it; ok when the status is 0
step() {
    begin "$1" "$2" || return 0
    shift 2
    "$@" >"$log" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then ok=ok; else ok="not ok"; bad=$((bad + 1)); fi
    printf '%-26s rc=%s  %s  [%s]  %s\n' "$name" "$rc" "$(tail -n 1 "$log")" "$ok" "$(secs)" | tee -a "$summary"
}
# step_last PHASE NAME EXPECTED CMD...: ok when the last line of the output is exactly EXPECTED (the status may be 1)
step_last() {
    begin "$1" "$2" || return 0
    expected=$3
    shift 3
    "$@" >"$log" 2>&1
    rc=$?
    got=$(tail -n 1 "$log")
    if [ "$got" = "$expected" ]; then ok=ok; else ok="not ok"; bad=$((bad + 1)); fi
    printf '%-26s rc=%s  %s  [%s, expected: %s]  %s\n' "$name" "$rc" "$got" "$ok" "$expected" "$(secs)" | tee -a "$summary"
}
# step_harness PHASE NAME CMD...: ok when the last line says no vector failed
step_harness() {
    begin "$1" "$2" || return 0
    shift 2
    "$@" >"$log" 2>&1
    rc=$?
    got=$(tail -n 1 "$log")
    if printf '%s\n' "$got" | grep -Eq '^[0-9]+ vectors, 0 not passing$'; then ok=ok; else ok="not ok"; bad=$((bad + 1)); fi
    printf '%-26s rc=%s  %s  [%s]  %s\n' "$name" "$rc" "$got" "$ok" "$(secs)" | tee -a "$summary"
}
# missing PHASE NAME PATH: a step that needs a build output that is not there
missing() {
    begin "$1" "$2" || return 0
    bad=$((bad + 1))
    say "$name       MISSING $3  [not ok]"
}
say() { printf '%s\n' "$*" | tee -a "$summary"; }

c=$repo/checker/python/.venv/bin/handsal-check-conformance
head=$(git rev-parse HEAD)
say "commit  $head  branch $(git rev-parse --abbrev-ref HEAD)"
say "status  $(git status --porcelain | wc -l | tr -d ' ') changed or untracked paths (uncommitted tree if not 0)"
case $mode in
    afterdraw) say "mode    after the key draw: only the steps of phase vec (those that read the drawn vectors)" ;;
    *) say "mode    $mode the PRODK run" ;;
esac
say "date    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say ""
$pl_uv sync --project checker/python >/dev/null 2>&1 || pl_die "uv sync of the checker failed"

step indep tools-tests $pl_uv run python -I -m unittest discover -s tools/tests -t tools
step indep checker-tests $pl_uv run --project checker/python python -I -m unittest discover -s checker/python/tests -t checker/python
step indep conformance-tests $pl_uv run --no-project python -I -m unittest discover -s conformance/tests -t conformance
step indep gen-tests $pl_uv run --project conformance/vectors/_gen python -I -m unittest discover -s conformance/vectors/_gen/tests -t conformance/vectors/_gen
step indep generate-check $pl_uv run --project conformance/vectors/_gen python -I conformance/vectors/_gen/generate.py --check --vitni-go "$pl_go" --vitni-ts "$pl_node $pl_cli"
step_last vec manifest-check "bundle manifest: ok" $pl_uv run python -I tools/manifest.py --check
step_last vec repin-check "pins ok" $pl_uv run python -I tools/repin.py --check
if [ "$mode" != before ]; then
    step_last vec catalog-final "0 holes, 0 pending" $pl_uv run python -I tools/check_catalog.py --final
else
    step_last vec catalog-final "$pending holes, 0 pending" $pl_uv run python -I tools/check_catalog.py --final
fi
# the test modules that read the real conformance/vectors/prod: they ran before the draw on an empty directory, so they
# run again once the files are there (tools/tests/test_final_proof_phases.py names every module that reads it)
step vec prod-read-catalog $pl_uv run python -I -m unittest discover -s tools/tests -t tools -p test_catalog.py
step vec prod-read-repo-files $pl_uv run python -I -m unittest discover -s tools/tests -t tools -p test_repo_files.py
step vec prod-read-vector-set $pl_uv run --project conformance/vectors/_gen python -I -m unittest discover -s conformance/vectors/_gen/tests -t conformance/vectors/_gen -p test_vector_set.py
step vec catalog $pl_uv run python -I tools/check_catalog.py
step_harness vec harness-checker $pl_uv run --no-project python -I conformance/run.py --role checker --impl "$c --vitni $pl_go" --impl "$c --vitni $pl_node --vitni $pl_cli"
# the answers of every earlier tag, under the build being proved (CF-15): the same harness, each signer too (SG-17, RN-09)
step indep harness-checker-tags $pl_uv run --no-project python -I conformance/run.py --role checker --tags --impl "$c --vitni $pl_go" --impl "$c --vitni $pl_node --vitni $pl_cli"

# the signers need their own builds; the Swift one is a debug build of the signer package
step indep swift-tests sh signer/apple/scripts/test.sh
# the throwaway suite signs through the software signer this build leaves in signer/apple/.build/debug, so it runs after
# the Swift build: before it, a Mac would take the signer_unavailable path and pass without signing
step indep throwaway-tests $pl_uv run --project tools/throwaway python -I -m unittest discover -s tools/throwaway/tests -t tools/throwaway
sign_swift=$repo/signer/apple/.build/debug/handsal-sign-conformance
if [ -x "$sign_swift" ]; then
    step_harness vec harness-signer-swift $pl_uv run --no-project python -I conformance/run.py --role signer --impl "$sign_swift"
    step indep harness-signer-swift-tags $pl_uv run --no-project python -I conformance/run.py --role signer --tags --impl "$sign_swift"
else
    missing vec harness-signer-swift "$sign_swift"
fi
step indep rust-core-tests cargo test --manifest-path signer/windows/Cargo.toml
sign_rust=$repo/signer/windows/target/debug/handsal-sign-conformance
if [ -x "$sign_rust" ]; then
    step_harness vec harness-signer-rust $pl_uv run --no-project python -I conformance/run.py --role signer --impl "$sign_rust"
    step indep harness-signer-rust-tags $pl_uv run --no-project python -I conformance/run.py --role signer --tags --impl "$sign_rust"
else
    missing vec harness-signer-rust "$sign_rust"
fi
step indep installer-tests sh tools/install/test-install.sh
step indep installer-linux-tests sh tools/install/test-install-linux.sh
step indep release-macos-tests sh tools/release/test-build-macos.sh
step indep release-linux-tests sh tools/release/test-build-linux-server.sh
step indep release-vitni-tests sh tools/release/test-build-vitni.sh
step indep release-gate-tests sh tools/release/test-vuln-gate.sh
step indep prodk-script-tests sh tools/release/test-prodk.sh
step indep release-hashes-twice sh -c "$pl_uv run python -I tools/artifact_hashes.py > $proof/h1.txt && $pl_uv run python -I tools/artifact_hashes.py > $proof/h2.txt && cmp $proof/h1.txt $proof/h2.txt && echo 'two builds print the same text'"
# the claim that matters for a release: the real Swift binaries, built in two different directories, are the same bytes
step indep release-swift-twice sh tools/release/test-swift-reproducible.sh

say ""
say "steps $n, not ok $bad"
if [ "$bad" -eq 0 ]; then
    case $mode in
        afterdraw) say "RESULT: final proof passed (after the PRODK run, the steps that read the drawn vectors; every other step passed before the draw), commit $(git rev-parse --short HEAD)" ;;
        *) say "RESULT: final proof passed ($mode the PRODK run), commit $(git rev-parse --short HEAD)" ;;
    esac
    exit 0
fi
say "RESULT: $bad step(s) failed; read the logs in $proof"
exit 1
