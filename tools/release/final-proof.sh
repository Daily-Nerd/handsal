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
# changes nothing in it (build outputs stay in ignored build directories). No elevated rights, no password. The independent
# steps run side by side (see the groups below), so the run takes about as long as its longest group. Each step prints
# its line on standard error when it ends; standard output and summary.txt hold the lines in the order of the list.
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

# The steps are listed first and run after. Every step is in a group (`group NAME` sets the group of the steps that follow
# it): the steps of one group run one after the other, in the order listed, and the groups run side by side. A group holds
# what must not be split: steps that need what an earlier one leaves (the throwaway suite needs the software signer
# the Swift build leaves) and steps that write one directory (the Swift build directory and the Rust target
# directory each have one writer at a time). Each step writes its own log, and the summary is in the order of the list
# whichever group finishes first. FINAL_PROOF_JOBS=N runs at most N groups at once; 1 runs the steps one after the
# other, in the order listed.
plan=$proof/.plan
mkdir "$plan"
: >"$plan/order"
group=main
groups=
needed=
group() {
    group=$1
    needed=
}
# needs PATH: the next step needs that build output, and reports it missing when it is not there when the step starts
needs() { needed=$1; }
# quote ARG: ARG as one word of shell text, for eval to read back
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
# enqueue KIND PHASE NAME EXPECTED CMD...: add a step to the list and to its group; fails when this run skips the step
enqueue() {
    kind=$1
    phase=$2
    qname=$3
    qexpected=$4
    shift 4
    if ! want "$phase"; then
        needed=
        return 0
    fi
    n=$((n + 1))
    id=$(printf '%02d' "$n")
    {
        printf 'kind=%s\nname=%s\nexpected=%s\nneeds=%s\nset --' "$kind" "$(quote "$qname")" "$(quote "$qexpected")" "$(quote "$needed")"
        for arg in "$@"; do printf ' %s' "$(quote "$arg")"; done
        printf '\n'
    } >"$plan/$id.sh"
    printf '%s\n' "$id" >>"$plan/order"
    case " $groups " in *" $group "*) ;; *) groups="$groups $group" ;; esac
    printf '%s\n' "$id" >>"$plan/group-$group"
    needed=
}
# step PHASE NAME CMD...: ok when the status of CMD is 0
step() {
    _phase=$1
    _name=$2
    shift 2
    enqueue step "$_phase" "$_name" - "$@"
}
# step_last PHASE NAME EXPECTED CMD...: ok when the last line of the output is exactly EXPECTED (the status may be 1)
step_last() {
    _phase=$1
    _name=$2
    _expected=$3
    shift 3
    enqueue last "$_phase" "$_name" "$_expected" "$@"
}
# step_harness PHASE NAME CMD...: ok when the last line says no vector failed
step_harness() {
    _phase=$1
    _name=$2
    shift 2
    enqueue harness "$_phase" "$_name" - "$@"
}
say() { printf '%s\n' "$*" | tee -a "$summary"; }

# run_step ID: run one listed step, log it, and leave its summary line in the plan (and, when it is not ok, a mark)
run_step() {
    _id=$1
    . "$plan/$_id.sh"
    log=$proof/$_id-$name.log
    t0=$(date +%s)
    if [ -n "$needs" ] && [ ! -x "$needs" ]; then
        rc=-
        got=
        line=$(printf '%s       MISSING %s  [not ok]' "$name" "$needs")
        ok=0
    else
        "$@" >"$log" 2>&1 </dev/null
        rc=$?
        got=$(tail -n 1 "$log")
        ok=0
        case $kind in
            step) [ "$rc" -ne 0 ] || ok=1 ;;
            last) [ "$got" != "$expected" ] || ok=1 ;;
            harness) ! printf '%s\n' "$got" | grep -Eq '^[0-9]+ vectors, 0 not passing$' || ok=1 ;;
        esac
        secs=$(($(date +%s) - t0))s
        verdict=ok
        [ "$ok" -eq 1 ] || verdict="not ok"
        case $kind in
            last) line=$(printf '%-26s rc=%s  %s  [%s, expected: %s]  %s' "$name" "$rc" "$got" "$verdict" "$expected" "$secs") ;;
            *) line=$(printf '%-26s rc=%s  %s  [%s]  %s' "$name" "$rc" "$got" "$verdict" "$secs") ;;
        esac
    fi
    printf '%s\n' "$line" >"$plan/$_id.line"
    [ "$ok" -eq 1 ] || : >"$plan/$_id.bad"
    printf 'done  %s\n' "$line" >&2
}
# run_group NAME: the steps of the group, one after the other
run_group() {
    while read -r _next; do run_step "$_next"; done <"$plan/group-$1"
}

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
# the other projects are synced once here: steps that run side by side must not sync one environment at the same time
for project in conformance/vectors/_gen tools/throwaway; do
    $pl_uv sync --project "$project" >/dev/null 2>&1 || pl_die "uv sync of $project failed"
done

group tools
step indep tools-tests $pl_uv run python -I -m unittest discover -s tools/tests -t tools
group units
step indep checker-tests $pl_uv run --project checker/python python -I -m unittest discover -s checker/python/tests -t checker/python
step indep conformance-tests $pl_uv run --no-project python -I -m unittest discover -s conformance/tests -t conformance
step indep gen-tests $pl_uv run --project conformance/vectors/_gen python -I -m unittest discover -s conformance/vectors/_gen/tests -t conformance/vectors/_gen
step indep generate-check $pl_uv run --project conformance/vectors/_gen python -I conformance/vectors/_gen/generate.py --check --vitni-go "$pl_go" --vitni-ts "$pl_node $pl_cli"
group vec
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
group tags
step indep harness-checker-tags $pl_uv run --no-project python -I conformance/run.py --role checker --tags --impl "$c --vitni $pl_go" --impl "$c --vitni $pl_node --vitni $pl_cli"

# the signers need their own builds; the Swift one is a debug build of the signer package
group swift
step indep swift-tests sh signer/apple/scripts/test.sh
# the throwaway suite signs through the software signer this build leaves in signer/apple/.build/debug, so it runs after
# the Swift build: before it, a Mac would take the signer_unavailable path and pass without signing
step indep throwaway-tests $pl_uv run --project tools/throwaway python -I -m unittest discover -s tools/throwaway/tests -t tools/throwaway
sign_swift=$repo/signer/apple/.build/debug/handsal-sign-conformance
needs "$sign_swift"
step_harness vec harness-signer-swift $pl_uv run --no-project python -I conformance/run.py --role signer --impl "$sign_swift"
needs "$sign_swift"
step indep harness-signer-swift-tags $pl_uv run --no-project python -I conformance/run.py --role signer --tags --impl "$sign_swift"
group rust
step indep rust-core-tests cargo test --manifest-path signer/windows/Cargo.toml
sign_rust=$repo/signer/windows/target/debug/handsal-sign-conformance
needs "$sign_rust"
step_harness vec harness-signer-rust $pl_uv run --no-project python -I conformance/run.py --role signer --impl "$sign_rust"
needs "$sign_rust"
step indep harness-signer-rust-tags $pl_uv run --no-project python -I conformance/run.py --role signer --tags --impl "$sign_rust"
# the bridge between the signer core and a platform is a workspace of its own, with its own target directory
step indep ffi-bridge-tests cargo test --manifest-path signer/ffi/Cargo.toml --workspace
group scripts
step indep installer-tests sh tools/install/test-install.sh
step indep installer-linux-tests sh tools/install/test-install-linux.sh
step indep release-macos-tests sh tools/release/test-build-macos.sh
step indep release-linux-tests sh tools/release/test-build-linux-server.sh
step indep release-vitni-tests sh tools/release/test-build-vitni.sh
step indep release-gate-tests sh tools/release/test-vuln-gate.sh
step indep release-rescan-tests sh tools/release/test-rescan-published.sh
step indep prodk-script-tests sh tools/release/test-prodk.sh
group hashes
step indep release-hashes-twice sh -c "$pl_uv run python -I tools/artifact_hashes.py > $proof/h1.txt && $pl_uv run python -I tools/artifact_hashes.py > $proof/h2.txt && cmp $proof/h1.txt $proof/h2.txt && echo 'two builds print the same text'"
# the claim that matters for a release: the real Swift binaries, built in two different directories, are the same bytes
group swift-twice
step indep release-swift-twice sh tools/release/test-swift-reproducible.sh

# run the groups side by side, at most FINAL_PROOF_JOBS of them at once (all of them by default)
set -- $groups
jobs=${FINAL_PROOF_JOBS:-$#}
case $jobs in
    '' | *[!0-9]* | 0) pl_refuse "FINAL_PROOF_JOBS is not a whole number of 1 or more: $jobs" ;;
esac
if [ "$jobs" -eq 1 ]; then
    while read -r id; do run_step "$id"; done <"$plan/order"
else
    running=
    for l in $groups; do
        set -- $running
        if [ $# -ge "$jobs" ]; then
            wait "$1"
            shift
            running="$*"
        fi
        run_group "$l" &
        running="$running $!"
    done
    for pid in $running; do wait "$pid"; done
fi
# the summary: every step, in the order of the list
while read -r id; do
    say "$(cat "$plan/$id.line")"
    if [ -e "$plan/$id.bad" ]; then bad=$((bad + 1)); fi
done <"$plan/order"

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
