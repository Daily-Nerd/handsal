#!/bin/sh
# Tests of the PRODK run scripts (T15.10, T8.6, CF-08): prodk.sh, prodk-undo.sh and final-proof.sh. No key, no
# real build, no real signing: uv, go, git, node, npm and cargo are stand-ins first on PATH that answer the way
# the real tool answers and log what they were asked. The scripts run from a copy in a throwaway git repository.
# Run:  sh tools/release/test-prodk.sh
set -u
# The caller may run the proof with a job limit (FINAL_PROOF_JOBS). One nested proof run below asserts the default,
# every group at once, so the limit of the caller must not reach any of them.
unset FINAL_PROOF_JOBS

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/handsal-prodk-test.XXXXXX") || exit 2
tmp=$(cd "$tmp" && pwd -P)
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT HUP INT TERM

failures=0
checks=0
check() { # name, then a command that must succeed
    name=$1
    shift
    checks=$((checks + 1))
    if "$@"; then
        :
    else
        failures=$((failures + 1))
        printf 'FAIL: %s\n' "$name"
    fi
}
has() { grep -q -- "$1" "$2" 2>/dev/null; }
has_fixed() { grep -qF -- "$1" "$2" 2>/dev/null; }
lacks_fixed() { ! grep -qF -- "$1" "$2" 2>/dev/null; }
is_empty() { [ ! -s "$1" ]; }
same_text() { [ "$1" = "$2" ]; }
is_status() { [ "$status" = "$1" ]; }
absent() { [ ! -e "$1" ]; }
line_of() { grep -n -m1 -F -- "$1" "$2" | cut -d: -f1; } # first line number of a fixed string in a log
step_log() { # PROOFDIR NAME: the log of a final-proof.sh step, found by its name. The position number is not part of
    # the name: moving a step renumbers the ones after it, so a test that spells the number breaks with no real fault.
    n=0
    for f in "$1"/[0-9][0-9]-"$2".log; do [ -e "$f" ] && n=$((n + 1)); done
    [ "$n" -eq 1 ] # exactly one log per step name
}
nonempty_step_log() { # PROOFDIR NAME: the one log of that step exists and has output
    step_log "$1" "$2" || return 1
    for f in "$1"/[0-9][0-9]-"$2".log; do [ -s "$f" ]; done
}
step_names() { # PROOFDIR: the step names a final-proof.sh run printed, one per line, in order
    grep -E '^[a-z0-9-]+ +(rc=|MISSING)' "$1/summary.txt" | cut -d' ' -f1
}
script_steps() { # PHASES: the step names the script defines for those phases (an alternation: indep|vec), in order
    grep -E "^ *(step|step_last|step_harness|missing) ($1) " "$here/final-proof.sh" | sed -E 's/^ *[a-z_]+ [a-z]+ ([a-z0-9-]+) .*/\1/' | awk '!seen[$0]++'
}
last_line_of() { grep -n -F -- "$1" "$2" | tail -n 1 | cut -d: -f1; } # last line number of a fixed string in a log
before() { # A B LOG: the first A is logged before the first B, and both are there
    a=$(line_of "$1" "$3")
    b=$(line_of "$2" "$3")
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]
}

export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

real_git=$(command -v git)
real_uv=$(command -v uv)
stubs=$tmp/stubs
log=$tmp/stub.log
state=$tmp/state
mkdir -p "$stubs" "$state"

# --- the fixture repository ---------------------------------------------------------------------------------
repo=$tmp/repo
mkdir -p "$repo/tools/release" "$repo/tools/install" "$repo/conformance/vectors/_gen" "$repo/conformance/vectors/groups" \
    "$repo/spec" "$repo/checker/python" "$repo/signer/apple/scripts" "$repo/signer/windows" "$tmp/vitni-origin/go" "$tmp/vitni-origin/ts"
for f in prodk.sh prodk-undo.sh final-proof.sh proof-lib.sh proof-verifiers.sh build-vitni.sh go-version; do cp "$root/tools/release/$f" "$repo/tools/release/" 2>/dev/null; done
cp "$root/conformance/vectors/_gen/prodk_evidence.py" "$repo/conformance/vectors/_gen/" 2>/dev/null
git -C "$tmp/vitni-origin" init -q
printf 'package main\n' >"$tmp/vitni-origin/go/main.go"
printf '{}\n' >"$tmp/vitni-origin/ts/package.json"
git -C "$tmp/vitni-origin" add -A && git -C "$tmp/vitni-origin" commit -q -m fixture
vitni_commit=$(git -C "$tmp/vitni-origin" rev-parse HEAD)
printf '%s\n' "$vitni_commit" >"$repo/tools/release/vitni-commit"
# `pending` is exactly the owner-signed ids: the ids whose case name begins with `prodk-` (CF-08)
printf '{"pending": ["enr/prodk-a", "fix/prodk-b", "fix/prodk-c", "fix/prodk-d", "fix/prodk-e", "fix/prodk-f"]}\n' >"$repo/conformance/vector-ids.json"
printf '{}\n' >"$repo/spec/MANIFEST.json"
cp "$root/tools/check_catalog.py" "$repo/tools/check_catalog.py"
for f in tools/manifest.py tools/repin.py conformance/run.py conformance/vectors/_gen/make_prodk.py \
    conformance/vectors/_gen/generate.py; do printf '# fixture\n' >"$repo/$f"; done
mkdir -p "$repo/checker/python/.venv/bin" "$repo/signer/apple/.build/debug" "$repo/signer/windows/target/debug" "$repo/signer/ffi"
for p in checker/python/.venv/bin/handsal-check-conformance signer/apple/.build/debug/handsal-sign-conformance signer/windows/target/debug/handsal-sign-conformance; do
    printf "#!/bin/sh\n" >"$repo/$p" && chmod +x "$repo/$p"
done
printf "# fixture\n" >"$repo/tools/artifact_hashes.py"
for f in tools/release/test-prodk.sh tools/install/test-install.sh tools/install/test-install-linux.sh tools/release/test-build-macos.sh \
    tools/release/test-build-linux-server.sh tools/release/test-build-vitni.sh tools/release/test-vuln-gate.sh tools/release/test-rescan-published.sh \
    tools/release/test-swift-reproducible.sh signer/apple/scripts/test.sh; do
    printf '#!/bin/sh\necho "%s ran: 1 checks, 0 failed"\n[ -z "${STUB_FAIL_SCRIPT:-}" ] || [ "${STUB_FAIL_SCRIPT}" != "$0" ] || exit 1\n' "$f" >"$repo/$f"
done
cat >>"$repo/signer/apple/scripts/test.sh" <<'SH'
if [ -n "${STUB_GATE:-}" ]; then
    i=0
    while [ ! -e "$STUB_GATE/units-done" ]; do
        i=$((i + 1))
        [ "$i" -lt 600 ] || { echo "gate: the unit suites never finished" >&2; exit 3; }
        sleep 0.05
    done
    : >"$STUB_GATE/swift-done"
fi
SH
printf '[package]\n' >"$repo/signer/windows/Cargo.toml"
printf '[package]\n' >"$repo/signer/ffi/Cargo.toml"
printf '.venv/\n.build/\ntarget/\n' >"$repo/.gitignore"
git -C "$repo" init -q && git -C "$repo" add -A && git -C "$repo" commit -q -m fixture
script=$repo/tools/release/prodk.sh

# --- stand-ins ----------------------------------------------------------------------------------------------
cat >"$stubs/uv" <<'SH'
#!/bin/sh
printf 'uv %s\n' "$*" >>"$STUB_LOG"
args=" $* "
# STUB_GATE: a directory of marker files that holds steps in the order that proves they ran side by side. A step
# that waits for a later one cannot finish in a run that does one step after the other: it stops after 30 seconds.
gate_wait() {
    i=0
    while [ ! -e "$1" ]; do
        i=$((i + 1))
        [ "$i" -lt 600 ] || { echo "gate: $1 never appeared" >&2; exit 3; }
        sleep 0.05
    done
}
if [ -n "${STUB_GATE:-}" ]; then
    case $args in
        *" sync "*) ;;
        *" -s checker/python/tests "*) : >"$STUB_GATE/units-done" ;;
        *tools/throwaway*) [ -e "$STUB_GATE/swift-done" ] || { echo "the throwaway suite ran before the Swift build" >&2; exit 1; } ;;
        *" -t tools "*) case $args in *" -p "*) ;; *) gate_wait "$STUB_GATE/rust-done" ;; esac ;;
    esac
fi
prod=$(ls "$PWD/conformance/vectors/prod" 2>/dev/null | wc -l | tr -d ' ')
case $args in
    *" sync "*) exit 0 ;;
    *check_catalog.py*--owner-signed*) exec "$STUB_REAL_UV" "$@" ;;
    *check_catalog.py*--final*)
        if [ "$prod" != 0 ]; then echo "${STUB_FINAL:-0 holes, 0 pending}"; else echo "${STUB_HOLES:-6} holes, 0 pending"; fi ;;
    *check_catalog.py*)
        if [ "$prod" != 0 ]; then echo "0 holes, 0 pending"; else echo "${STUB_BEFORE:-0 holes, 8 pending}"; fi ;;
    *manifest.py*--check*) echo "bundle manifest: ok" ;;
    *manifest.py*--write*) echo "manifest written" ;;
    *manifest.py*) echo "production  uEiFixtureProfile" ;;
    *repin.py*) echo "pins ok" ;;
    *make_prodk.py*)
        out= evidence=
        while [ $# -gt 0 ]; do
            case $1 in --out) out=$2 ;; --evidence) evidence=$2 ;; esac
            shift
        done
        [ -n "${STUB_SIGN_FAIL:-}" ] && { echo "production vectors not written: stub" >&2; exit 1; }
        mkdir -p "$out"
        for n in enr.prodk-a fix.prodk-b fix.prodk-c fix.prodk-d fix.prodk-e fix.prodk-f; do printf '{"id": "%s"}\n' "$n" >"$out/$n.json"; done
        printf '{"created_utc": "2026-12-01T09:30:00Z", "production_profile": "uEiFixtureProfile", "python": "3.13.7", "pid": 1, "people": {"alice": "kA", "bob": "kB", "carol": "kC"}, "files": {"fix.prodk-b.json": "%064d"}, "files_scanned": 10, "scan_roots": ["r"], "scalars_held": 3}\n' 0 >"$evidence"
        echo "signed 6 vectors into $out" ;;
    *conformance/run.py*" --tags "*)
        echo "0 tag sets run"
        [ -z "${STUB_TAGS_FAIL:-}" ] || { echo "ERROR a tag stub"; exit 2; } ;;
    *conformance/run.py*)
        vec=
        while [ $# -gt 0 ]; do
            [ "$1" = --vectors ] && vec=$2
            shift
        done
        case $vec in
            */stage) [ -n "${STUB_HARNESS_FAIL:-}" ] && echo "6 vectors, 1 not passing" || echo "6 vectors, 0 not passing" ;;
            */prod) echo "6 vectors, 0 not passing" ;;
            *) [ -n "${STUB_HARNESS_ALL_FAIL:-}" ] && echo "951 vectors, 2 not passing" || echo "951 vectors, 0 not passing" ;;
        esac ;;
    *unittest*) echo "Ran 1 test"; echo OK ;;
    *generate.py*) echo "generate: ok" ;;
    *artifact_hashes.py*) echo "0000  handsal-check" ;;
    *) exec "$STUB_REAL_UV" "$@" ;;
esac
SH
# The stand-in carries its paths in its first lines: the build runs under `env -i`, so it cannot read them from
# the environment, and nothing edits the text afterwards.
{
    printf "#!/bin/sh\nLOG='%s'\nCTL='%s'\nGIT='%s'\n" "$log" "${ctl:-}" "${real_git:-}"
    cat <<'SH'
printf 'go %s\n' "$*" >>"$LOG"
if [ "${1:-}" = env ]; then
    printf '%s\n' "${STUB_GOOS:-darwin}" "${STUB_GOARCH:-arm64}"
elif [ "${1:-}" = version ]; then
    printf 'go version %s darwin/arm64\n' "${GOTOOLCHAIN:-none}"
else
    out=
    while [ $# -gt 0 ]; do
        [ "$1" = -o ] && out=$2
        shift
    done
    printf 'vitni go stub\n' >"$out" && chmod +x "$out"
fi
SH
} >"$stubs/go"
cat >"$stubs/npm" <<'SH'
#!/bin/sh
printf 'npm %s (in %s)\n' "$*" "$(pwd)" >>"$STUB_LOG"
if [ "${1:-}" = run ]; then mkdir -p dist && printf 'cli stub\n' >dist/cli.js; fi
[ -n "${STUB_NPM_FAIL:-}" ] && exit 1
exit 0
SH
cat >"$stubs/node" <<'SH'
#!/bin/sh
exit 0
SH
cat >"$stubs/cargo" <<'SH'
#!/bin/sh
printf 'cargo %s\n' "$*" >>"$STUB_LOG"
[ -z "${STUB_GATE:-}" ] || : >"$STUB_GATE/rust-done"
echo "test result: ok. 3 passed; 0 failed; 0 ignored"
SH
# git: the real one; it logs the subcommand so a test can prove the scripts only read
cat >"$stubs/git" <<'SH'
#!/bin/sh
dir=.
[ "${1:-}" = -C ] && { dir=$2; shift 2; }
case ${1:-} in -c) shift 2 ;; esac
printf 'git %s\n' "${1:-}" >>"$STUB_GIT_LOG"
exec "$STUB_REAL_GIT" -C "$dir" "$@"
SH
chmod +x "$stubs"/*

gitlog=$tmp/git.log
run() { # STDIN-TEXT then arguments
    stdin=$1
    shift
    : >"$log"
    : >"$gitlog"
    (cd "$tmp" && printf '%s\n' "$stdin" | PATH="$stubs:$PATH" STUB_LOG="$log" STUB_GIT_LOG="$gitlog" STUB_REAL_GIT="$real_git" \
        STUB_REAL_UV="$real_uv" HANDSAL_VITNI_REPO="$tmp/vitni-origin" sh "$script" "$@") >"$tmp/out" 2>"$tmp/err"
    status=$?
}
PHRASE="sign production vectors"
refused() { # name: status 2, no tool run, a reason on stderr
    check "$1: refused with status 2" is_status 2
    check "$1: no tool was run" is_empty "$log"
    check "$1: it says why" test -s "$tmp/err"
}
reset_repo() {
    "$real_git" -C "$repo" reset -q --hard HEAD
    rm -rf "$repo/conformance/vectors/prod" "$repo/stray"
}

# --- the scripts exist; nothing in them commits -------------------------------------------------------------
for f in prodk.sh prodk-undo.sh final-proof.sh proof-lib.sh proof-verifiers.sh; do
    check "$f exists" test -f "$here/$f"
    for bad in "git commit" "git add" "git push" "git tag" "git reset" "git checkout" "git clean" "git stash" "sudo"; do
        check "$f does not run $bad" lacks_fixed "$bad" "$here/$f"
    done
    check "$f names no machine path" lacks_fixed "/Users/" "$here/$f"
    check "$f names no /tmp kit" lacks_fixed "/tmp/t72" "$here/$f"
    check "$f has no em-dash" lacks_fixed "$(printf '\342\200\224')" "$here/$f"
done
check "prodk.sh builds the Go verifier through the one build command" has_fixed "build-vitni.sh" "$here/prodk.sh"
check "prodk.sh holds no vitni build flag" lacks_fixed "-buildvcs" "$here/prodk.sh"
check "prodk.sh holds no go build" lacks_fixed "go build" "$here/prodk.sh"
# the verifiers of a run are built in one place, the one that also names where they are (proof-lib.sh)
check "proof-lib.sh builds the TypeScript verifier" has_fixed "npm ci" "$here/proof-lib.sh"
for f in prodk.sh proof-verifiers.sh final-proof.sh; do
    check "$f holds no verifier build of its own" lacks_fixed "npm ci" "$here/$f"
    check "$f checks out no vitni source of its own" lacks_fixed "build-vitni.sh\" --source" "$here/$f"
done

# --- the whole run ------------------------------------------------------------------------------------------
out1=$tmp/run1
run "$PHRASE" --task T8.6 "$out1"; true
check "a run exits 0 (err: $(tail -n 3 "$tmp/err" 2>/dev/null))" is_status 0
check "the six vectors are in the tree" same_text "$(ls "$repo/conformance/vectors/prod" | wc -l | tr -d ' ')" 6
check "the Go verifier was built by the command, for the machine's platform" has_fixed "go env GOOS" "$log"
check "the Go verifier is in the output directory" test -f "$out1/vitni/vitni-verify-go"
check "the TypeScript verifier was installed from the lock file" has_fixed "npm ci" "$log"
check "the TypeScript verifier was built in the pinned source" has "^npm run build (in $out1/vitni/src/ts)" "$log"
check "the pinned source is the vitni commit" same_text "$(git -C "$out1/vitni/src" rev-parse HEAD)" "$vitni_commit"
check "the signer got the Go verifier" has_fixed "--vitni-go $out1/vitni/vitni-verify-go" "$log"
check "the signer got the TypeScript verifier" has "make_prodk.py.*--vitni-ts .*node.* $out1/vitni/src/ts/dist/cli.js" "$log"
check "the staged harness ran the TypeScript verifier" has "run.py --vectors $out1/stage .*--vitni $stubs/node --vitni $out1/vitni/src/ts/dist/cli.js" "$log"
check "the final proof was run, after the proof of the installed files" has "unittest discover -s tools/tests" "$log"
check "the signer scans the conformance and spec trees" has_fixed "--scan-root $repo/conformance --scan-root $repo/spec" "$log"
check "the signer writes to a stage in the output directory" has_fixed "--out $out1/stage" "$log"
check "the report is in the output directory" test -f "$out1/evidence/prodk-evidence.json"
check "the bundle manifest was rewritten" has_fixed "manifest.py --write" "$log"
check "the evidence note is in the output directory" test -f "$out1/evidence/prodk-evidence.md"
check "the note names the task it was given" has "^task: T8.6$" "$out1/evidence/prodk-evidence.md"
check "the note holds the harness line of the run" has_fixed "6 vectors, 0 not passing" "$out1/evidence/prodk-evidence.md"
check "the note holds the final proof line of the run" has "RESULT: final proof passed" "$out1/evidence/prodk-evidence.md"
check "the note names the commit of the tree" has_fixed "$("$real_git" -C "$repo" rev-parse HEAD)" "$out1/evidence/prodk-evidence.md"
check "the note holds no earlier task" lacks_fixed "T7.2" "$out1/evidence/prodk-evidence.md"
check "the last line says the keys are destroyed" has "DONE. The production signing keys have been destroyed" "$tmp/out"
check "the order is: Go verifier, TypeScript verifier, proof before the draw, sign, harness over the stage, install" same_text \
    "$(before 'go version' 'npm ci' "$log" && before 'npm run build' 'unittest discover -s tools/tests' "$log" && before 'unittest discover -s tools/tests' 'make_prodk.py' "$log" && before 'make_prodk.py' 'conformance/run.py --vectors' "$log" && before 'conformance/run.py --vectors' 'manifest.py --write' "$log" && echo yes)" yes
check "the last catalog --final runs after the install" same_text \
    "$([ "$(last_line_of 'check_catalog.py --final' "$log")" -gt "$(line_of 'manifest.py --write' "$log")" ] && echo yes)" yes
check "the proof before the draw is in its own directory" test -s "$out1/proof-before/summary.txt"
check "the proof before the draw ran the whole list" has "^RESULT: final proof passed (before the PRODK run)" "$out1/proof-before/summary.txt"
check "the proof before the draw ran the tools suite" has "^tools-tests " "$out1/proof-before/summary.txt"
check "the proof after the draw is in OUT/proof" test -s "$out1/proof/summary.txt"
check "the proof after the draw ran the steps that read the drawn vectors only" same_text "$(step_names "$out1/proof")" "$(script_steps vec)"
check "the proof after the draw did not rerun the independent steps" lacks_fixed "tools-tests" "$out1/proof/summary.txt"
check "prodk.sh holds no copy of a final-proof step over the installed files" lacks_fixed "check_catalog.py --final" "$here/prodk.sh"
check "prodk.sh holds no second harness run over the installed files" lacks_fixed "harness-installed" "$here/prodk.sh"
check "prodk.sh runs the proof before the draw" has_fixed "final-proof.sh\" --before-prodk" "$here/prodk.sh"
check "prodk.sh runs the proof after the draw" has_fixed "final-proof.sh\" --after-draw" "$here/prodk.sh"
check "the proof before the draw is asked for before the confirmation" same_text \
    "$(before 'final-proof.sh" --before-prodk' 'sign production vectors' "$here/prodk.sh" && echo yes)" yes
check "the proof after the draw is asked for after the install" same_text \
    "$(before 'manifest.py --write' 'final-proof.sh" --after-draw' "$here/prodk.sh" && echo yes)" yes
check "the final proof ran with both verifiers" has_fixed "conformance/run.py --role checker" "$log"
check "it only read git of the repository (the one checkout is the vitni clone)" same_text \
    "$(sort -u "$gitlog" | grep -Ev '^git (rev-parse|status|ls-files|clone|checkout)$' | tr '\n' ' ')" ""
check "git was not asked to change anything" same_text "$(grep -Ec '^git (commit|add|push|tag|reset|clean|stash|rm|mv|merge|rebase|apply)$' "$gitlog")" 0
check "the tree has no tracked change but the manifest the stub rewrote" same_text "$("$real_git" -C "$repo" status --porcelain --untracked-files=no | wc -l | tr -d ' ')" 0

# without --task the note has no task row
reset_repo
out2=$tmp/run2
run "$PHRASE" "$out2"
check "a run without --task exits 0" is_status 0
check "the note has no task row" lacks_fixed "task:" "$out2/evidence/prodk-evidence.md"

# --- refusals: nothing runs ---------------------------------------------------------------------------------
reset_repo
run "$PHRASE"
refused "no argument"
run "$PHRASE" "$tmp/a" "$tmp/b"
refused "two directories"
run "$PHRASE" -x
refused "a directory that starts with a dash"
run "$PHRASE" --help
refused "--help"
run "$PHRASE" --task
refused "--task without a value"
run "$PHRASE" --task "T8.6; x" "$tmp/badtask"
refused "a task id with a shell character"
check "a refusal makes no directory" absent "$tmp/badtask"
run "$PHRASE" "$repo/out"
refused "an output directory inside the repository"
check "it says why" has_fixed "inside the repository" "$tmp/err"
check "nothing was made inside the repository" absent "$repo/out"
run "$PHRASE" "$repo/deeper/out"
refused "an output directory below a new directory inside the repository"
check "no directory was made for it" absent "$repo/deeper"
run "$PHRASE" "$repo"
refused "the repository itself"
run "$PHRASE" "$out1"
refused "an output directory of an earlier run"
check "the earlier run is named as the reason" has_fixed "earlier run" "$tmp/err"
check "the earlier note is untouched" test -f "$out1/evidence/prodk-evidence.md"
printf 'changed\n' >>"$repo/spec/MANIFEST.json"
run "$PHRASE" "$tmp/dirty"
refused "a tracked file changed"
check "a dirty tree makes no directory" absent "$tmp/dirty"
reset_repo
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
run "$PHRASE" "$tmp/signed"
refused "a production directory that already holds vectors"
check "it says the keys sign once" has_fixed "sign once" "$tmp/err"
check "the vectors are untouched" test -f "$repo/conformance/vectors/prod/x.json"
reset_repo
printf 'x\n' >"$repo/tools/stray.txt"
run "$PHRASE" "$tmp/stray"
refused "an untracked file among the inputs"
rm -f "$repo/tools/stray.txt"
printf 'x\n' >"$repo/.stray"
run "$PHRASE" "$tmp/okstray"
check "a stray file outside the inputs does not block" is_status 0
rm -f "$repo/.stray"
reset_repo

# --- stops before the keys exist ----------------------------------------------------------------------------
printf '{"pending": []}\n' >"$repo/conformance/vector-ids.json"
"$real_git" -C "$repo" commit -q -a -m "no pending id"
run "$PHRASE" "$tmp/pre0"
"$real_git" -C "$repo" reset -q --hard HEAD~1
check "with nothing pending the run stops" is_status 1
check "it says there is nothing to sign" has_fixed "nothing to sign" "$tmp/err"
check "and signs nothing" lacks_fixed "make_prodk.py" "$log"

STUB_BEFORE="1 holes, 6 pending"; export STUB_BEFORE
run "$PHRASE" "$tmp/pre1"
unset STUB_BEFORE
check "a catalog that is is not 0 holes stops the run" is_status 1
check "the stop says STOP" has_fixed "STOP" "$tmp/err"
check "nothing was signed" lacks_fixed "make_prodk.py" "$log"
check "no vector was installed" absent "$repo/conformance/vectors/prod"

run "not the phrase" "$tmp/pre2"
check "a wrong phrase stops the run with status 1" is_status 1
check "the whole proof ran before the confirmation" has_fixed "unittest discover -s tools/tests -t tools" "$log"
check "its summary is kept" has "^RESULT: final proof passed (before the PRODK run)" "$tmp/pre2/proof-before/summary.txt"
check "it says nothing was done" has_fixed "not confirmed; nothing was done" "$tmp/err"
check "a wrong phrase signs nothing" lacks_fixed "make_prodk.py" "$log"
run "" "$tmp/pre3"
check "an empty answer stops the run" is_status 1
check "an empty answer signs nothing" lacks_fixed "make_prodk.py" "$log"

STUB_FAIL_SCRIPT=tools/install/test-install.sh; export STUB_FAIL_SCRIPT
run "$PHRASE" "$tmp/pre5"
unset STUB_FAIL_SCRIPT
check "a step that fails before the draw stops the run with status 1" is_status 1
check "the failure is in the proof before the draw" has "^installer-tests .*not ok" "$tmp/pre5/proof-before/summary.txt"
check "a failing proof before the draw signs nothing" lacks_fixed "make_prodk.py" "$log"
check "a failing proof before the draw installs nothing" absent "$repo/conformance/vectors/prod"
check "it says nothing was signed" has_fixed "Nothing was signed" "$tmp/err"
reset_repo

STUB_NPM_FAIL=1; export STUB_NPM_FAIL
run "$PHRASE" "$tmp/pre4"
unset STUB_NPM_FAIL
check "a failing TypeScript build stops the run before the keys" is_status 1
check "a failing TypeScript build signs nothing" lacks_fixed "make_prodk.py" "$log"

# --- stops after the keys exist, before the install ---------------------------------------------------------
STUB_SIGN_FAIL=1; export STUB_SIGN_FAIL
run "$PHRASE" "$tmp/sign1"
unset STUB_SIGN_FAIL
check "a signing failure exits 1" is_status 1
check "a signing failure ran the signer" has_fixed "make_prodk.py" "$log"
check "a signing failure installs nothing" absent "$repo/conformance/vectors/prod"
check "a signing failure says no key exists" has_fixed "no key exists" "$tmp/err"
check "a signing failure writes no note" absent "$tmp/sign1/evidence/prodk-evidence.md"

STUB_HARNESS_FAIL=1; export STUB_HARNESS_FAIL
run "$PHRASE" "$tmp/stage1"
unset STUB_HARNESS_FAIL
check "a staged vector that does not pass exits 1" is_status 1
check "the signer ran" has_fixed "make_prodk.py" "$log"
check "the stage is removed" absent "$tmp/stage1/stage"
check "the report is removed" absent "$tmp/stage1/evidence/prodk-evidence.json"
check "nothing was installed" absent "$repo/conformance/vectors/prod"
check "the manifest was not rewritten" lacks_fixed "manifest.py --write" "$log"
check "it says the vectors were removed and no key exists" has_fixed "No key exists" "$tmp/err"

# --- stops after the install: the files stay, the owner is told to undo ------------------------------------
STUB_FINAL="0 holes, 3 pending"; export STUB_FINAL
run "$PHRASE" "$tmp/post1"
unset STUB_FINAL
check "a failing proof after the install exits 1" is_status 1
check "the six vectors are still in the tree" same_text "$(ls "$repo/conformance/vectors/prod" | wc -l | tr -d ' ')" 6
check "it says not to commit" has_fixed "Do not commit" "$tmp/err"
check "it names the undo script" has_fixed "prodk-undo.sh" "$tmp/err"
check "no note was written" absent "$tmp/post1/evidence/prodk-evidence.md"
check "the failure is on the catalog line of the proof after the draw" has "^catalog-final .*not ok" "$tmp/post1/proof/summary.txt"
check "the proof after the draw did not rerun the independent steps" lacks_fixed "tools-tests" "$tmp/post1/proof/summary.txt"
reset_repo

# an independent step that would fail is not run after the draw: it ran before it, on the same tree
STUB_FAIL_SCRIPT=tools/install/test-install.sh; export STUB_FAIL_SCRIPT
run "$PHRASE" "$tmp/post2"
unset STUB_FAIL_SCRIPT
check "an independent failure is caught before the draw (exit 1)" is_status 1
check "an independent failure leaves no vector in the tree" absent "$repo/conformance/vectors/prod"
check "an independent failure writes no note" absent "$tmp/post2/evidence/prodk-evidence.md"
reset_repo

# --- the undo script ----------------------------------------------------------------------------------------
undo=$repo/tools/release/prodk-undo.sh
undo_run() {
    : >"$log"
    (cd "$tmp" && PATH="$stubs:$PATH" STUB_LOG="$log" STUB_GIT_LOG="$gitlog" STUB_REAL_GIT="$real_git" STUB_REAL_UV="$real_uv" sh "$undo" "$@") >"$tmp/out" 2>"$tmp/err"
    status=$?
}
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
undo_run
check "undo exits 0" is_status 0
check "undo removes the production vectors" absent "$repo/conformance/vectors/prod"
check "undo rewrites the manifest" has_fixed "manifest.py --write" "$log"
check "undo prints the catalog line" has_fixed "0 holes, 8 pending" "$tmp/out"
undo_run
check "undo with nothing to undo exits 0 and says so" is_status 0
check "undo with nothing to undo says so" has_fixed "nothing to undo" "$tmp/out"
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
"$real_git" -C "$repo" add conformance/vectors/prod && "$real_git" -C "$repo" commit -q -m "committed vectors"
undo_run
check "undo refuses vectors that are committed" is_status 2
check "undo leaves committed vectors" test -f "$repo/conformance/vectors/prod/x.json"
check "undo runs nothing when it refuses" is_empty "$log"
check "undo says why" has_fixed "committed" "$tmp/err"
undo_run extra
check "undo takes no argument" is_status 2
"$real_git" -C "$repo" reset -q --hard HEAD~1
rm -rf "$repo/conformance/vectors/prod"

# --- the final proof on its own -----------------------------------------------------------------------------
proof_run() { # arguments of final-proof.sh
    : >"$log"
    (cd "$tmp" && PATH="$stubs:$PATH" STUB_LOG="$log" STUB_GIT_LOG="$gitlog" STUB_REAL_GIT="$real_git" STUB_REAL_UV="$real_uv" \
        sh "$repo/tools/release/final-proof.sh" "$@") >"$tmp/out" 2>"$tmp/err"
    status=$?
}
mkproof() { # DIR: an output directory the way prodk.sh leaves it
    mkdir -p "$1/vitni/src/ts/dist" && : >"$1/vitni/vitni-verify-go" && chmod +x "$1/vitni/vitni-verify-go"
    : >"$1/vitni/src/ts/dist/cli.js"
}
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
mkproof "$tmp/fp1"
proof_run "$tmp/fp1"
check "the final proof exits 0 (out: $(tail -n 3 "$tmp/out" 2>/dev/null))" is_status 0
check "the last line says it passed" has "^RESULT: final proof passed (after the PRODK run), commit " "$tmp/out"
for step in tools-tests throwaway-tests checker-tests conformance-tests gen-tests generate-check manifest-check repin-check catalog-final \
    catalog harness-checker harness-checker-tags swift-tests harness-signer-swift harness-signer-swift-tags rust-core-tests harness-signer-rust harness-signer-rust-tags ffi-bridge-tests installer-tests installer-linux-tests \
    release-macos-tests release-linux-tests release-vitni-tests release-gate-tests release-rescan-tests prodk-script-tests release-hashes-twice release-swift-twice; do
    check "the final proof runs $step" has "^$step " "$tmp/out"
done
check "each step has its own log" nonempty_step_log "$tmp/fp1/proof" tools-tests
check "the throwaway suite runs in its own project" has_fixed 'uv run --project tools/throwaway python -I -m unittest discover -s tools/throwaway/tests -t tools/throwaway' "$log"
check "the throwaway suite runs after the Swift build that leaves its software signer" before 'swift-tests ' 'throwaway-tests ' "$tmp/fp1/proof/summary.txt"
check "the throwaway suite has its own log" nonempty_step_log "$tmp/fp1/proof" throwaway-tests
check "the harness runs with both verifiers" has_fixed "--vitni $tmp/fp1/vitni/vitni-verify-go" "$log"
check "the tag run of the checker harness reads the tags of the catalog" has "run.py --role checker --tags --impl" "$log"
check "the tag run of the Swift signer reads the tags of the catalog" has "run.py --role signer --tags --impl .*apple/.build/debug/handsal-sign-conformance" "$log"
check "the tag run of the Rust signer reads the tags of the catalog" has "run.py --role signer --tags --impl .*windows/target/debug/handsal-sign-conformance" "$log"
check "the tests of the signer bridge run, those of every package of its workspace" has_fixed "cargo test --manifest-path signer/ffi/Cargo.toml --workspace" "$log"
check "the harness runs with the TypeScript verifier" has_fixed "$tmp/fp1/vitni/src/ts/dist/cli.js" "$log"
check "the tests of the re-scan of published releases run" has_fixed "tools/release/test-rescan-published.sh ran" "$tmp/fp1/proof/"[0-9][0-9]-release-rescan-tests.log
check "the final proof changes nothing in the tree" same_text "$("$real_git" -C "$repo" status --porcelain --untracked-files=no | wc -l | tr -d ' ')" 0

# --- every step names its phase; the phase decides what runs when -------------------------------------------
check "every step names its phase (indep or vec)" same_text \
    "$(grep -Ec '^ *(step|step_last|step_harness|missing) ' "$here/final-proof.sh")" \
    "$(grep -Ec '^ *(step|step_last|step_harness|missing) (indep|vec) ' "$here/final-proof.sh")"
check "the full run ran every step the script defines, in order" same_text "$(step_names "$tmp/fp1/proof")" "$(script_steps 'indep|vec')"
check "no step of phase indep names the production vectors or the bundle manifest" same_text \
    "$(grep -E '^ *(step|step_last|step_harness) indep ' "$here/final-proof.sh" | grep -Ec 'vectors/prod|manifest\.py|check_catalog|repin\.py')" 0
check "the harness over the default vector directory (it walks the prod files) is of phase vec" same_text \
    "$(grep -E 'run\.py --role (checker|signer) --impl' "$here/final-proof.sh" | grep -Ec '^ *(step|step_last|step_harness) indep ')" 0
check "every summary line ends with the seconds of the step" same_text \
    "$(step_names "$tmp/fp1/proof" | wc -l | tr -d ' ')" "$(grep -Ec '(^| )[0-9]+s$' "$tmp/fp1/proof/summary.txt")"

# --- independent steps run side by side; the summary is in the order of the script ---------------------------
# The stand-ins hold the first step of the list until the Rust step, near its end, has run, and the Swift build until
# the unit suites are done: a run that does one step after the other stops on its 30 second limit, and a throwaway
# suite that does not wait for the Swift build fails its own stand-in.
gate=$tmp/gate
mkdir -p "$gate"
mkproof "$tmp/fpg"
STUB_GATE=$gate; export STUB_GATE
proof_run "$tmp/fpg"
unset STUB_GATE
check "steps that wait for a later step still pass: the run is concurrent (out: $(tail -n 3 "$tmp/out" 2>/dev/null))" is_status 0
check "the summary lists the steps in the order of the script although the first one finished last" same_text \
    "$(step_names "$tmp/fpg/proof")" "$(script_steps 'indep|vec')"
check "what the run prints is the summary, in the same order" same_text \
    "$(grep -E '^[a-z0-9-]+ +(rc=|MISSING)' "$tmp/out" | cut -d' ' -f1)" "$(step_names "$tmp/fpg/proof")"
check "the throwaway suite ran after the Swift build under concurrency" test -e "$gate/swift-done"
check "the first step has the first log and the last step the last" same_text \
    "$(ls "$tmp/fpg/proof" | grep -E '^[0-9][0-9]-.*\.log$' | sed -n '1p;$p' | tr '\n' ' ')" \
    "01-tools-tests.log $(printf '%02d' "$(script_steps 'indep|vec' | wc -l | tr -d ' ')")-release-swift-twice.log "
mkproof "$tmp/fps"
FINAL_PROOF_JOBS=1; export FINAL_PROOF_JOBS
proof_run "$tmp/fps"
unset FINAL_PROOF_JOBS
check "with one job the steps run one after the other and the summary is the same" same_text \
    "$(step_names "$tmp/fps/proof")" "$(step_names "$tmp/fpg/proof")"
mkproof "$tmp/fpf"
STUB_FAIL_SCRIPT=tools/install/test-install.sh; export STUB_FAIL_SCRIPT
proof_run "$tmp/fpf"
unset STUB_FAIL_SCRIPT
check "a step that fails beside the others fails the run" is_status 1
check "and it keeps its log" nonempty_step_log "$tmp/fpf/proof" installer-tests
check "and every other step still ran and reported" same_text "$(step_names "$tmp/fpf/proof")" "$(script_steps 'indep|vec')"

rm -rf "$repo/conformance/vectors/prod"
mkproof "$tmp/fpb"
proof_run --before-prodk "$tmp/fpb"
check "before the draw the proof is of the whole list" same_text "$(step_names "$tmp/fpb/proof-before")" "$(script_steps 'indep|vec')"
check "before the draw the proof is in OUT/proof-before" test -s "$tmp/fpb/proof-before/summary.txt"
check "before the draw nothing is made in OUT/proof" absent "$tmp/fpb/proof"
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
proof_run --after-draw "$tmp/fpb"
check "one output directory takes the proof before the draw and the proof after it (out: $(tail -n 3 "$tmp/out" 2>/dev/null))" is_status 0
check "after the draw the proof is the steps of phase vec, in order" same_text "$(step_names "$tmp/fpb/proof")" "$(script_steps vec)"
check "after the draw the last line says what it covered" has "^RESULT: final proof passed (after the PRODK run, the steps that read the drawn vectors" "$tmp/out"
check "after the draw no independent command ran" same_text \
    "$(grep -Ec 'unittest discover -s (tools/tests -t tools|checker|conformance/tests|conformance/vectors/_gen/tests -t conformance/vectors/_gen)$|generate.py|--tags|^cargo' "$log")" 0
check "after the draw the harness ran over the drawn vectors" has "run.py --role checker --impl" "$log"
check "after the draw the files that read the drawn vectors are tested again" has "unittest discover -s tools/tests -t tools -p test_catalog.py" "$log"
proof_run --after-draw "$tmp/fpb"
check "a second proof after the draw in the same directory is refused" is_status 2
proof_run --before-prodk "$tmp/fpb"
check "a second proof before the draw in the same directory is refused" is_status 2
mkproof "$tmp/fpa"
STUB_FAIL_SCRIPT=tools/install/test-install.sh; export STUB_FAIL_SCRIPT
proof_run --after-draw "$tmp/fpa"
unset STUB_FAIL_SCRIPT
check "after the draw a script that only an independent step runs is not run" is_status 0
mkproof "$tmp/fpc"
STUB_FINAL="0 holes, 2 pending"; export STUB_FINAL
proof_run --after-draw "$tmp/fpc"
unset STUB_FINAL
check "after the draw a step of phase vec still fails the proof" is_status 1
check "and the line says which" has "^catalog-final .*not ok" "$tmp/out"
proof_run --after-draw
check "--after-draw alone is refused" is_status 2
proof_run --before-prodk --after-draw "$tmp/fpd"
check "both flags are refused" is_status 2
rm -rf "$repo/conformance/vectors/prod"

mkproof "$tmp/fp2"
STUB_HARNESS_ALL_FAIL=1; export STUB_HARNESS_ALL_FAIL
proof_run "$tmp/fp2"
unset STUB_HARNESS_ALL_FAIL
check "a harness that does not pass fails the proof" is_status 1
check "the failure is on the harness line" has "^harness-checker .*not ok" "$tmp/out"
check "the last line says a step failed" has "^RESULT: [0-9][0-9]* step(s) failed" "$tmp/out"

for tagstep in harness-checker-tags harness-signer-swift-tags harness-signer-rust-tags; do
    mkproof "$tmp/fpt-$tagstep"
    STUB_TAGS_FAIL=1; export STUB_TAGS_FAIL
    proof_run "$tmp/fpt-$tagstep"
    unset STUB_TAGS_FAIL
    check "a tag run that does not exit 0 fails the proof ($tagstep)" is_status 1
    check "the failure is on the $tagstep line" has "^$tagstep .*not ok" "$tmp/out"
done

mkproof "$tmp/fp3"
STUB_FAIL_SCRIPT=tools/install/test-install-linux.sh; export STUB_FAIL_SCRIPT
proof_run "$tmp/fp3"
unset STUB_FAIL_SCRIPT
check "a failing script fails the proof" is_status 1
check "the failure is on the installer line" has "^installer-linux-tests .*not ok" "$tmp/out"

mkproof "$tmp/fp4"
STUB_FINAL="0 holes, 2 pending"; export STUB_FINAL
proof_run "$tmp/fp4"
unset STUB_FINAL
check "a catalog that is not 0 holes, 0 pending fails the proof after the run" is_status 1
check "the failure is on the catalog line" has "^catalog-final .*not ok" "$tmp/out"

rm -rf "$repo/conformance/vectors/prod"
mkproof "$tmp/fp5"
proof_run --before-prodk "$tmp/fp5"
check "before the run the catalog must show the six holes" is_status 0
check "before the run the last line says so" has "^RESULT: final proof passed (before the PRODK run), commit " "$tmp/out"

# the number of holes before the run is the number of pending ids, read from the catalog source, not a literal
printf '{"pending": ["a", "b", "c"]}\n' >"$repo/conformance/vector-ids.json"
mkproof "$tmp/fp6"
STUB_HOLES=3; export STUB_HOLES
proof_run --before-prodk "$tmp/fp6"
unset STUB_HOLES
check "with three pending ids the tag check before the run expects 3 holes" is_status 0
check "and says so" has_fixed "3 holes, 0 pending" "$tmp/out"
mkproof "$tmp/fp7"
proof_run --before-prodk "$tmp/fp7"
check "with three pending ids and six holes it fails" is_status 1
"$real_git" -C "$repo" checkout -q -- conformance/vector-ids.json
proof_run "$tmp/fp1"
check "an output directory with a proof of an earlier run is refused" is_status 2
check "an earlier proof is named" has_fixed "earlier run" "$tmp/err"
check "an earlier proof ran nothing" is_empty "$log"
proof_run
check "no argument is refused" is_status 2
proof_run "$tmp/nowhere"
check "an output directory without the verifiers is refused" is_status 2
check "a missing output directory ran nothing" is_empty "$log"
proof_run -x
check "a dash argument is refused" is_status 2
proof_run --before-prodk
check "--before-prodk alone is refused" is_status 2
reset_repo

# --- the verifiers alone, for a release that runs no key ceremony -------------------------------------------
script=$repo/tools/release/proof-verifiers.sh
pv=$tmp/pv1
run "" "$pv"
check "the verifiers alone exit 0 (err: $(tail -n 3 "$tmp/err" 2>/dev/null))" is_status 0
check "the Go verifier is built for the machine's platform" has_fixed "go env GOOS" "$log"
check "the Go verifier is in the output directory" test -x "$pv/vitni/vitni-verify-go"
check "the TypeScript verifier is in the output directory" test -f "$pv/vitni/src/ts/dist/cli.js"
check "the TypeScript verifier was installed from the lock file" has "^npm ci .*(in $pv/vitni/src/ts)" "$log"
check "the TypeScript verifier was built in the pinned source" has "^npm run build (in $pv/vitni/src/ts)" "$log"
check "the pinned source is the vitni commit" same_text "$(git -C "$pv/vitni/src" rev-parse HEAD)" "$vitni_commit"
check "the build logs are in the output directory" test -s "$pv/logs/vitni-go.log"
check "the verifiers alone sign nothing" lacks_fixed "make_prodk.py" "$log"
check "the verifiers alone ask for no confirmation" lacks_fixed "sign production vectors" "$tmp/out"
check "the verifiers alone install nothing" absent "$repo/conformance/vectors/prod"
check "the verifiers alone make no stage and no evidence" same_text "$(ls "$pv" | tr '\n' ' ')" "logs vitni "
check "they say what they built" has_fixed "TypeScript  " "$tmp/out"
check "the verifiers alone change nothing in the tree" same_text "$("$real_git" -C "$repo" status --porcelain | wc -l | tr -d ' ')" 0
mkdir -p "$repo/conformance/vectors/prod" && printf '{}\n' >"$repo/conformance/vectors/prod/x.json"
proof_run "$pv"
check "the final proof accepts the directory the verifiers alone made (out: $(tail -n 3 "$tmp/out" 2>/dev/null))" is_status 0
rm -rf "$repo/conformance/vectors/prod"
run ""
refused "the verifiers alone: no argument"
run "" "$tmp/pva" "$tmp/pvb"
refused "the verifiers alone: two directories"
run "" -x
refused "the verifiers alone: a directory that starts with a dash"
run "" "$repo/out"
refused "the verifiers alone: an output directory inside the repository"
check "the verifiers alone make nothing inside the repository" absent "$repo/out"
run "" "$pv"
refused "the verifiers alone: an output directory of an earlier run"
check "the verifiers alone name the earlier run" has_fixed "earlier run" "$tmp/err"
printf 'changed\n' >>"$repo/tools/release/vitni-commit"
run "" "$tmp/pvdirty"
refused "the verifiers alone: a tracked file changed (the pin of the source)"
check "a dirty tree makes no directory for the verifiers" absent "$tmp/pvdirty"
reset_repo
STUB_NPM_FAIL=1; export STUB_NPM_FAIL
run "" "$tmp/pvnpm"
unset STUB_NPM_FAIL
check "a failing TypeScript build stops the verifiers alone with status 1" is_status 1
check "it says STOP and where the log is" has_fixed "STOP: the TypeScript verifier did not build; see $tmp/pvnpm/logs/vitni-ts.log" "$tmp/err"
reset_repo

printf '%s checks, %s failed\n' "$checks" "$failures"
[ "$failures" = 0 ]
