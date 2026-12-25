#!/usr/bin/env bash
# The CLAUDE.md §2 verification loop: the eight commands exactly as written, run as a gate.
#
#   scripts/loop.sh                    run on the working tree; on success, stamp its content
#   scripts/loop.sh --tree TREE-ISH    run on that tree, exported to a scratch copy (what a commit
#                                      or a push holds, when it differs from the working tree)
#   scripts/loop.sh --check TREE       exit 0 if TREE has a passing run, 1 if not (runs nothing)
#   scripts/loop.sh --worktree-tree    print the working tree's content as a git tree id
#
# A passing run is stamped in <git dir>/pep-loop/<tree>.ok, keyed by the git tree id of exactly
# what was tested, so the same content is not tested twice. .githooks/pre-commit and pre-push
# refuse a commit or a push whose tree has no stamp, and run the loop first when it has none.
# Every step runs, even after a failure, so one run shows everything that is wrong.
set -uo pipefail

repo=$(git rev-parse --show-toplevel) || exit 2
common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir) || exit 2
index=$(git -C "$repo" rev-parse --path-format=absolute --git-path index) || exit 2
stamps=$common/pep-loop
mkdir -p "$stamps"
# A hook runs with git's own variables set; the loop and its trees must not inherit them.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX

worktree_tree() {
    local idx=$stamps/index.$$
    rm -f "$idx"
    cp "$index" "$idx" 2>/dev/null || true
    GIT_INDEX_FILE=$idx git -C "$repo" add -A >/dev/null 2>&1 &&
        GIT_INDEX_FILE=$idx git -C "$repo" write-tree
    local rc=$?
    rm -f "$idx"
    return $rc
}

STEPS=(
    "cargo fmt --check"
    "cargo clippy --all-targets -- -D warnings"
    "cargo test -- --nocapture"
    "cargo clippy --all-targets --features lenient-numbers -- -D warnings && cargo test --features lenient-numbers"
    "cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings"
    "cargo deny check"
    "PEP_SECRETS_DIR=/nonexistent docker compose config --quiet"
    "cargo test --release --test rv5_attacks -- --ignored --nocapture --test-threads=1"
)

run_steps() {   # $1: the directory to test in; $2: the log
    local dir=$1 log=$2 rc=0 i start
    export CARGO_TARGET_DIR="$HOME/.cargo-target/pep-sidecar" RUSTFLAGS='-D warnings' CARGO_TERM_COLOR=never
    # Every checkout of the crate builds into that one directory, and cargo hashes a path package
    # relative to its root, so two checkouts build the same artifacts and cargo tells them apart
    # only by mtime. Touch every Rust source here, so this run builds this tree and never runs
    # another checkout's newer build (R-24, FG-15). Without the touch, no step runs.
    if ! find "$dir" \( -name target -o -name .git \) -prune -o -type f -name '*.rs' -exec touch -- {} +; then
        echo "loop: the sources could not be touched, so cargo could run another checkout's build; nothing ran"
        return 1
    fi
    for i in "${!STEPS[@]}"; do
        start=$SECONDS
        printf '\n=== %d/8: %s\n' $((i + 1)) "${STEPS[$i]}" >>"$log"
        if (cd "$dir" && bash -c "${STEPS[$i]}") </dev/null >>"$log" 2>&1; then
            printf 'loop %d/8 ok      %5ds  %s\n' $((i + 1)) $((SECONDS - start)) "${STEPS[$i]}"
        else
            rc=1
            printf 'loop %d/8 FAILED  %5ds  %s\n' $((i + 1)) $((SECONDS - start)) "${STEPS[$i]}"
        fi
    done
    return $rc
}

mode=worktree
case "${1:-}" in
    --check) [ -n "${2:-}" ] && [ -f "$stamps/$2.ok" ]; exit $? ;;
    --worktree-tree) worktree_tree; exit $? ;;
    --tree) tree=$(git -C "$repo" rev-parse --verify "${2:-}^{tree}") || exit 2; mode=export ;;
    "") tree=$(worktree_tree) || exit 2 ;;
    *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac

exec 9>"$stamps/lock"
if ! flock -n 9; then
    echo "loop: another loop is running in this clone; waiting for it" >&2
    flock 9
fi
if [ -f "$stamps/$tree.ok" ]; then
    echo "loop: tree $tree already passed: $(head -1 "$stamps/$tree.ok")"
    exit 0
fi

dir=$repo
if [ "$mode" = export ]; then
    dir=$HOME/.cache/pep-loop/tree
    case $dir in "$HOME"/.cache/pep-loop/*) rm -r -f -- "$dir" ;; esac
    mkdir -p "$dir" && git -C "$repo" archive "$tree" | tar -x -C "$dir" || exit 2
fi
log=$stamps/$tree.log
: >"$log"
echo "loop: testing tree $tree ($mode), log $log"
started=$SECONDS
run_steps "$dir" "$log"
rc=$?
if [ $rc -eq 0 ] && [ "$mode" = worktree ] && [ "$(worktree_tree)" != "$tree" ]; then
    echo "loop: all 8 passed, but the working tree changed during the run, so nothing was stamped; run it again"
    exit 1
fi
if [ $rc -eq 0 ]; then
    printf '%s, 8 of 8 green in %ds (%s)\n' "$(date -Iseconds)" $((SECONDS - started)) "$mode" >"$stamps/$tree.ok"
    echo "loop: 8 of 8 green in $((SECONDS - started))s; stamped tree $tree"
else
    echo "loop: FAILED; the log is $log"
fi
exit $rc
