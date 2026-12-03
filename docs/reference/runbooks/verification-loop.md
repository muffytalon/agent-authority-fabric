# Runbook: the verification loop (L3)

CLAUDE.md §2's eight commands, after every edit. A task is done only when all eight pass with zero warnings.

```bash
cd /home/fletchling/src/agent-authority-fabric      # the WSL clone; never the OneDrive one
export CARGO_TARGET_DIR=$HOME/.cargo-target/pep-sidecar RUSTFLAGS='-D warnings'
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo clippy --all-targets --features lenient-numbers -- -D warnings && cargo test --features lenient-numbers
cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings
cargo deny check
PEP_SECRETS_DIR=/nonexistent docker compose config --quiet
cargo test --release --test rv5_attacks -- --ignored --nocapture --test-threads=1
```

## Run it, and the gate
`scripts/loop.sh` runs the eight in order, every one even after a failure, prints `loop N/8 ok|FAILED` with seconds, and logs to `.git/pep-loop/<tree>.log`. A pass is stamped in `.git/pep-loop/<tree>.ok`, keyed by the git tree id of what was tested, so the same content is never tested twice. Run it in the background and wait on its exit (FG-6). A pass with warm caches takes about 4 minutes, and a cold one about 10.

- `scripts/loop.sh`: the working tree.
- `scripts/loop.sh --tree $(git write-tree)`: only what is staged, exported on its own. Use it when committing a subset.
- `scripts/loop.sh --tree HEAD`: a commit, before pushing it.

Every checkout shares the target dir, and cargo tells checkouts apart only by mtime, so the loop first touches every Rust source of the tree it tests; cargo run by hand in a second checkout needs the same touch (R-24, FG-15).

Every commit and push is gated. `.githooks/pre-commit` refuses a commit whose staged tree has no stamp, and `.githooks/pre-push` refuses a push whose tip tree has none; each runs the loop first if needed. The project's SessionStart hook sets `core.hooksPath` to `.githooks`. `.claude/hooks/loop_guard.py` refuses `--no-verify`, `commit -n` and any other `core.hooksPath`, and stops an unchecked commit or push before it starts, because the hook's loop would outlast a Bash call's timeout.

## When a step fails
| Step | Usual cause |
|---|---|
| fmt | Run `cargo fmt`, then check the diff covers only your files |
| clippy | `missing_docs` on a new public item, an indexing or arithmetic lint, or a `#[cfg(test)]` module missing the lint header from CLAUDE.md §3 |
| test | An e2e timing check under load. Look for warm threads or a busy machine before you touch a threshold (P-2, P-5) |
| deny | A new advisory; `deny.toml` holds the policy |
| compose config | `compose.yaml` syntax, or a missing `${...:?}` variable |
| rv5_attacks | It must run `--release` and single-threaded |

After a pin in `Cargo.toml` changes, update `reports/Dependency unsafe record.md`.
