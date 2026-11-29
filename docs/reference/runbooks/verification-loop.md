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

## Run it unattended
Write a script that runs each step and records `name exit N` in a summary file, and run it in the background. The summary is what you wait on (FG-6). A full pass takes about 10 minutes on this machine.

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
