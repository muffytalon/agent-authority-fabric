# CLAUDE.md §2: Mandatory Verification Loop (Run After Every Edit)

`cargo` is not installed on Windows; run all `cargo` commands inside WSL2 (`wsl.exe`, or directly when the session already runs in WSL) with `CARGO_TARGET_DIR=$HOME/.cargo-target/pep-sidecar` and `RUSTFLAGS='-D warnings'`.
Never declare a task complete until all eight commands pass with zero warnings:
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo clippy --all-targets --features lenient-numbers -- -D warnings && cargo test --features lenient-numbers
cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings
cargo deny check
PEP_SECRETS_DIR=/nonexistent docker compose config --quiet
cargo test --release --test rv5_attacks -- --ignored --nocapture --test-threads=1
```
`cargo deny check` applies `deny.toml` (advisories, licences, bans, sources) and needs `cargo-deny` installed in WSL (`cargo install --locked cargo-deny`); its advisories check fetches the RustSec database. When a pin in `Cargo.toml` changes, also update `reports/Dependency unsafe record.md`.
The loop is a gate, not a habit. Run the eight commands exactly as written: plain `cargo test` and the lenient-numbers pair both run, and neither stands in for the other. Issue `git commit` only in a turn after all eight results are back and green, never in the same batch as the loop. A commit that touches no Rust still needs the loop if Rust changed since its last full pass. An edit made through Bash skips the PostToolUse `cargo check` hook; the project's Stop hook re-checks any changed `.rs` file before the turn ends.
`scripts/loop.sh` runs the eight and stamps the exact tree it tested (`--tree TREE-ISH` tests a staged tree or a commit on its own). Git's `.githooks/pre-commit` and `pre-push`, installed as `core.hooksPath` by the project's SessionStart hook, refuse every commit and push whose tree has no passing run, and run the loop first when it has none. Never bypass them (`--no-verify`, `commit -n`, another `core.hooksPath`); a PreToolUse hook refuses all three and stops an unchecked commit or push before it starts.
