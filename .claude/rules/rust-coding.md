# CLAUDE.md §3: Strict Rust & Clippy Coding Rules (NEVER Violate)

Cargo.toml enforces [lints.rust] and [lints.clippy] with -D warnings. Do NOT weaken or remove lints in Cargo.toml, and never add #[allow(...)] or #[expect(...)] in library code without explicit approval and a documented reason.

- **Zero Unsafe (unsafe_code = "forbid"):** Never use unsafe blocks. Use safe nix 0.31.3 wrappers (AsFd, OwnedFd) for all Unix socket operations.
- **100% Public Documentation (missing_docs = "warn" + -D warnings):** Every pub module, struct, struct field, enum, enum variant, trait, type alias, const, and function MUST have a /// rustdoc comment.
- **Zero Indexing (indexing_slicing = "deny"):** Never write slice[i] or &slice[a..b] in library code. Always use .get(i) or .get(a..b) with explicit error handling.
- **Zero Unchecked Arithmetic (arithmetic_side_effects = "deny"):** Never use +, -, *, /, +=, or -= on integers in library code. Require checked_* (with None meaning deny) for all amounts, budgets, counters, and IDs. Allow saturating_* or wrapping_* math only where the result cannot affect a policy decision, accompanied by a comment explaining why.
- **Zero Panics or Unwraps (unwrap_used = "deny", panic = "deny"):** Never use .unwrap(), .expect(), panic!(), todo!(), or unimplemented!() in library code. Return typed Result<T, JcsError | PepError | PeerError | PolicyError | StoreError>.
- **Unit Test Lint Attribute (F-02):** Because --all-targets lints unit tests and assert_eq! expands to a panic branch, EVERY #[cfg(test)] module MUST start with:

```rust
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests { ... }
```

- **No Default on Policy Types:** Never derive or implement Default on Budget, Limits, or policy structs. Use explicit constructors like Budget::empty().
- **Binaries (print_stdout, print_stderr and exit = "deny"):** Log with writeln! to a locked stderr handle and return std::process::ExitCode from main; print_stdout, print_stderr and exit stay denied. Never log raw tokens, proofs, keys or credentials.
