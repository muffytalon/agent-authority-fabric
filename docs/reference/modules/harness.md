# Harness: `src/stubs/`, `src/bin/`, `tests/`, `compose/` (L2)

## Stand-ins compiled into the crate
| File | Role |
|---|---|
| `src/stubs/broker.rs` | The Gate 1 broker (see [upstream.md](upstream.md)) |
| `src/stubs/tool.rs` | A stub tool server; `status` drives the broker's outcome |
| `src/stubs/drift.rs` | G2's rug pulls (`:20`) |
| `src/stubs/oracle.rs` | The bypass oracle: `judge` (`:226`) and `Expect` (`:26`: `deny`, `allow:N`, `any`) |
| `src/testkit.rs` | A whole PEP for unit tests |

These ship in the library. Only the test images copy the test binaries (`Dockerfile`, RV4 #20).

## Binaries
`pep-sidecar` (`src/main.rs`), `pepctl` (lockfile signing), and the test-only `stub-agent`, `stub-operator`, `stub-broker`, `stub-broker-capture`, `stub-injector`, `stub-load` (the G4 generator; `Slots` at `src/bin/stub-load.rs:48`), `stub-oracle` and `stub-tool`.

## Rust test suites
| Suite | What it runs | Notes |
|---|---|---|
| unit tests | Each module's `#[cfg(test)]` | Some peercred tests need root; CI runs them as root |
| `tests/e2e.rs` | Real binaries over temp-directory sockets (`impl World`, `:154`) | All one uid (FG-12). `warm_threads` is 2. `oracle_join` (`:716`) uses `jws_at` |
| `tests/rv5_attacks.rs` | 24 attacks | `--ignored --test-threads=1`, loop step 8 |
| `tests/rv5_fuzz.rs` | Randomized parser checks | — |

## Compose suites
| Script | Gate or check | Key places |
|---|---|---|
| `compose/check.py` | Step 8: volumes, C-POSTURE, flows, the oracle join | `check_join` (`:563`); `JWS` regex (twin of `jws_at`) |
| `compose/kit.py` | G1 attacks and G3 replays | `attack` (`:320`), `run_test` (`:327`), `controls` (`:385`), `g3_proofs` (`:1425`), `next_poll` (`:1477`), `boot_second_proofs` (`:1493`), `PER_CLASS` (`:58`, R-11) |
| `compose/checks.py` | §3's 79 checks | — |
| `compose/mutations.py` | G2 | `MUTATIONS` (`:287`) |
| `compose/sabotage.py` | P-3 proofs for C-ENG and C-OUT | `SWITCHES` (`:63`), `KIT_SWITCHES` (`:209`), `RUNS` (`:250`); R-05 |
| `compose/latency.py` | G4 | `EARLIER_RUNS` (`:54`, R-04); `main` (`:167`) |
| `compose/conformance.py` | The MCP conformance suite | — |
| `compose/gate1.py` | Runs everything and records provenance | `:33` |
| `compose/make-config.py`, `make-seccomp.py` | Generate `config/` and the seccomp profile | CI checks that `config/` matches the generator |
