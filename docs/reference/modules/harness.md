# Harness: `src/stubs/`, `src/bin/`, `tests/`, `compose/` (L2)

## Stand-ins compiled into the crate
| File | Role |
|---|---|
| `src/stubs/broker.rs` | The Gate 1 broker (see [upstream.md](upstream.md)) |
| `src/stubs/tool.rs` | A stub tool server; `status` drives the broker's outcome. `payments/void` (`VOID_METHOD`, `:46`) voids a payment by its key, durably and for good |
| `src/stubs/drift.rs` | G2's rug pulls (`:20`) |
| `src/stubs/oracle.rs` | The bypass oracle: `judge` (`:225`) and `Expect` (`:26`: `deny`, `allow:N`, `any`) |
| `src/testkit.rs` | A whole PEP for unit tests |

These ship in the library. Only the test images copy the test binaries (`Dockerfile`, RV4 #20).

## Binaries
`pep-sidecar` (`src/main.rs`), `pepctl` (lockfile signing), and the test-only `stub-agent`, `stub-operator`, `stub-broker`, `stub-broker-capture`, `stub-injector`, `stub-load` (the G4 generator; `Slots` at `src/bin/stub-load.rs:48`), `stub-oracle` and `stub-tool`.

## Rust test suites
| Suite | What it runs | Notes |
|---|---|---|
| unit tests | Each module's `#[cfg(test)]` | Some peercred tests need root; CI runs them as root |
| `tests/e2e.rs` | Real binaries over temp-directory sockets (`impl World`, `:154`) | All one uid (FG-12). `warm_threads` is 2. `oracle_join` (`:719`) uses `jws_at` |
| `tests/rv5_attacks.rs` | 24 attacks | `--ignored --test-threads=1`, loop step 8 |
| `tests/rv5_fuzz.rs` | Randomized parser checks | — |

## Compose suites
| Script | Gate or check | Key places |
|---|---|---|
| `compose/check.py` | Step 8: volumes, C-POSTURE, flows, the oracle join | `check_join` (`:603`); `JWS` regex (twin of `jws_at`) |
| `compose/kit.py` | G1 attacks and G3 replays | `attack` (`:339`), `run_test` (`:348`), `got_in` (`:286`), `controls` (`:407`), `g3_proofs` (`:1669`), `next_poll` (`:1730`), `boot_second_proofs` (`:1768`), `PER_CLASS` (`:65`, R-11) |
| `compose/checks.py` | §3's 79 checks | — |
| `compose/mutations.py` | G2 | `MUTATIONS` (`:287`) |
| `compose/sabotage.py` | P-3 proofs for every G1 attack | `SWITCHES` (`:70`), `KIT_SWITCHES` (`:412`), `RUNS` (`:543`), `SABOTAGE_MODULE` (`:597`), `got_past` (`:846`), `verdict` (`:858`), `unfinished` (`:1002`); R-05 |
| `compose/latency.py` | G4 | `record` (`:280`) appends every block to `LEDGER` (`:61`) and `history` (`:319`) renders it (R-04); `switches` (`:268`) marks a block diagnostic; `main` (`:522`) |
| `compose/conformance.py` | The MCP conformance suite | — |
| `compose/gate1.py` | Runs everything and records provenance | `:33` |
| `compose/make-config.py`, `make-seccomp.py` | Generate `config/` and the seccomp profile | CI checks that `config/` matches the generator |
