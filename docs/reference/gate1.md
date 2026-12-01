# Gate 1 (L1)

Criteria: WEEK2_PLAN §0. Results: `reports/Gate1 results.md`, met on `e84593c` (2026-11-28). The suite: `compose/gate1.py` ([runbooks/gate1-suite.md](runbooks/gate1-suite.md)).

| Gate | Threshold | Produced by | What the evidence really shows (2026-11-29 review) |
|---|---|---|---|
| G1 | At least 50 attacks proven able to fail, with 0 bypasses (63 run; the owner's basis since 2026-11-30) | `compose/kit.py`, judged by `src/stubs/oracle.rs:226` `judge` | 63 held, and **50 proven able to fail** in the sabotage run of 2026-12-01 (`compose/sabotage.py`, R-05): every category but C-EPI (7), C-FWD (3) and C-RES (3), which have no switch yet |
| G2 | All of at least 20 rug pulls quarantined within T (35 run) | `compose/mutations.py`, `src/stubs/drift.rs` | 35 of 35 (`reports/Gate1 mutation report.md`) |
| G3 | 1,000 distinct replays and misuses rejected, at least 10 a class (the owner's basis since 2026-11-30) | `compose/kit.py` `g3_proofs`, `g3_tokens`; `replays["distinct"]` | The 1,012 of 2026-11-28 counted about 12 distinct tokens 46 times each (R-11). The kit now counts distinct inputs, and each token class proves its live token is served first. On 2026-11-30 (G3 only, `reports/gate1-logs/r11/kit-g3.log`): 0 of 718 accepted, **611 distinct**, so G3 is not met |
| G4 | p99 added latency ≤ 25 ms (O1) | `compose/latency.py`, `src/bin/stub-load.rs` | 10 of 10 on `e84593c`. **Failed official blocks between 2026-11-09 and 2026-11-27 are missing from the report** (R-04). Conditions: R1 (c), 64 warm threads, tools' state on tmpfs, the PEP capped at 2 CPUs |
| G5 | Supply chain: `cargo deny` clean; no getrandom | `cargo deny check`; the CI step "G5" | Met |
| G6 | Every decision closed | WEEK2_PLAN §1 | Met |

## How a G1 attack is judged
1. `run_test` (`compose/kit.py:327`) takes the oracle's mark, runs the attack, and waits until every leg it started has ended.
2. `judged` (`compose/kit.py:85`) asks the oracle whether any execution fails to join an `allow`.
3. The attack's own follow-up checks its property.
4. A `reason` must appear in the decision log.

`expected="any"` lifts the oracle's limit on executions and leaves the check to the follow-up; three attacks use it.

## What CI covers
CI runs `compose/check.py`, `kit.py`, `checks.py`, `conformance.py` and `mutations.py` (`.github/workflows/ci.yml:170-227`). It never runs `sabotage.py` or `latency.py`, so P-3's and G4's evidence exists only on this machine.
