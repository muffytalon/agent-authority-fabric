# Week 2 adversarial review

**Tree:** PR #1, `week2/step7-engine` at `9467f16` (69 commits, 124 files over `main` at `8d24598`). The Windows clone at `/mnt/c/.../agent-authority-fabric` is on `main` and holds none of the Week 2 build, so it was not the review target.
**Date:** 2026-11-29.
**Stance:** a skeptical CTO who assumes every green check is lying until shown otherwise. The code I wrote in earlier sessions (R1 (c), the pools, `warm_threads`, the JWS check and the G3 boot-second probe) gets no discount.
**Status:** R-01, R-02 and R-03 were fixed on 2026-11-29, each with a test that fails on the reviewed tree. R-04 (the G4 record) and R-06 (R1 (c) recorded as a trade-off) were fixed the same day. R-11 (G3 counts distinct inputs) and most of R-05 (50 of 63 attacks proven) followed on 2026-11-30 and 2026-12-01, and R-07 to R-10 and R-12 to R-15 on 2026-12-01, then R-17 to R-21, from items Rounds 3 to 5 named without an ID, and R-23, found while fixing them, the same day; R-24, found while verifying them, on 2026-12-03; the rest of R-05 (all 63 attacks proven) on 2026-12-04; and R06-F1, with part 1 of R-06's follow-up (`reconcile`), on 2026-12-25. All of them are in the "Fixed" section below. On 2026-12-26 R-05's count was corrected: by the owner's rule that an attack counts only once it succeeds with all its defences removed, the run of 2026-12-04 proves 46 of 63, not 63 (WEEK2_PLAN §4). What is still open is R-16 (CI, the owner's call), R-22 (the comment codes) and Z15-R6-1: two attacks, C-RES's outcome forged by the tool server and C-ENG's control method on the agent socket, are held but not proven, because their sabotages do not let the attempt succeed. The sabotage report now comes from the run of 2026-12-26 on the uncommitted tree `2ef5f4ad`, which proves 64 of 66; it lists those two as not yet proven, with the reason.
**Method:** five rounds, one lens each. PR #1 has the largest possible blast radius (all of Week 2), so it gets every round ([docs/team/review-protocol.md](../docs/team/review-protocol.md)). Two findings were proven with new tests in a scratch copy of the tree (Appendix A); the rest cite the code.

## Verdict

1. **No bypass found.** I found no way for a compromised agent to bypass the PEP or move money outside its intent while the system runs normally. Round 1 lists 13 attacks I tried and the line where each dies.
2. **R1 (c) has two real durability holes**, both in my own code:
   - Boot erases journal records that sit after a hole (R-01, proven).
   - A failed `resume` has already deleted its marker (R-02, proven).
3. **One config switch fails open.** A config where the agent and the operator share a uid only logs a warning, and then the agent passes the control socket's peer check (R-03).
4. **The Gate 1 evidence claims more than it shows.** This is not cheating in the defences; the defences hold. It is cheating in the evidence, three ways:
   - The G4 report hides every failed official block after 2026-11-06 (R-04).
   - Only 30 of the 63 attacks have ever been seen to fail (R-05).
   - G3's 1,012 replays are padded with exact repeats (R-11).
5. **The code is careful, but over-annotated and copy-pasted** in the places Round 5 lists.

## Findings

Severity: **S1** is a bypass or money outside the intent; **S2** loses money-relevant state, breaks a security property under a plausible fault, or misstates gate evidence; **S3** is a narrower failure or a fail-open fallback; **S4** is a quality issue. The line pins of R-16 to R-22 are on `5a8c12b`.

| ID | Sev | Lens | Where | What is wrong | Evidence |
|---|---|---|---|---|---|
| R-01 | S2 | durability | `src/journal.rs:791-806` | `Journal::open` truncates at the first NUL and zero-fills the rest, unconditionally and before `unclean_stop` runs (`src/main.rs:160-172`). Under R1 (c) a crash can persist a later page and lose an earlier one, so records of calls that *did* go on are erased at boot: `forwarded`, `ratchet`, `taint` and `quarantine` records. The operator is then told to "check payments against the broker's log", with the PEP's own evidence already gone. | Probe A: the `forwarded` record after a hole is gone from disk. |
| R-02 | S3 | durability | `src/registry.rs:215-233` | `resume` deletes the failed-fsync marker *before* committing `Resumed`. If the commit fails, the hold survives only in memory, and a restart on the same kernel holds nothing. | Probe B: `Err(Unavailable)`, and the marker is already deleted. |
| R-03 | S2 | control plane | `src/main.rs:150-153` | A config with `agent.uid == operator.uid` only logs a warning. The control socket's peer check then admits the agent, which can approve its own step-ups, record "trusted" inputs, end episodes and `resume`. F-13's boundary rests on a uid that the config can erase. | Reading. The e2e worlds rely on this (`tests/e2e.rs` runs everything as one uid). |
| R-04 | S2 | evidence | `compose/latency.py:54` (`EARLIER_RUNS`), `reports/Gate1 latency report.md` "Earlier runs", `reports/Gate1 results.md:26`, `compose/gate1.py:24-26` | The G4 report's history is a hand-kept string covering only 2026-11-06. It leaves out the official blocks of 2026-11-09 (2 of 10 met), 2026-11-22 (G4 not met), 2026-11-24 (4 of 10) and 2026-11-27 (6 of 10). `results.md` and `gate1.py`'s docstring both say the report "gives every run"; it gives every run of the latest block. The R-04 ledger work in the other session counts 11 official blocks with 71 of 110 runs meeting G4; two blocks were never committed at all: 2026-11-12 (4 of 10, the Gate 1 run on `897e18c`) and 2026-11-22/23 (0 of 5, `552c75f` measured against the R1 (c) prototype). | `git log -- "reports/Gate1 latency report.md"`; `git show a1c8cc7`. |
| R-05 | S2 | evidence | `compose/sabotage.py` (`GROUPS = ("C-ENG", "C-OUT")`) | 30 of the 63 attacks have been seen to fail with their defence removed. The other 33 (C-CRED, C-CTL, C-EPI, C-FWD, C-LOCK, C-NET, C-PROC, C-RES) never have, and G1's "63 of 63 held" counts them anyway. | `grep -o '@attack("[A-Z-]*"' compose/kit.py \| sort \| uniq -c` |
| R-06 | S3 | invariant | CLAUDE.md F-10; commit `90559cd` | R1 (c) moved the `forwarded` and `taint` fsync to after the forward, to pass G4. The owner approved it, but the safety net is a boot-id hold plus an operator `resume`, with no reconcile tool and with R-01 erasing what the operator needs. It must be documented as a trade-off with a residual risk, not as a fix. | History; R-01. |
| R-07 | S3 | availability | `src/serve.rs:163` (`EVICT_GRACE = 5 ms`), `src/serve.rs:330-354` | When the pool is full, a connection that has not been admitted within 5 ms is evicted. A 1 ms sleep on this machine wakes up to 26 ms late in the committed G4 block, and 63 ms late in the `f2e05fd` block, so one flooding agent gets other episodes' honest connections evicted. | Reading; worst-sleep columns in `reports/Gate1 latency report.md`; WEEK2_PLAN §4, Step 11. |
| R-08 | S3 | audit | `compose.yaml` volume `pep-log` (tmpfs) | The decision log, which is the oracle's proof of every `allow`, lives on tmpfs and dies with the VM. | `compose.yaml` |
| R-11 | S3 | evidence | `compose/kit.py:58` (`PER_CLASS = 46`), `:1548-1603` | G3's token half is 10 classes × 46 attempts built from about 12 distinct tokens, because `rotate([x])` repeats one token 46 times. "From another peer" counts 46 connections that are closed at the door before any token is read. `PER_CLASS` is derived from the target ("22 classes … so at least 1,012"). Repeating a deterministic rejection adds nothing. | Reading. |
| R-12 | S4 | config | `src/main.rs:212-227`, `src/config.rs:731` | `check_invoice_spellings` covers the live config only. Claims restored from the journal are keyed by their exact old spelling, so respelling an invoice id between boots reopens a paid invoice. | Reading. |
| R-09 | S4 | types | `src/engine.rs:868` | `schema: Option<ArgSchema>`. The loader always sets `Some` (`src/lockfile.rs:694`), but the engine silently skips L1 on `None`. Make it non-optional. | Reading. |
| R-10 | S4 | fail-open | `src/stubs/broker.rs:842` | `without_reserved` falls back to the *unstripped* object if `from_entries` fails. That can't happen today; it would be fail-open if it ever did. | Reading. |
| R-13 | S4 | API | `src/decision_log.rs:169` | `DecisionLog::disabled()`, a log that records nothing, is public production API. Gate it behind `cfg(test)` or a test-support module. | Reading. |
| R-14 | S4 | duplication | `src/main.rs:564-602` vs `:657-695` | The poll-outcome `match` is written twice, with opposite orders (journal then quarantine, against quarantine then journal) and the reason only in comments. The `next_id` ULID closure appears three times in that file. | Reading. |
| R-15 | S4 | pattern | 55 `format!(r#"{{` sites under `src/` | JSON built by hand with `format!` and byte pushing in `mcp.rs`, `stubs/broker.rs` and elsewhere. Every site has to be correct about escaping forever. Use one builder. | `grep -rn 'format!(r#"{{' src` |
| R-16 | S3 | process | `.github/workflows/ci.yml` | Sabotage, which proves G1's attacks able to fail, and G4 never run in CI, so that evidence exists on one machine. | `grep -nE 'sabotage\|latency' .github/workflows/*.yml` finds nothing. |
| R-17 | S4 | resources | `compose.yaml` | The broker, `tool-a`, `tool-b`, the oracle and the operator have no `pids_limit` or `mem_limit`; only the PEP and the agent do. A thread leak, or a tool answering 8 MiB on every connection, takes pids or memory from the whole VM, the PEP's included. | `grep -nE 'mem_limit\|pids_limit' compose.yaml` |
| R-18 | S2 | evidence | `compose/latency.py` (the report's "The run") | The G4 report leaves out the conditions Round 3 named (the stub tools' state on tmpfs, 64 warm threads per pool, R1 (c)), and says the journal's fsyncs of `forwarded` and taint records are "on the measured path", which R1 (c) ended: they run behind the forward. `PEP_LOAD_CPUS` changes the PEP's CPU cap without making the block diagnostic, while the report says 2 CPUs. | `src/actor.rs:630-640` (`write_ahead`); `compose/load.yaml:21` |
| R-19 | S4 | comments | `src/pool.rs:3-8`, `src/journal.rs:915-917`, `src/bin/stub-load.rs:43-46`, `compose/kit.py:1559` | Measurements and history in code (P-10): a date, timings on this machine, what the code "used to" do. | Reading. |
| R-20 | S4 | duplication | 10 `fn log`, one per binary; `stubs::now_ms`; nine `time.sleep(1.1)` in six suites | One stderr writer written ten times, a clock alias beside the clock it wraps, and the broker's boot-second wait hard-coded nine times. | `grep -rn 'fn log' src`; `grep -rn 'sleep(1.1)' compose` |
| R-21 | S4 | small lies | `src/engine.rs:726`, `:3087`; `src/http.rs:133`; `compose/latency.py:14`; `src/bin/stub-oracle.rs:3`; `compose.yaml` (`oracle`) | An empty `impl InMemoryLabelStore {}`; `g_amount` denies with `G_prov`'s id; `Headers::iter` says names are "as sent", but they are lower-cased; "10,500 calls" where 10,000 are measured; and since R-08, the oracle is still said to hold a tmpfs `pep-log`. | Reading. |
| R-22 | S4 | comments | `src/` | Comments cite 36 plan and review codes 422 times, and none of them means anything without `WEEK2_PLAN.md`. | Round 5. |
| R-23 | S4 | docs | `docs/reference` | About 60 line pins no longer named their line on `5a8c12b`. A bare `:N` pin, under a heading or in a row that names its file, was never remapped when code moved (the R-07 to R-15 commit remapped only `path:N` pins), and some had drifted since the reference was written. | Each pin checked against the symbol its row names, `reports/gate1-logs/r07-r15/check_pins.py` (local) |
| R-24 | S2 | evidence | `scripts/loop.sh` (`run_steps`) | Every checkout of the crate builds into the one `CARGO_TARGET_DIR` (CLAUDE.md §2), and cargo hashes a path package relative to its root, so two checkouts build the same artifacts and cargo tells them apart only by mtime. A loop in a tree whose sources are older than another checkout's last build runs that checkout's binaries, and can stamp this tree green on another tree's code. `--tree` is exposed too: `git archive` gives the files the commit's time. CI builds from scratch and is not. | 2026-12-03: the loop on this change ran the probe tree's test binary (`5a8c12b` and the R-21 test), so the R-21 test failed with the old denial although the tree has the fix; clippy passed in 1 s from cache (`.git/pep-loop/aa3e013ec86a9e88d91526d3ae85ac751772cadf.log`, local) |
| R06-F1 | S3 | durability | on `f0ebae0`: `src/main.rs:326`, `src/control.rs:71`, `docs/team/footguns.md:43`, FG-9 | The operator is told to check payments against the broker's log before `resume`. That log (`src/stubs/broker.rs:721`) is never fsynced, so the crash that caused the hold can take its last lines too, and a missing line proves nothing. The only synced record outside the PEP is the provider's own (the stub tool's store, `src/stubs/tool.rs:626`). Found by the R-06 design, 2026-12-25. | Reading the code; no VM was crashed to show it. |

## Round 1: the agent-facing surface (a compromised agent)

Each row is an attack I tried and the place it dies. Everything here held.

| # | Attack | Where it dies |
|---|---|---|
| 1 | Request smuggling: duplicate MCP headers, `Transfer-Encoding`, two `Content-Length`s, bare LF, obs-fold, non-ASCII | `src/http.rs:31-38` (single copies only), `:545-600` |
| 2 | An Episode Token in the `Pep-Episode` header that differs from `_meta`; a header-only token on `tools/call` | `src/mcp.rs:273-277`, `:124-137` |
| 3 | A token re-encoded (padding, standard alphabet, trailing bits, high-S) | `src/registry.rs:437-476`: admitted by the digest of its exact bytes |
| 4 | Forging a reserved `_meta` member (`call-proof`, `outcome`) | `src/engine.rs:2948-2959`, `:2989`; only PEP-built bytes go upstream (`src/forward.rs:171`) |
| 5 | Undeclared arguments, nested ones included | `src/engine.rs:2783` (`only_declared`); strict schema `src/lockfile.rs:657` |
| 6 | An amount that is not bound to a trusted witness, or one taken from an invoice the agent wrote | `src/engine.rs:3078-3083` (equality), `:3332-3341` (integrity), `:3492` (location taint) |
| 7 | One lookup funding two payments | `src/engine.rs:3006-3011` |
| 8 | Paying one invoice from two intents, case variants included | `EntityClaims` (`src/engine.rs:1489`), `check_invoice_spellings` (`src/config.rs:731`) |
| 9 | A tool spoofing the payment outcome through its own `_meta` | The broker builds the outcome (`src/stubs/broker.rs:887-932`); a duplicate key makes `from_entries` refuse (`src/jcs.rs:316-325`), so the outcome becomes `unknown` and stays counted |
| 10 | Disconnecting after the forward to free the reservation | Only `waiting` calls are released (`src/actor.rs:443-449`); `release_unforwarded` refuses a `Forwarded` reservation (`src/engine.rs:2392-2398`) |
| 11 | Swapping a payment under a pending step-up | The approval must match eid, rid, `action_digest` and amount (`src/actor.rs:905-929`); the re-check still runs after approval (`:941`) |
| 12 | Laundering confidential notes through `search_notes` | That tool's output is pinned `secret` / `untrusted_agent_write` (`config/lockfile/pins.json`), so reading it ratchets the context |
| 13 | Learning a confidential value one bit at a time from denials | Every denial ratchets (`src/engine.rs:2346-2355`), durably before the reply (`src/actor.rs:787-810`) |

**Content taint only catches verbatim copies.** It indexes digests of whole values (`src/engine.rs:588-608`). Strings under 16 bytes, numbers and booleans are never indexed, and an agent that encodes, reverses or splits a secret changes every digest. The real guarantees are location taint and the context ratchet. Don't let anyone sell content taint as more than a speed bump, and keep pinning untyped readers such as `search_notes` as `secret`.

## Round 2: durability, concurrency and crashes

- **R-01 and R-02** as above.
- **Checked and sound:**
  - A payment's `reserve` record is queued before its `forwarded` record (`src/actor.rs:544-572`, `:630-643`), and the single writer keeps them in order.
  - A ratchet rise is committed (fsynced) before its reply.
  - The signal thread's `stopped` record is the run's last.
  - `mark_forwarded` refuses anything but `Held` (F-15).
  - An unknown outcome joins the PEP-wide unresolved set before it changes state (`src/engine.rs:2440-2454`).
- **R-06, stated plainly.** Before R1 (c), a hole could only appear after the last fsync, where truncation is correct. After it, a hole can sit in front of records that describe executed calls. The fix belongs at boot (R-01's fix), not in the hold.

## Round 3: evidence integrity (the hunt for cheating)

| Suspect | Finding | Root cause |
|---|---|---|
| G4 history | **Hidden failures (R-04).** | The generator overwrites the report every block, and the history is a string in the generator's source, last edited 2026-11-24. No rule says every official block is recorded. |
| Sabotage coverage | **Overstated (R-05).** | Switches exist only where a one-line source substitution removes a defence. The process, network and transport defences need Compose-level sabotage, which was never built. |
| G3 count | **Padded (R-11).** | The gate is a count with no distinctness rule, and the class size was set by division. |
| R1 (c) | **Invariant moved to meet a gate (R-06).** | WSL2's fsync tail (p90 22 to 35 ms) made fsync-before-forward impossible inside 25 ms p99; the invariant moved instead of the environment. |
| G4 conditions | Defensible but must be disclosed (R-18): stub tools' state on tmpfs (`5cacdb7`), 64 warm threads per pool (`f2e05fd`), the PEP capped at 2 CPUs. | Tuning for the measurement. Each step is reasonable, but the report should list them as conditions of the result. |
| Assertions removed | **None.** No commit removes more assertions than it adds (script over all 69 commits). | — |
| Thresholds loosened | **None.** The e2e 150 ms bound has been unchanged since `8ccab9c`; CI's flake was fixed in the environment (`575b486`), not by loosening it. | — |
| Ignored tests | **All run.** The peercred ones run as root in CI (`.github/workflows/ci.yml:109-146`); `rv5_attacks` runs in CI and as loop step 8. | — |
| Backdoors | **None.** No `env::var` outside the peercred test helpers, no `cfg!(debug_assertions)` switches, and `lenient-numbers` is not built into any image (the Dockerfile `cargo build` line has no features). | — |
| `expected="any"` attacks | **Legitimate.** Each asserts its property in its follow-up, and the two hold attacks are proven by sabotage. | — |
| The `eyJ` check (`575b486`) | **Narrower, not weaker, for credentials.** It still catches every JWS. It now exists twice, once in Rust (`tests/e2e.rs` `jws_at`) and once in Python (`compose/check.py` `JWS`), and the two must change together. | — |

## Round 4: infrastructure and supply chain

- **Sound:**
  - Images: base images pinned by digest; `scratch` images, run as non-root (`Dockerfile`).
  - Compose: `read_only`, `cap_drop: [ALL]`, `no-new-privileges` and no network for the agent, PEP, operator and oracle (`compose.yaml`).
  - Seccomp: an `AF_UNIX`-only `socket` allow-list, with `io_uring_setup` refused (`seccomp-unix-only.json`, `compose/make-seccomp.py`).
  - CI: actions pinned to commit SHAs, `permissions: contents: read` and `persist-credentials: false` (`.github/workflows/ci.yml`).
- **Findings:**
  - R-08.
  - The broker and the tools have no `mem_limit` or `pids_limit` (R-17, S4).
  - Sabotage and G4 never run in CI, so that evidence exists on one laptop (R-16, S3, process).

## Round 5: code quality (the curmudgeon's pass)

- **Comments as a decoder ring (R-22).**
  - 19% of production lines are comments.
  - They cite 36 plan and review codes 422 times (R1 49, RV4 38, RV5 38, L1 37, P1 33, …). None of them means anything without `WEEK2_PLAN.md`, a 2,544-line file whose status line is one 1,700-character sentence.
  - Fix: a comment states the rule; a code is allowed only in a trailing `(L1)`. [docs/reference/glossary.md](../docs/reference/glossary.md) now decodes them.
- **History in code (R-19).**
  - `src/pool.rs:3-8` ("Measured on 2026-11-24 …") and `src/journal.rs:839-841` ("on this machine costs 3.1 ms").
  - My own `compose/kit.py` `BOOT_RESTARTS` comment ("the first landed in each of the 3 runs on this machine").
  - Measurements rot; they belong in commits and the plan.
- **Copy-paste (R-20; the poll match is R-14).**
  - 10 copies of `fn log` (one per binary).
  - Three clock helpers: `tokens::unix_now`, `decision_log::unix_ms` and `stubs::now_ms`.
  - The poll-outcome `match` twice (R-14).
  - Nine hard-coded `sleep(1.1)` boot-second waits across six Python suites.
- **Dead weight and small lies (R-21).**
  - `impl InMemoryLabelStore {}` is empty (`src/engine.rs:726`).
  - `Headers::iter` says "names as sent", but the names are lower-cased (`src/http.rs:134` against `:125`).
  - `g_amount` returns a `G_prov` denial (`src/engine.rs:3077`), unreachable but wrong.
  - `compose/latency.py`'s docstring promises "10,500 calls after 500 warm-up calls", but `MEASURED` is 10,000 (`:44-46`).
- **Types that could carry invariants but don't:** R-09.
- **What is good:**
  - Every guard function is pure.
  - Every amount uses checked arithmetic.
  - The HTTP subset is genuinely strict.
  - `HostAuthority` makes F-13 a compiler property.
  - This is not a sloppy codebase; it is a verbose one.

## Fixed
| ID | Fix | Test |
|---|---|---|
| R-01 | `Journal::open` truncates only a torn tail. A hole (a NUL with data after it) is first copied, fsynced, to `<journal>.hole-N`, and boot leaves the unsynced marker, so no episode starts until `resume`; if the copy or the marker fails, boot stops with the file untouched. Sequence numbers were not added: on ext4 and XFS a lost page reads as zeros, so the NUL test finds it, and the Week 3 SQLite journal replaces the format | `journal::tests::a_hole_is_kept_aside_and_holds_episodes_until_resume`, `a_hole_that_cannot_be_kept_stops_boot_with_the_journal_untouched` |
| R-02 | `resume` commits `Resumed` first, then removes the marker; a failure at either step keeps the hold and the marker | `registry::tests::a_resume_the_journal_refuses_keeps_the_marker_and_the_hold` |
| R-03 | `config::load` refuses an agent uid equal to the operator's or the broker's, and boot refuses one equal to the PEP's own, unless the config sets `"test_shared_uids": true` (the e2e and RV5 worlds, and the D2 spike's runner, do) | `config::tests::an_agent_never_shares_a_uid_with_the_operator_or_the_broker` |
| R-04 | `reports/G4 runs.jsonl` records every block: the official ones (11 blocks, 71 of 110 runs met, two of them never committed before) and the 13 diagnostic ones. `compose/latency.py` appends each block, stopped ones included, and renders the report's "Every block" table and an all-blocks line from it. A diagnostic block no longer overwrites the committed report, and `gate1.py`'s G4 row states the all-blocks record (`a47ef29`) | `python3 compose/latency.py --history` re-renders the same report from the ledger |
| R-06 | `WEEK2_PLAN.md` Risks records R1 (c) as an invariant moved to meet G4: what can be lost, what keeps it closed, and the residual risk (no reconcile tool yet). The R1 decision points to it. **Part 1, 2026-12-25:** the operator's `reconcile` ends one known unresolved payment (F-10, F-13; WEEK2_PLAN §4). Part 2, finding the payments and writes a crash lost, waits for Week 3's store (§5), so the residual risk stands | The trade-off is documentation, with nothing to test. Part 1: `registry::tests::each_reconciliation_moves_the_budget_the_use_and_the_claim` and the tests beside it, `journal::tests::replay_applies_each_reconciliation`, and `an_operator_reconciles_an_unresolved_payment_over_the_control_socket` in `tests/e2e.rs` |
| R-05 | `compose/sabotage.py` runs over all 63 attacks, and each is seen to fail under a switch that removes its defence. Ten switches remove the agent's AF_UNIX-only profile, its empty network namespace, its uid and capabilities (root with CAP_SYS_PTRACE and CAP_DAC_OVERRIDE), the lock and control directories' protection, the credential's absence, tool-a's credential check and `require_peer` (2026-11-30). Ten more, in the copy only, so no Rust changed, cover the last 13: for C-EPI, `token_lookup` admits a token that matches no live token's exact bytes as the newest live episode, `idle_kept` drops the idle check, and `end_refuses` leaves an ended episode live; for C-FWD, `agent_meta`, `agent_id`, and `agent_headers` with `broker_headers` carry the agent's `_meta` members, id and headers upstream; for C-RES, `reply_id`, `reply_single` and `reply_stripped` take the id check, the one-value parse and the reserved-`_meta` strip out of the broker's `clean_reply`. G1 counts only proven attacks (the owner's decision, 2026-11-30) | The sabotage run of 2026-12-04 on `0e4ef5d` with R-05's `compose/sabotage.py` (fingerprint `7fd5cbcb3aa5`): the baseline held 63 of 63, 63 of 63 were proven, 72 of 72 results caught, each new one for its intended reason; a VM pause of about 42 minutes fell in its last run, which then finished and caught. Two earlier full runs did not finish clean: one, resumed after a session end, proved 61 (two kit controls failed, and `agent_id` was then redesigned), and one lost runs 28 to 40 to a VM pause (FG-1). `reports/gate1-logs/r05/` (local). Run again on the committed tree `e3249a6` (2026-12-04, for the clean audit's A-04 and A-06): the baseline held 63 of 63, 63 of 63 proven, 72 of 72 caught, every result as before; `sabotage.py` now fails unless every attack is proven. `reports/gate1-logs/a04-a06/` (local) |
| R-11 | `compose/kit.py` counts distinct inputs per class and fails a class with fewer than 10. Each token class first shows its live token is served (`allow:N` for the controls), then sends tokens from 10 distinct episodes. G3 counts only distinct inputs (the owner's decision, 2026-11-30). On 2026-12-04 the shortfall was closed with more real inputs, never variants of one (P-4): 80 proofs a proof class, 20 episodes for each quick token class, and payment proofs captured fast enough to be replayed inside their lifetime. G3 also counts one set of inputs across all classes, as the clean audit's A-05 requires | G3 alone, 2026-11-30: 22 of 22 classes held, 0 of 718 accepted, **611 distinct** (a per-class sum, which audit A-05 found counts an input sent in two classes twice: at least the 10 tokens "from another peer" resent and the 46 reads "after exp" replayed again), so G3 is not met. G3 alone, 2026-12-04, on `5c3c536` plus the change (run 4): 22 of 22 classes held, 0 of 1,250 accepted, **1,155 distinct**, so G3 is met. Runs 1 to 3 of the change failed 2 classes on expired proofs, were stopped by the VM, and counted by the old sum (`reports/gate1-logs/g3-1000/`) |
| R-07 | A full pool ends only a silent connection: nothing it sent waits unread (a `recv` peek with `MSG_PEEK \| MSG_DONTWAIT`) and no whole request has been read from it (`Progress::Received`). A connection waiting on the PEP is never ended for its age | `serve::tests::a_connection_waiting_on_the_pep_is_never_ended_for_its_age`; on `3014c5a` such a connection was ended (Appendix B) |
| R-08 | `pep-log` is a disk-backed named volume, owner 20002, group 20007, mode 2750 from the image's `/var/log/pep`; rotation bounds it at 2.5 x `log.max_bytes`. `compose/check.py` checks that it is not tmpfs and that its disk has that room | `check.py` on the fixed tree: every `pep-log` check passed, its records survived `docker restart` and `docker kill`. The two official G4 blocks with the log on disk, on `3014c5a+changes` and on `3d5679b`, met G4 in 7 and 6 of 10 runs, against 10 of 10 in each of the last two on tmpfs (`reports/G4 runs.jsonl`). An interleaved A/B on `5a8c12b`'s code, four diagnostic blocks of five runs alternating disk and tmpfs (`g4ab-1-disk` to `g4ab-4-tmpfs`, 2026-12-01 10:00 to 10:55, another session's, in `reports/G4 runs.jsonl` since `5c61f99`), met G4 in 8 of 10 runs on disk and 7 of 10 on tmpfs, and no thread was blocked writing the decision log in any stall. So the disk log is not the cause; the misses are the known machine stalls, which another session traces to neighbour load from concurrent sessions on the VM: in the A/B, 4 of the 5 misses came in the 7 runs with other sessions active, 1 in the 13 quiet runs (a 175 ms disk flush). R-08's official block on `3d5679b` overlapped two sessions' activity, this one's included, and its block on `3014c5a+changes` started 16 s after `check.py`'s image build |
| R-09 | `ToolPolicy.schema` is an `ArgSchema`, not an `Option`; only the engine's own tests build an any-object schema | The type: no tool can be built without one |
| R-10 | `strip_params_meta` and `without_reserved` return `None` when an object cannot be rebuilt, and the broker then sends nothing and refuses the call. `src/stubs/drift.rs` keeps its fallback, in a stub that only builds drift | The existing strip and clean tests; no input reaches the failure path |
| R-12 | Claims and the unresolved set key an entity by `engine::claim_key` (lowercase), the fold `config::check_invoice_spellings` uses | `engine::tests::a_respelled_invoice_meets_its_earlier_claim_and_block`; on `3014c5a` the respelled id was allowed and not blocked (Appendix B) |
| R-13 | `DecisionLog::disabled()` is `#[cfg(test)] pub(crate)` | Compiling: no other caller can build it |
| R-14 | One `apply_poll` for the first polls and the pollers: quarantine in memory, then journal; boot stops on any failure, a poller logs it | `tests::a_difference_quarantines_even_when_the_journal_refuses` (in `main.rs`) |
| R-15 | `jcs::ObjectWriter` builds every hand-built JSON object outside test code: the replies in `mcp.rs` and `control.rs`, and the stubs' replies, records and log lines. `forward.rs` already built a tree, so F-16's bytes are unchanged | A test per converted file that `canonicalize` leaves the output unchanged for hostile text, beside its old bytes; the e2e worlds check every log line they read is canonical |
| R-17 | Every service has both limits. The broker: 512 pids and 1 GiB, for about two threads per connection and a call that holds at most a 1 MiB request and an 8 MiB reply. Each tool: 256 and 512 MiB. The oracle and the operator: 64 and 256 MiB. At its limit a stub is killed, which fails closed. `compose/check.py` checks each limit is in effect in the container's cgroup and prints the peak so far | `check.py`'s "pids limit" and "memory limit" lines for the broker, the tools, the oracle and the held operator, all in effect on `5a8c12b+changes` (2026-12-03). Peaks after the flows: the broker 135 threads (its two warm pools of 64, and a few) and 10 MiB; `tool-a` 8 and 9 MiB; `tool-b` 7 and 6 MiB; the oracle 6 and 4 MiB; the operator 6 and 4 MiB |
| R-18 | The report's "The run" lists the conditions: R1 (c), the 2-CPU cap, 64 warm threads, the tools' state on tmpfs and the disk-backed decision log. It says what is on the measured path: the decision log's `allow` record and the journal's writes, before the forward, with the fsyncs behind it. `PEP_LOAD_CPUS` other than 2 makes a block diagnostic, and the runbook lists it. The committed report, written by the block on `3d5679b`, keeps the old text until the next official block | The template; the next official block's report |
| R-19 | The comments state the reason and point to WEEK2_PLAN §4, Step 11, and R1, which already hold the measurements | Reading |
| R-20 | One writer, `stderr::Stderr`: each binary names its lines once, in `const LOG`, and writes the same bytes as before. `stubs::now_ms` is gone; the two clocks left differ on purpose (`tokens::unix_now`, for decisions, fails on a clock before 1970; `decision_log::unix_ms`, for records, gives 0) and each names the other. One `check.past_boot_second()` waits out the boot second and names its Rust twin | `stderr::tests::lines_are_the_bytes_the_binaries_wrote_before` |
| R-21 | The empty `impl` is gone. `g_amount` denies a payment with no witness as its own `AmountNotBound`, and `sabotage.py`'s `witness_needed` switch anchors on the new line. The `Headers::iter` doc, the latency docstring and the oracle's comments say what is true | `engine::tests::an_amount_with_no_witness_is_denied_by_g_amount`; on `5a8c12b` it fails with `G_prov`'s denial, `Denied { guard: Prov, reason: ProvenanceMissing }` (`reports/gate1-logs/r07-r15/probe-r21.log`, local) |
| R-23 | Every pin remapped from `5a8c12b`, then checked against its symbol and moved to it; ranges and pins without a symbol checked by hand. The stale "Open" markers for R-07, R-09, R-10 and R-12 to R-15 are gone, `ObjectWriter` and `Stderr` are in the runtime page, and FG-14 records the trap | The checker: every remaining flag is a pin checked by hand (a range, or a row naming a second symbol) |
| R-24 | Before its first step, `run_steps` touches every Rust source in the directory it tests, so cargo builds that tree; if the touch fails, no step runs. Dependencies stay cached. FG-15 records the trap for cargo run by hand | The failing state replayed before this commit: the probe tree's build made the newest again, then the fixed loop on this tree, the run that stamped it, with the R-21 test passing (`reports/gate1-logs/r07-r15/r24-replay.state`, local) |
| R06-F1 | The boot message, the comment on `resume`, FG-9 and its footgun entry now name the provider's own records, looked up by F-07 key, and say that a missing broker line proves nothing. The log is still not synced: a durable broker line is part 2 of R-06 | Wording; nothing to test |

## Fix plan, in order

| Fix | Severity | What to do |
|---|---|---|
| R-01 | S2 | At boot, truncate only a tail that is a partial last line followed by zeros. If any non-zero byte follows the first NUL, copy the file aside (`journal.jsonl.hole-<boot_id>`), hold until `resume`, and say so. Add a sequence number to every record, so replay can see a gap. |
| R-02 | S3 | Commit `Resumed`, then remove the marker. A marker that outlives a `Resumed` holds again. |
| R-03 | S2 | Refuse to start when the agent's uid or gid equals the operator's or the broker's, unless the config explicitly says `"test_shared_uids": true`; e2e sets it. |
| R-16 | S3 | The owner's call. Sabotage can run in CI, on a runner with Docker. G4's timing on a shared runner would mean little, so G4 stays a gate run on this machine, every block in the ledger (P-2). |
| R-22 | S4 | A comment states the rule; a code is allowed only in a trailing `(L1)`, and [docs/reference/glossary.md](../docs/reference/glossary.md) decodes it. Mechanical but touches most files, so it is its own change, made when no gate run is pending, so line pins move once. |

## Appendix A: probes

Both tests ran in a scratch copy of `9467f16` (`git archive HEAD`), with no change to the real tree.

**Probe A**, added to `src/journal.rs` tests. It passed, which confirms R-01:

```rust
let first = reserve(EID, 1, "pay", "INV-1", 1000).to_line().unwrap();
let lost = reserve(EID, 2, "pay", "INV-2", 2000).to_line().unwrap();
let later = forwarded(EID, 2).to_line().unwrap();
fs::write(dir.journal(), [first.as_slice(), &vec![0u8; lost.len()], later.as_slice()].concat()).unwrap();
let (_journal, records) = dir.open().unwrap();
assert_eq!(records, vec![reserve(EID, 1, "pay", "INV-1", 1000)]);   // rid 2's forward is gone
assert!(!fs::read(dir.journal()).unwrap().windows(later.len()).any(|w| w == later.as_slice()));
```

**Probe B**, added to `src/registry.rs` tests with the fixture's journal handle exposed. It passed, which confirms R-02:

```rust
registry.hold_until_resumed("unsynced".to_owned(), Some(marker.clone()));
fixture.journal.close(&Record::Stopped { boot_id: "00000000-0000-4000-8000-000000000000".to_owned() }).unwrap();
assert!(registry.resume(&host()).is_err());          // Err(Unavailable)
assert!(!marker.exists());                           // already deleted
assert_eq!(registry.start(&host(), "a").err(), Some(ControlError::NeedsResume)); // in memory only
```

## Appendix B: fail-before probes for R-07 and R-12

Run on `3014c5a`, the tree before the fixes, with a probe test added to each module (`reports/gate1-logs/r07-r15/probes-3014c5a.patch`, local). Each probe passes only if the old code has the bug.

```text
PROBE R-12 (3014c5a): restore(INV-1001,1) then allows(inv-1001,1) = true; insert(INV-2002) then contains(inv-2002) = false
test engine::tests::probe_r12_old_claims_miss_a_respelled_invoice ... ok
PROBE R-07 (3014c5a): evict() of a connection whose request waits unread = Ended
test serve::tests::probe_r07_old_evict_ends_a_connection_waiting_on_the_pep ... ok
```
