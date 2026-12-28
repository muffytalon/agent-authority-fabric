# Team memory: the ratchet

CLAUDE.md imports this file, so every session starts from it. Entries only tighten: anyone may add a rule or make one stricter, but loosening or removing one needs the owner's written approval, recorded in [ratchet-log.md](ratchet-log.md) with the date and the reason. Detail lives in the linked files, so keep this one short.

## Principles

| ID | Rule | Origin |
|---|---|---|
| P-1 | Fail closed, and prove the closed path with a test that fails if the path opens. | CLAUDE.md §4 |
| P-2 | A gate is met by evidence, not argument. Record every official run, failed ones included, with the tree, the date and any change to the environment. | R-04 |
| P-3 | An attack counts toward a gate only once it has been seen to fail with its defence removed. Report "held" and "proven able to fail" separately. | R-05 |
| P-4 | A count measures distinct inputs. Report repeats, but never count them toward a threshold. | R-11 |
| P-5 | Never move an invariant to meet a gate without the owner's decision, and record it as a trade-off with its residual risk. | R-06 |
| P-6 | Boot never destroys durable state it cannot explain. Keep it aside for the operator and hold. | R-01 |
| P-7 | Order changes fail-safe: write the record that keeps a hold before removing the thing that set it. | R-02 |
| P-8 | Test-only configuration must be explicit in the config and impossible to reach by accident in production. | R-03 |
| P-9 | One rule, one implementation. A rule that must exist twice (for example in Rust and in Python) names its twin in a comment beside each copy. | `jws_at` / `JWS` |
| P-10 | A comment states what the code does and why. Dates, run counts and timings on this machine go in commits and the plan, never in code. | Round 5 |
| P-11 | Probe a suspected flaw before reporting it: a failing test or a reproduction beats an argument. | review method |
| P-12 | Certainty over reasoning: whenever a run, probe or check can settle a question, run it, and never argue that an old result still holds. Reasoning picks what to run and speeds the work; it never stands in for the run, and a prediction never grows a fix. | the owner, 2026-12-03 |
| P-13 | A trusted uid never runs what a less trusted uid can write: no git in a repo it does not own (the repo's config runs commands), and no build or test of that uid's code. Work crosses to it only as data, such as a git bundle. | D7 review (R9) |

## Footguns

One line each here; the evidence for each is in [footguns.md](footguns.md).

| ID | Footgun |
|---|---|
| FG-1 | Windows pauses or shuts down the WSL2 VM without warning. `/tmp` is wiped on reboot, and the scratchpad can be too. |
| FG-2 | Anything else running during a G4 block perturbs it: analysis scripts, and any other session's work (edits fire the cargo-check hooks, greps, transcript passes). "Holding cargo and Docker" is not quiet. |
| FG-3 | The broker refuses Call Proofs issued in its boot second. Anything that restarts it waits until that second has passed. |
| FG-4 | A drift poll that fails while the broker is down suspends that server until the next poll, 4 to 6 s later. |
| FG-5 | `docker compose up` takes seconds longer than `docker start`. Use `docker start` when timing matters. |
| FG-6 | `pgrep -f PATTERN` inside a shell loop matches that loop's own command line. Wait on explicit PIDs. |
| FG-7 | A bare substring check for secrets (such as `eyJ`) matches random base64url by chance. Match the credential's structure instead. |
| FG-8 | `compose/latency.py` overwrites the G4 report every block; the history must be kept somewhere else (P-2). |
| FG-9 | A journal hole (a NUL with data after it) is kept as `journal.jsonl.hole-N` and holds every start until `resume` (R-01, fixed). Never delete a `.hole-N` copy before the operator has checked its payments against the provider's own records, by F-07 key, and its writes against the tools; the broker's log can lose lines in the same crash. |
| FG-10 | CLAUDE.md uses CRLF line endings. Edit it with a CRLF-aware tool. |
| FG-11 | Cargo trusts mtimes, and Docker's COPY preserves them, so a stale cached binary can ship. The Dockerfile touches the sources to prevent it. Never remove that. |
| FG-12 | The e2e and RV5 worlds, and the D2 spike's run against the real PEP (`spikes/d2-transport/real_pep.py`), run every component as one uid and so set `"test_shared_uids": true`, which turns F-13's peer check off. Without that flag the PEP refuses such a config (R-03, fixed). Never set it anywhere else. |
| FG-13 | The project's cargo-check hooks run in `$CLAUDE_PROJECT_DIR`, the main clone, so they never check an edit made in a second worktree. The VM has about 3.5 GB, so a cargo build beside a Compose image build can run it out of memory. A second worktree checks its own edits, and runs cargo only when no gate run is live. |
| FG-14 | `docs/reference` pins lines two ways: `path:N`, and a bare `:N` under a heading or in a row that names the file. A remap that handles only `path:N` leaves the bare pins behind. Remap both, then check each pin against the symbol its row names (R-23). |
| FG-15 | Every checkout builds into the one `CARGO_TARGET_DIR`, and cargo tells checkouts of the crate apart only by mtime, so cargo in a tree older than another checkout's last build runs that checkout's code. `scripts/loop.sh` touches the sources first (R-24); before cargo by hand in a second checkout, touch its `.rs` files. |
| FG-16 | Hooks in the main clone's working tree gate every live session the moment they are edited, unreviewed. A hook edited mid-run can run a mix of old and new lines. Change gates in a copy, and only when no session is committing or pushing. |

## Workflow

Details: [workflow.md](workflow.md) and [review-protocol.md](review-protocol.md).

1. After every edit, run CLAUDE.md §2's eight commands. All eight must pass with zero warnings.
2. Commit or push only when the owner asks, and create a branch first when on `main`.
3. Every PR gets the adversarial review, with as many rounds as its blast radius calls for (review-protocol.md).
   Every pushed range also gets a clean-session audit (CLAUDE.md §5). Nothing is done on a session's own word.
4. Each finding has an ID, a severity, a `file:line` and evidence (a probe where possible). A fixed finding that generalizes adds a principle or a footgun here.
5. Gate runs are recorded whole (P-2), and every report says which tree each suite ran on.
6. Keep temporary files in the session scratchpad. Never run `rm -rf` outside it, and never remove every container: scope Docker cleanup to one project.

## Where things are

| What | Where |
|---|---|
| Code map, glossary of plan codes, invariants mapped to code | [docs/reference/README.md](../reference/README.md) |
| The Week 2 review and its open findings | [reports/Week2 adversarial review.md](../../reports/Week2%20adversarial%20review.md) |
| Architecture | `SPEC.md` |
| Decisions and the as-built log | `WEEK2_PLAN.md` |
