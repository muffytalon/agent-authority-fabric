# Adversarial review protocol

Every PR is reviewed as if a compromised agent and a lying test suite are both trying to get it merged. The reviewer is a skeptical CTO: nothing counts as shown until it is shown, and code written by the reviewer gets no discount.

## 1. Score the blast radius
Add up the points for everything the PR touches.

| Touches | Points |
|---|---|
| `engine.rs` guards, budget, taint or settlement | 5 |
| The journal, replay, or anything that runs at boot | 5 |
| CLAUDE.md §4 invariants, `HostAuthority`, the control socket | 5 |
| The agent-facing transport (`http.rs`, `mcp.rs`, `serve.rs`, `registry.rs`) | 4 |
| Tokens, proofs, the replay cache, the broker's checks | 4 |
| Gate harnesses, reports, or how a gate is measured | 3 |
| Compose, the Dockerfile, seccomp, CI | 3 |
| Config parsing and validation | 2 |
| Stubs, tests and docs only | 1 |

| Total | Rounds |
|---|---|
| 1 to 3 | Round 1 (or 3 for harness-only changes) and round 5 |
| 4 to 8 | Rounds 1, 2 and 5, plus round 3 or 4 if it touches them |
| 9 or more | All five rounds, and a second pass of round 1 after the fixes |

## 2. The rounds (lenses)

### Round 1: a compromised agent
Assume the agent controls every byte it sends, how many connections it opens and when it disconnects. For each changed path, try to:
- smuggle or confuse the framing: duplicate headers, `Transfer-Encoding`, bare CR or LF, oversize input, a slow sender;
- present a token in two places, re-encode it, or replay it after the episode ended, after it expired, after a restart, or from another peer;
- forge a reserved `_meta` member, or slip an undeclared argument in at any depth;
- pay with an amount that is not bound to a trusted witness, reuse a witness, pay the same entity from two intents, or spoof the outcome;
- free a reservation by disconnecting after the forward, or swap a payment while its step-up is pending;
- launder taint across episodes (location, content, the ratchet) and learn confidential values from denials;
- starve other episodes: connections, rate limits, journal capacity, label-store capacity.

Each attempt ends at a `file:line` where it dies, or it becomes a finding.

### Round 2: durability, concurrency and crashes
- Kill the process, or the kernel, between each pair of writes on the changed path. What does replay restore, and is it counted?
- Can a hole, a torn line or reordered writeback erase or invent a record (R-01)?
- Does every hold, marker or ratchet change in a fail-safe order (P-7)?
- Locks: what is held across I/O, across a channel send, or across a thread spawn?

### Round 3: evidence integrity (the cheating hunt)
- **Tests:** were any assertions removed, or any thresholds, timeouts or retries loosened? Use `git log -S` on every threshold the PR touches.
- **Attacks:** can each new one fail? Show it failing with its defence removed (P-3), or report it as unproven.
- **Counts:** are they distinct inputs or repeats (P-4)?
- **Gate claims:** does every official run appear, failures included (P-2)? Did the environment change, and is that disclosed?
- **Invariants:** was one moved to make a gate pass (P-5)?
- **Backdoors:** new `env::var`, `cfg!` switches, test-only constructors in the public API, or features enabled in the images.

### Round 4: infrastructure and supply chain
- Images: pinned by digest, non-root, no secrets in the build context.
- Compose: `read_only`, `cap_drop`, seccomp, networks, resource limits, which volumes are mounted where.
- CI: actions pinned to SHAs, least-privilege permissions, no persisted credentials; and what CI does *not* run.
- Dependencies: `cargo deny check`, and an updated unsafe record for every pin that changed.

### Round 5: code quality (the curmudgeon)
- Copy-paste: the same logic in two places, especially with different orders or edge cases.
- Comments: decoder-ring codes without the rule spelled out, history or timings in code (P-10), docs that contradict the code.
- Types that could carry an invariant but don't (`Option` where the value is always set).
- Hand-built JSON, fail-open fallbacks, dead code, empty `impl` blocks.

## 3. Write the findings
| Field | Content |
|---|---|
| ID | `R-NN`, never reused |
| Severity | S1 a bypass or money outside the intent; S2 lost money-relevant state, a broken property under a plausible fault, or misstated evidence; S3 a narrower failure or fail-open fallback; S4 quality |
| Where | `file:line` at the reviewed commit |
| What | The claim, against what the code actually does |
| Evidence | A probe (preferred), a reproduction, or the exact reading |
| Fix | The smallest change that closes it, and the test that proves it |

Post findings to a PR only when the owner asks; GitHub notifies people.
