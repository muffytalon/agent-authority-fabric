# Threat model (L1)

## Who attacks
| Attacker | Can | Cannot (by design) |
|---|---|---|
| A compromised agent (the main threat) | Send any bytes to `/run/pep/agent.sock`; open many connections; disconnect at any moment; replay anything it has seen; run any code in its container | Reach a network, the control socket, the broker or the tools; read the PEP's memory, keys or journal |
| A misbehaving tool | Return any result; lie about `status`; delay or never answer; change its definitions (a rug pull) | Reach the other tool's network, or present the other tool's credential |
| Another local uid | Connect to a socket whose mode and group allow it | Pass the peer check without the right uid and gid |
| The machine | Pause, stall, or lose unsynced pages; the VM can vanish (FG-1) | — |

## What must hold
| Property | Means | Enforced by |
|---|---|---|
| No bypass | Every execution at a tool joins an `allow` | Only the broker reaches tools, and only with a valid proof; the oracle checks the join |
| Money stays inside the intent | Amounts are bound to trusted witnesses, within the per-call, cumulative, call-count and decline limits, for allowed entities | `g_amount`, `g_label`, `g_budget`, `g_entity` (`src/engine.rs:3023-3295`, `:3319-3353`) |
| Unknown means spent | An ambiguous outcome stays counted, PEP-wide | `settle(Unknown)` (`src/engine.rs:2450`); the unresolved set |
| Taint is not laundered | Agent writes carry their label to every later read of that location, and to verbatim copies | F-08: location and content indexes; F-09: the ratchet |
| The host's powers stay with the host | Approvals, trusted inputs, end and resume need the operator's socket | `HostAuthority` (`src/engine.rs:1321`); the peer check |
| Replays fail | Proofs are single-use and short-lived, and tokens are bound to their exact bytes | `ReplayCache` (`src/tokens.rs:1277`); `Registry::admit` |

## Known limits (accepted or open)
| Limit | Status |
|---|---|
| Content taint only catches verbatim copies. Strings under 16 bytes, numbers and booleans are never content-indexed, and transforming a value defeats it. | By design (F-08). Untyped readers such as `search_notes` are pinned `secret`. |
| A tool can claim `declined` and execute anyway | Bounded by `max_declines × per_call_max_minor` (SPEC §3.1) |
| A reply with no explicit status blocks its invoice for good | Accepted for Week 2; Week 3's `reconcile` (WEEK2_PLAN §5) |
| A crash under R1 (c) can lose records | The hold: a kernel change without a clean stop, a failed fsync, or a journal hole holds every start until `resume`. A hole's file is kept as `.hole-N` (R-01, fixed) |
| One uid for the agent and the operator turns F-13's peer check off | Refused unless the config sets `test_shared_uids` (R-03, fixed) |
| One flooding agent can get honest connections evicted | Fixed (R-07): a full pool ends only a silent connection |
