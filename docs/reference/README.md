# pep-sidecar reference

A map of the Week 2 build. Each level adds detail, and every claim points at code. Line numbers are as of the R-01 to R-03 fixes (2026-11-29, the commit after `9467f16`); the review report cites `9467f16` itself. When a line has moved, find the symbol by name.

## Levels
| Level | Read it to | Pages |
|---|---|---|
| L0 | Find your way around, and decode the plan's codes | this page, [glossary.md](glossary.md) |
| L1 | Understand the system: processes, trust, invariants, gates | [architecture.md](architecture.md), [threat-model.md](threat-model.md), [invariants.md](invariants.md), [gate1.md](gate1.md) |
| L2 | Change a module safely | [modules/](modules/) |
| L3 | Run something | [runbooks/](runbooks/) |

## L2 modules
| Page | Covers |
|---|---|
| [modules/engine.md](modules/engine.md) | `src/engine.rs`: the nine guards, budget, taint, settlement |
| [modules/transport.md](modules/transport.md) | `src/http.rs`, `src/mcp.rs`, `src/serve.rs`: the agent and control sockets |
| [modules/episodes.md](modules/episodes.md) | `src/registry.rs`, `src/actor.rs`, `src/control.rs`, `src/tokens.rs` |
| [modules/journal.md](modules/journal.md) | `src/journal.rs`: R1, replay, the boot hold |
| [modules/upstream.md](modules/upstream.md) | `src/forward.rs`, `src/upstream.rs`, `src/poll.rs`, `src/lockfile.rs`, `src/schema.rs`, `src/stubs/broker.rs` |
| [modules/runtime.md](modules/runtime.md) | `src/main.rs` boot, `src/config.rs`, `src/decision_log.rs`, `src/peercred.rs`, `src/pool.rs`, `src/jcs.rs`, `src/stderr.rs` |
| [modules/harness.md](modules/harness.md) | `src/stubs/`, `src/bin/`, `tests/`, `compose/` |

## L3 runbooks
| Page | Use it when |
|---|---|
| [runbooks/verification-loop.md](runbooks/verification-loop.md) | You've made any change (CLAUDE.md §2) |
| [runbooks/gate1-suite.md](runbooks/gate1-suite.md) | You're running or re-running Gate 1 |
| [runbooks/g4-latency.md](runbooks/g4-latency.md) | You're running G4, or a run missed |
| [runbooks/ci.md](runbooks/ci.md) | CI failed, or you're changing the workflow |
| [runbooks/audit.md](runbooks/audit.md) | An audit report came back, or the audit refused a push (CLAUDE.md §5) |

## Reading order for a new engineer
1. `SPEC.md` §1 and §3.3 to §3.4.
2. [architecture.md](architecture.md), then [threat-model.md](threat-model.md).
3. [invariants.md](invariants.md), with CLAUDE.md §4 (`.claude/rules/security-invariants.md`) open beside it.
4. [modules/engine.md](modules/engine.md), then [modules/episodes.md](modules/episodes.md).
5. `reports/Week2 adversarial review.md`, for what is known to be wrong.

## Source documents
| Document | Holds |
|---|---|
| `CLAUDE.md` | The table of contents: §0 imports `docs/team/MEMORY.md`, §1 is the overview, and §2 to §4 point to `.claude/rules/` |
| `.claude/rules/` | The loop (§2, `verification-loop.md`), the coding rules (§3, `rust-coding.md`), the invariants F-03 to F-16 (§4, `security-invariants.md`) and the audit gate (§5, `audit-gate.md`), loaded in every session |
| `SPEC.md` | Architecture, digests, token and proof profiles, the roadmap |
| `WEEK2_PLAN.md` | The decision register (§1), build order (§2), interfaces (§2a), the Gate 1 suite (§3), containers (§4), forward constraints (§5) and the as-built log |
| `reports/Gate1 *.md` | Gate 1's results, latency, mutation and sabotage reports |
| `reports/Week2 adversarial review.md` | The Week 2 review and its open findings |
