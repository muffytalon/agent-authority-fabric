# CLAUDE.md: pep-sidecar

This file is the table of contents. The rules are in `.claude/rules/`, which Claude Code loads at the start of every session, as it loads this file and the team memory. Code, hooks, CI and the plans cite the section numbers below ("CLAUDE.md §2") and the invariant IDs ("F-10"), so both stay fixed.

## §0 Team memory (read first)
Every session starts from the team memory: its principles, footguns and workflow only tighten, and loosening one needs the owner's approval in `docs/team/ratchet-log.md`.
@docs/team/MEMORY.md

## §1 Project overview
`pep-sidecar` is an OS-isolated, stateful OAuth-native Policy Enforcement Point (PEP) sidecar for AI agent payments and tool execution, written in Rust `1.97.1` (Edition `2024`; `rust-version` is also `1.97.1`, so no older compiler is claimed or supported). Everything architectural is specified in `SPEC.md`.

## The rules (loaded in every session)
| § | Rules | File |
|---|---|---|
| §2 | The verification loop: eight commands after every edit, and the gate on every commit and push | [.claude/rules/verification-loop.md](.claude/rules/verification-loop.md) |
| §3 | Rust and Clippy coding rules, with the test-module lint header (F-02) | [.claude/rules/rust-coding.md](.claude/rules/rust-coding.md) |
| §4 | Security invariants F-03 to F-16 | [.claude/rules/security-invariants.md](.claude/rules/security-invariants.md) |
| §5 | The clean-session audit gate: a separate session audits every pushed range | [.claude/rules/audit-gate.md](.claude/rules/audit-gate.md) |

## Read when the task needs it
| When | Read |
|---|---|
| A design question | `SPEC.md` |
| Finding code, a plan code, or the tests that hold an invariant | `docs/reference/README.md`: the code map, the glossary, invariants mapped to code |
| Starting work: the order of steps, and what needs the owner | `docs/team/workflow.md` |
| Reviewing a PR | `docs/team/review-protocol.md` |
| The evidence behind a footgun | `docs/team/footguns.md` |
| A loop, CI, Gate 1 or G4 failure | `docs/reference/runbooks/` |
| An audit report, or a push the audit refused | `docs/reference/runbooks/audit.md` |
| Decisions and the as-built log | `WEEK2_PLAN.md` |
| Open review findings | `reports/Week2 adversarial review.md` |
| Gate status | `reports/Gate1 results.md` |

## Changing these files
CLAUDE.md and `.claude/rules/` belong to the owner (WEEK2_PLAN §6): changing a rule needs the owner's decision first (`docs/team/workflow.md`, step 2). Keep every section number and F-ID; a new section is a new rule file plus a row above. CLAUDE.md keeps CRLF line endings (FG-10); the rule files are LF.
