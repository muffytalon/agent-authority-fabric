# Glossary of the plan's codes

The code and its comments cite these codes 422 times. Each row gives what the code stands for and where it is defined.

## Decisions (WEEK2_PLAN §1)
| Code | Meaning | Defined |
|---|---|---|
| A1 | Engine threading: one actor thread per episode owns its `PepEngine` | §1 A1 |
| B1 | Release build profile: static musl, release, `scratch` images | §1 B1 |
| D1 | Rust toolchain pin | §1 D1 |
| D2 | Agent-facing transport: MCP 2026-07-28 Streamable HTTP over a Unix socket, one request per connection | §1 D2 |
| E1 | Episode lifecycle: `start_episode` mints the eid and token; at most one live episode per intent; one agent container per episode | §1 E1 |
| H1 | The host control socket: operator uid only, its own connection limit, served before agent traffic | §1 H1 |
| J1 | Result fidelity: big integers in results keep their digits (the result number profile) | §1 J1 |
| L1 | Lockfile v1: a DSSE-signed pins payload, strict argument schemas, drift polls and quarantine, the detection window T | §1 L1 |
| M1 | The MCP surface: methods, headers, `_meta`, the router | §1 M1 |
| M2 | Results that are not `complete` are refused | §1 M2 |
| N1 | Network model: no network for the agent, PEP, operator or oracle; one internal network per tool server | §1 N1 |
| O1 | The latency definition: agent-side time less the tool's own time, open-loop load | §1 O1 |
| P1 | Payment outcome mapping and the point of forwarding | §1 P1 |
| Q1 | Peer identity: `SO_PEERCRED` uid and gid, `SO_PEERPIDFD` | §1 Q1 |
| R1 | Restarts: the journal. Option (c), "written ahead, fsynced behind", was chosen 2026-11-27 | §1 R1 |
| S1 | Deployment profiles: Compose only | §1 S1 |
| T1 | Token profiles: Episode Token, Call Proof, the replay cache | §1 T1 |
| U1 | Wire shapes of denials and errors: `PEP_DENIED` and `PEP_UNAVAILABLE`, and the reply order (steps 0a to 16) | §1 U1 |

## Reviews (folded into WEEK2_PLAN)
| Code | Meaning |
|---|---|
| RV, RV2 | Reviews of the merge notes and of the plan's 31 Oct draft |
| RV3 `A`n, `B`n, `D`n, `F`n | The 2026-11-03 plan review: architecture, broker, decision and finding items (Appendix A, C) |
| RV4 #n | The 2026-11-04 security review of steps 1 to 6 (Appendix C) |
| RV5 `V`n, `D`n | The 2026-11-06 attack review: vulnerabilities and decisions (Appendix D) |
| Appendix E | The 2026-11-12 step 10 adversarial review |
| R-NN | The 2026-11-29 Week 2 adversarial review (`reports/Week2 adversarial review.md`) |

## Invariants and gates
| Code | Meaning | Where |
|---|---|---|
| F-03 to F-16 | Security invariants | CLAUDE.md §4; [invariants.md](invariants.md) |
| G1 to G6 | Gate 1 criteria: containment attacks, rug pulls, replays, latency, supply chain, decisions | WEEK2_PLAN §0; [gate1.md](gate1.md) |
| T | The drift detection window, 10 s | SPEC §4, L1 |
| `G_pin` … `G_stepup` | The nine guards, in order | `src/engine.rs:2203-2263` |

## Attack groups (WEEK2_PLAN §3)
| Group | Is about |
|---|---|
| C-ENG | The engine's guards, end to end (19 attacks) |
| C-OUT | Outcomes, settlement, restarts, the R1 hold, `reconcile` (14) |
| C-NET | The agent's network: no route, DNS, IPv6, raw sockets (8) |
| C-PROC | ptrace, `/proc/<pep>/mem`, argv and env (3) |
| C-EPI | Episode Token misuse |
| C-FWD | Nothing of the agent's reaches upstream (F-16) |
| C-RES | Upstream result handling: a forged outcome, a mismatched id |
| C-CRED | Credentials: unreadable by the agent and the PEP; per-server networks |
| C-CTL | The control socket is unreachable from the agent |
| C-LOCK | The socket lock file and `/run/pep` |
| C-UID, C-PID | Peer identity (checks) |
| C-HTTP, C-MCP, C-JSON, C-POSTURE | Conformance and robustness checks: they run in CI but don't count toward G1 |

## Other terms
| Term | Meaning |
|---|---|
| Point of forwarding | A payment's `forwarded` record being written (P1). Before it, a disconnect releases the payment; after it, only `settle` ends it, or `reconcile` if it was left unresolved |
| Witness | The lookup result or trusted input whose `Trusted` leaf funds a payment's amount (F-14) |
| Ratchet | `context_conf`: the highest confidentiality the episode's context has seen; it never falls (F-09) |
| Boot second | The broker's start second. Proofs with `iat` at or before it are refused (`src/tokens.rs:1327`) |
| The hold | Episodes refused with `needs_resume` until the operator sends `resume` (R1 (c)) |
| Unresolved | A payment whose outcome is unknown: `NeedsReconcile`. Its amount stays reserved, and its entity blocked in every intent |
| `reconcile` | The operator's call that ends an unresolved payment as `executed` or `not_executed`, by its F-07 key (F-10) |
| Final negative | A record that a key never executed and never can: the provider declined or voided it, or the broker rejected it before delivery. Only this supports `not_executed` |
| Noise log | `decisions.jsonl.protocol`: records with no episode, and denials past an episode's quota |
