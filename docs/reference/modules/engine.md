# `src/engine.rs` (L2)

The policy engine: 3,678 lines of production code and 4,551 of tests. Everything that decides whether a call runs, and everything that changes a budget, is here.

## The guard pipeline
`Engine::evaluate` (`:2453`) runs `pre_pass` (`:2175`), then `check` (`:2203`), then `apply` (`:2269`). If `check` denies the call, `context_conf` ratchets to `pre_pass`'s level (F-09).

| # | Guard | Function | Denies when |
|---|---|---|---|
| 1 | `G_pin` | `pin_checks` (`:1850`) | The tool is not pinned, the epoch or lockfile digest differs, or its server is not `Serving` |
| 2 | `G_canon` | `g_canon` (`:3013`) | The shape is wrong, a reserved `_meta` member is present (`:3056-3067`), an argument is undeclared at any depth (`only_declared`, `:2891`), the schema rejects it, or the call id is a duplicate |
| 3 | `G_prov` | `g_prov` (`:3099`) | A payment has no witness, or its witness is already used (`:3114-3117`) |
| 4 | `G_entity` | `g_entity` (`:3121`) | The entity is of the wrong kind or not in the intent, or past `per_entity_max_uses` |
| 5 | `G_amount` | `g_amount` (`:3155`) | The currency differs, the amount is not a positive integer, it is over the per-call cap, or it is not equal to the witness leaf |
| 6 | `G_seq` | `g_seq` (`:3204`) | The transition is not allowed |
| 7 | `G_budget` | `g_budget` (`:3309`) | In-flight, call, record or byte quotas are full; the decline limit is reached; a payment is pending or the entity is claimed; the cumulative cap or `max_calls` would be passed |
| 8 | `G_label` | `g_label` (`:3417`) | The input's confidentiality is above the destination's clearance, or the witness leaves are not `Trusted` (`:3439-3449`) |
| 9 | `G_stepup` | `g_stepup` (`:3454`) | Never denies. It marks `needs_approval` when the amount is over `min(tool, intent)` |

`apply` (`:2269`) is the only mutation, in this order:
1. Claim the invoice PEP-wide.
2. Write the labels (all or none).
3. Update the budget, and add a `Held` or `AwaitingStepUp` reservation.
4. Add the call to `in_flight`.

A lost claim is reported as `G_budget`'s denial, and it ratchets.

## The reservation lifecycle
| From | To | By | Authority |
|---|---|---|---|
| — | `Held` or `AwaitingStepUp` | `apply` | — |
| `AwaitingStepUp` | `Held` | `approve_step_up` (`:2056`) | `HostAuthority` |
| `Held` | `Forwarded` | `mark_forwarded` (`:2475`) | — (the actor, at the point of forwarding) |
| `Held` or `AwaitingStepUp` | `Released` | `release_unforwarded` (`:2499`) | none; it refuses a `Forwarded` reservation |
| `Forwarded` | `Committed`, `Released` or `NeedsReconcile` | `settle` (`:2522`) | `HostAuthority` |
| `NeedsReconcile` | Committed or released, in the intent's stored `Ledger` | `Ledger::reconcile` (`:1163`), from `Registry::reconcile` or replay | `HostAuthority` ([episodes.md](episodes.md)) |

`commit` (`:2587`) and `release` (`:2614`) use checked arithmetic and refuse when the books disagree. `ledger()` (`:2132`) is what the next episode of the intent starts from.

## Taint (F-08)
- **Locations.** `StoreKey::new` (`:464`) normalizes keys. It refuses `%?#;\`, controls, invisible characters, empty or dot segments and surrounding whitespace, and lower-cases the ASCII keys of case-insensitive stores.
- **Writes.** `planned_writes` (`:3217`) records a write's location and its ancestors (`Below`), plus content digests.
- **Reads.** `label_tree` (`:3558`) joins the location's taint and any content taint into every leaf. Trusted tools skip the content lookup.
- **What gets content-indexed.** `is_taint_indexable` (`:588`) covers objects, non-empty arrays and strings of 16 bytes or more. Nothing else is indexed.

## Shared, PEP-wide state (`Shared`, `:1657`)
`labels`, `servers` (`ServerStates`, `:1445`), `unresolved` (`UnresolvedEntities`, `:1518`: each entity with the (eid, rid) of every unresolved payment to it, because each episode start inserts them again) and `claims` (`EntityClaims`, `:1590`).

## Open findings here
None. R-09 (an optional schema) and Round 5's two, the empty `impl` and `g_amount`'s `G_prov` denial (R-21), are fixed.

## Before you change it
- Guards stay pure. Only `apply`, `commit_record`, `settle` and its helpers mutate.
- Every new denial path must ratchet. Either return it from `check`, or set `context_conf` before returning.
- A new reservation state needs a row in `blocks_payment` (`:3285`) and in `ledger()`, and a replay rule in `src/journal.rs`.
