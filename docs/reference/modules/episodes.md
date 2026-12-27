# Episodes: `src/registry.rs`, `src/actor.rs`, `src/control.rs`, `src/tokens.rs` (L2)

## `src/registry.rs`: who may start, and which tokens are live
| Symbol | Line | Contract |
|---|---|---|
| `Registry::start` | `:311` | `HostAuthority` only. Refuses while held (`NeedsResume`), while the intent is busy, or once `episodes` are live. Mints the eid, the engine (from the intent's ledger), the actor and the token |
| `Registry::admit` | `:647` | Looks the token up by the digest of its exact bytes, under a lock with no crypto. Then the claims, the rate bucket (`take`, `:717`) and the connection share |
| `Registry::end` | `:420` | Refuses the episode's tokens, then tells the actor to end |
| `hold_until_resumed`, `resume` | `:266`, `:282` | The R1 (c) hold. `resume` commits `Resumed`, then removes the marker; a failure keeps both the hold and the marker (R-02, fixed) |
| `Registry::unresolved`, `reconcile` | `:497`, `:537` | `HostAuthority` only (F-10). Lists, and ends, the unresolved payments of idle intents; they work while held. `reconcile` marks the intent busy, commits `reconciled` without the lock, then changes the stored ledger, the claim and, last, the unresolved set (P-7) |
| `restore_blocks` | `:80` | Boot's unresolved set and invoice claims. Shares `claims_invoices` (`:69`) with `reconcile` (P-9) |
| `connection_share` | `:102` | `connections / episodes`, at least 1 |

## `src/actor.rs`: one thread per episode, which owns the engine
| Symbol | Line | Contract |
|---|---|---|
| `Actor::run` | `:387` | Host events first (H1), then one agent message, then deadlines |
| `on_agent` | `:434` | Takes no `&HostAuthority` (F-13). `Disconnected` releases only calls in `waiting` |
| `on_call` | `:453` | evaluate; then forward, wait for step-up, or deny and ratchet |
| `journal_reserve` | `:544` | A payment's `reserve` record is queued; a failure releases the reservation |
| `forward` | `:576` | The re-check, the proof (while `Held`), the worker, the `allow` line, `forwarded` (`write_ahead`), `mark_forwarded`, then the request goes |
| `matching`, `approve`, `decline` | `:905`, `:931`, `:948` | An approval must match eid, rid, `action_digest` and amount |
| `on_upstream`, `settle_payment` | `:983`, `:1016` | The broker's outcome becomes `Settlement`; a lost leg is `Unknown` |
| `ratchet` | `:787` | Commits (fsyncs) a ratchet rise before the reply |

## `src/control.rs`: the operator's messages
`parse` (`:187`) handles `start_episode`, `end_episode`, `pending`, `resume`, `trusted_input`, `approve`, `decline`, `unresolved` and `reconcile`. The error codes, `needs_resume` among them, are in `ControlError`. A `reconcile` names what the operator found, and `Evidence::result` (`src/journal.rs:185`) allows each finding one result; the table is in the module's docs.

## `src/tokens.rs`: JWS, proofs and the replay cache
| Symbol | Line | Contract |
|---|---|---|
| `mint_episode_token`, `admit_minted_episode` | `:729`, `:794` | ES256, `typ: pep-episode+jwt`; the claims checked are peer uid, epoch, idle time and expiry |
| `issue_call_proof`, `verify_call_proof` | `:1197`, `:1238` | `typ: pep-callproof+jwt`, 60 s; strict base64url and low-S |
| `ReplayCache`, `admit` | `:1277`, `:1325` | Keyed by `jti`; refuses `iat <= boot_second` (`:1325`); a full cache refuses |
| `os_entropy` | `:249` | `/dev/urandom`; never getrandom (G5) |
