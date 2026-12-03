# Runtime: `src/main.rs`, `src/config.rs`, `src/decision_log.rs`, `src/peercred.rs`, `src/pool.rs`, `src/jcs.rs`, `src/stderr.rs` (L2)

## `src/main.rs`
| Symbol | Line | Contract |
|---|---|---|
| `main` | `:76` | `CONFIG`, `--check CONFIG` (the healthcheck) or `lock-scan CONFIG DRAFT` |
| `run` | `:136` | The boot order in [architecture.md](../architecture.md). It refuses an agent with the PEP's own uid unless `test_shared_uids` is set (R-03, fixed) |
| `spawn_signal_thread` | `:427` | SIGTERM or SIGINT writes `stopped`, then the process exits 0; a failed close exits non-zero |
| `check_fd_budget` | `:473` | Refuses to boot below the file descriptors the limits need |
| `first_polls`, `spawn_pollers` | `:581`, `:668` | Both apply a poll's outcome through one `apply_poll` (`:617`): quarantine in memory, then journal (R-14) |

## `src/config.rs`
| Symbol | Line | Contract |
|---|---|---|
| `load` | `:406` | The whole config, the signed lockfile included. `check_agent_uid` (`:481`) refuses an agent uid equal to the operator's or the broker's unless `test_shared_uids` is set (R-03) |
| `limits_section` | `:697` | Every `limits` member. `warm_threads` (`:672`) is optional, 0 to 64, and defaults to `connections` capped at 64 |
| `check_invoice_spellings` | `:771` | Refuses invoice ids that differ only by case, across intents too. Claims and the unresolved set key by the same fold, `engine::claim_key`, so claims restored from the journal are covered (R-12) |

## `src/decision_log.rs`
`decision` (`:181`), `overflow` (`:193`), `outcome` (`:223`) and `residence` (`:247`). Records with no episode, and denials past `MAX_EPISODE_DENIAL_RECORDS`, go to `decisions.jsonl.protocol`. Text the sender chose is clamped to 128 bytes. `disabled()` is test-only (R-13).

## `src/peercred.rs`
`require_peer` (`:254`) and `bind_safe_listener` (`:354`) implement F-11 and F-12. The root-only tests run in CI.

## `src/pool.rs`
`Pool::warm` (`:71`) and `Pool::spawn`. A rendezvous hand-off to a parked thread; with none parked, a new one starts. Threads above the floor end after 10 s idle.

## `src/jcs.rs`
`parse_with` (`:579`) has the request, result and definition profiles. Digests: `digest_value` (`:627`), `action_digest` (`:641`) and `origin_hash` (`:655`). `JcsObject::from_entries` (`:316`) sorts by UTF-16 and refuses duplicate keys. `ObjectWriter` (`:823`) writes a canonical object with no tree, members added in canonical order: every JSON object built outside test code goes through it (R-15).

## `src/stderr.rs`
`Stderr` (`:10`) writes every binary's diagnostics, one line each to a locked standard error; a binary names its lines once, in `const LOG` (R-20).
