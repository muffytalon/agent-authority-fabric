# Runtime: `src/main.rs`, `src/config.rs`, `src/decision_log.rs`, `src/peercred.rs`, `src/pool.rs`, `src/jcs.rs` (L2)

## `src/main.rs`
| Symbol | Line | Contract |
|---|---|---|
| `main` | `:75` | `CONFIG`, `--check CONFIG` (the healthcheck) or `lock-scan CONFIG DRAFT` |
| `run` | `:139` | The boot order in [architecture.md](../architecture.md). It refuses an agent with the PEP's own uid unless `test_shared_uids` is set (R-03, fixed) |
| `spawn_signal_thread` | `:430` | SIGTERM or SIGINT writes `stopped`, then the process exits 0; a failed close exits non-zero |
| `check_fd_budget` | `:476` | Refuses to boot below the file descriptors the limits need |
| `first_polls`, `spawn_pollers` | `:587`, `:651` | **R-14**: the same outcome `match` twice, in opposite orders |

## `src/config.rs`
| Symbol | Line | Contract |
|---|---|---|
| `load` | `:406` | The whole config, the signed lockfile included. `check_agent_uid` (`:481`) refuses an agent uid equal to the operator's or the broker's unless `test_shared_uids` is set (R-03) |
| `limits_section` | `:697` | Every `limits` member. `warm_threads` (`:672`) is optional, 0 to 64, and defaults to `connections` capped at 64 |
| `check_invoice_spellings` | `:769` | Refuses invoice ids that differ only by case, across intents too. R-12: claims restored from the journal are not covered |

## `src/decision_log.rs`
`decision` (`:179`), `overflow` (`:191`), `outcome` (`:221`) and `residence` (`:245`). Records with no episode, and denials past `MAX_EPISODE_DENIAL_RECORDS`, go to `decisions.jsonl.protocol`. Text the sender chose is clamped to 128 bytes. **R-13**: `disabled()` is public.

## `src/peercred.rs`
`require_peer` (`:254`) and `bind_safe_listener` (`:354`) implement F-11 and F-12. The root-only tests run in CI.

## `src/pool.rs`
`Pool::warm` (`:72`) and `Pool::spawn`. A rendezvous hand-off to a parked thread; with none parked, a new one starts. Threads above the floor end after 10 s idle.

## `src/jcs.rs`
`parse_with` (`:568`) has the request, result and definition profiles. Digests: `digest_value` (`:616`), `action_digest` (`:630`) and `origin_hash` (`:644`). `JcsObject::from_entries` (`:316`) sorts by UTF-16 and refuses duplicate keys.
