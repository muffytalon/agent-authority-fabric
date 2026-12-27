# Architecture (L1)

## Processes and trust
| Process | uid:gid | Network | Seccomp | Holds | Code |
|---|---|---|---|---|---|
| agent | 20001:20001 | none | AF_UNIX only | An Episode Token on stdin | `src/bin/stub-agent.rs` (Gate 1 stand-in) |
| pep | 20002:20002 | none | AF_UNIX only | `HostAuthority`, both per-boot keys, the journal | `src/main.rs` and the library |
| broker | 20003:20003 | `tools_a`, `tools_b` | Docker default | Tool credentials, the replay cache | `src/stubs/broker.rs` |
| operator | 20004:20004 | none | AF_UNIX only | Nothing; it talks to the control socket | `src/bin/stub-operator.rs` |
| tool-a, tool-b | 20005, 20008 | one each, internal | Docker default | Their own state | `src/stubs/tool.rs` |
| oracle | 20006:20007 | none | AF_UNIX only | Read-only log mounts | `src/stubs/oracle.rs` |

The source of truth is `compose.yaml`; SPEC §1 explains why.

## Sockets and volumes
| Path | Owner, mode | Who connects | Peer check |
|---|---|---|---|
| `/run/pep/agent.sock` | 20002:20001, 2750 dir, 0660 socket | agent | uid and gid 20001 (`src/serve.rs:441`) |
| `/run/pep-ctl/ctl.sock` | 20002:20004 | operator | uid and gid 20004 (`src/serve.rs:669`) |
| `/run/broker/broker.sock` | 20003:20002 | pep | The broker checks the PEP; the PEP checks the broker (`src/upstream.rs:114`) |
| `/run/pep-pub/call-proof.pub` | 20002:20003 | broker, read-only | — (written by `src/main.rs:545` `publish_key`) |

Socket binding goes through `bind_safe_listener` (`src/peercred.rs:354`, F-11 and F-12). Volumes: `pep-state` (the journal, on disk), `pep-log` (the decision log, on disk since R-08), and `broker-state`.

## One `tools/call`, end to end
1. **Accept.**
   - `accept_agents` (`src/serve.rs:320`) takes a slot.
   - When the pool is full, it evicts the oldest connection that has not been admitted (`src/serve.rs:276-298`).
2. **Peer check, then framing.**
   - The peer check (`require_peer`) runs before any byte is read.
   - `read_request_capped` (`src/http.rs:334`) then reads the request.
3. **MCP checks, steps 2 to 13** (`mcp::check`, `src/mcp.rs:212`).
4. **Token, rate limit and connection share** (`Registry::admit`, `src/registry.rs:647`).
5. **To the episode's actor.** `serve::call` (`src/serve.rs:603`) sends `AgentMessage::Call` with a fresh PEP id, and starts a disconnect watcher.
6. **Guards.** `Actor::on_call` (`src/actor.rs:453`) runs `PepEngine::evaluate_raw`, which is `check` (pure, guards 1 to 9) followed by `apply` (the only mutation) (`src/engine.rs:2203`, `:2269`).
7. **Journal the reservation.** A payment's `reserve` record is queued (`src/actor.rs:544`).
   - A step-up waits in `waiting` until the operator approves, declines or the wait times out (`src/actor.rs:515-538`).
8. **`Actor::forward`** (`src/actor.rs:576`):
   1. the re-check;
   2. the Call Proof, issued while the reservation is `Held`;
   3. the worker;
   4. the `allow` log line;
   5. a payment's `forwarded` record (the point of forwarding);
   6. `mark_forwarded`;
   7. the request goes to the worker.
9. **The broker** (`Broker::call`, `src/stubs/broker.rs:491`):
   1. verifies the proof (`:558`);
   2. recomputes the digest and the F-07 key;
   3. adds the credential;
   4. forwards;
   5. maps the tool's status to an outcome (`settle`, `:887`).
10. **The reply.** `Actor::on_upstream` (`src/actor.rs:983`) settles the payment (`settle_payment`, `:1016`), records the result (`record_result_raw`, `src/engine.rs:1911`), makes any ratchet rise durable, and answers.

## Boot
`src/main.rs:135` `run`, in order:
1. Block the stop signals; load the config.
2. Claim `HostAuthority`.
3. Open the journal: truncate a torn tail, or keep a holed file as `.hole-N` and mark it, then replay.
4. Read the boot id; write `boot`; start the signal thread.
5. Restore the labels and the quarantines, then the unresolved entities and the invoice claims (`registry::restore_blocks`).
6. Generate the keys and publish the proof key.
7. Run the first poll of every server, then start the pollers.
8. Open the decision log.
9. Build the registry; apply the hold if the last run may have lost records.
10. Serve the control socket, then the reaper, then warm the pools.
11. Bind the agent socket last.

## Where state lives
| State | Lives in | Survives a restart via |
|---|---|---|
| Budgets, entity uses, unresolved reservations | `Ledger` per intent (`src/engine.rs:1120`) | `reserve`, `forwarded`, `outcome` and `reconciled` records |
| Taint labels | `JournaledLabels` (`src/journal.rs:1469`) | `taint` records |
| The ratchet | `EpisodeState::context_conf`, kept per intent | `ratchet` records |
| Quarantines | `ServerStates` (`src/engine.rs:1445`) | `quarantine` records, keyed by lockfile digest |
| Tokens, keys, the replay cache | Memory only | Nothing: a restart invalidates them by design |
