# Upstream: `src/forward.rs`, `src/upstream.rs`, `src/poll.rs`, `src/lockfile.rs`, `src/schema.rs`, `src/stubs/broker.rs` (L2)

## The PEP side
| Symbol | Line | Contract |
|---|---|---|
| `forward::tools_call_request` | `src/forward.rs:171` | The only bytes the PEP sends upstream: the canonical name and arguments, and a `_meta` the PEP builds (F-16) |
| `forward::read_upstream_reply` | `src/forward.rs:99` | Exactly one response with the PEP's id. The outcome is read from `result._meta` or `error.data` |
| `forward::within_request_profile` | `src/forward.rs:152` | The PEP's own body must pass the broker's parse (RV5 V2) |
| `BrokerClient` | `src/upstream.rs:114` | Checks the broker's peer, with deadlines. `connect_by` (`:309`) connects on a helper thread so the deadline holds |
| `residence_us` | `src/upstream.rs:106` | O1's residence measurement |
| `poll::fetch`, `poll::poll` | `src/poll.rs:60`, `:213` | `server/discover`, then every `tools/list` page, compared by canonical bytes |

## The lockfile and schemas
| Symbol | Line | Contract |
|---|---|---|
| `lockfile::load_signed` | `src/lockfile.rs:201` | Verifies the DSSE envelope against a threshold of distinct signer keys, one role each |
| `check_schema` | `src/lockfile.rs:704` | The strict schema's leaves are exactly the policy's argument pointers |
| `ArgSchema::accepts` | `src/schema.rs:141` | The JSON Schema subset; `additionalProperties: false` everywhere |

## The stub broker (`src/stubs/broker.rs`)
| Symbol | Line | Contract |
|---|---|---|
| `load`, `serve` | `:119`, `:286` | Its own config; warms its pools to `warm_threads` |
| `Broker::handle`, `call` | `:407`, `:490` | Proof-less calls only for `tools/list` and `server/discover`. A `tools/call` needs a proof, checked at `:558` |
| `expected_payment` | `:771` | A payment's amount and currency, read from the forwarded arguments |
| `strip_params_meta` | `:797` | Drops the PEP's `_meta` before the tool sees the request |
| `settle` | `:887` | The tool's `status` becomes the outcome. A duplicate outcome key makes it `unknown` |
| `without_reserved` | `:832` | Strips reserved members from a read's result. **R-10**: its fallback returns the unstripped value |
| `error_reply` | `:935` | Errors built by hand (R-15) |
