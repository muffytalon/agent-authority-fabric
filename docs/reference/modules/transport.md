# Transport: `src/http.rs`, `src/mcp.rs`, `src/serve.rs` (L2)

## `src/http.rs`: the strict HTTP/1.1 subset
| Symbol | Line | Contract |
|---|---|---|
| `SINGLETON_FIELDS` | `:31` | `content-type`, `host`, `mcp-method`, `mcp-name`, `mcp-protocol-version` and `pep-episode` may appear once each |
| `read_request_capped` | `:334` | The agent socket: head and body capped by `limits` |
| `read_request` | `:320` | The control socket: `Caps::MAX` (16 KiB of head, 1 MiB of body) |
| `head_lines` | `:545` | Refuses bare CR or LF, non-ASCII, obs-fold, more than 64 fields, `Transfer-Encoding` and `Content-Encoding` |
| `content_length` | `:590` | Exactly one `Content-Length`, digits only, at most the cap |
| `read_response` | `:697` | The PEP reading the broker's reply, under the same rules |

Nit: `Headers::iter` (`:134`) says "names as sent", but `parse_field` (`:626`) lower-cases them.

## `src/mcp.rs`: U1 steps 2 to 13
`check` (`:212`) runs the steps; the full table is in the module's docs at `:8-21`. The token rule (`AgentRequest::episode_token`, `:124`):

| Method | Where the token may come from |
|---|---|
| `tools/call` | `_meta["dev.pep-sidecar/episode"]` only |
| `tools/list` | `_meta`, or else the `Pep-Episode` header |

Wherever both are present, they must match (`:273-277`). The engine gets the agent's params under a PEP-assigned id (`engine_request`, `:143`).

## `src/serve.rs`: the sockets
| Symbol | Line | Contract |
|---|---|---|
| `accept_agents` | `:320` | When the pool is full, evict a connection that already has its answer, else the oldest one that is not admitted, once it has had `EVICT_GRACE` (5 ms, `:166`). Admitted connections are never evicted |
| `serve_agent_tracked` | `:435` | The peer check, then framing, then `mcp::check`, then `route` |
| `route` | `:529` | `server/discover` and `subscriptions/listen` need no token. `tools/list` is answered from the pins, for serving servers only |
| `call` | `:603` | Sends to the actor; times out after `call_timeout` (step-up wait + upstream timeout + 5 s) |
| `watch` | `:644` | One byte or EOF before the answer counts as a disconnect |
| `serve_control` | `:668` | The operator's peer check, then one control request |
| `answer_control` | `:697` | The only place `ControlRequest`s become `HostAuthority` calls |

A full pool ends only a silent connection: nothing it sent waits unread (a `MSG_PEEK | MSG_DONTWAIT` peek) and no whole request has been read from it, so a connection waiting on the PEP is never ended for its age (R-07). The eviction rationale is RV5 V7 (WEEK2_PLAN Appendix D).
