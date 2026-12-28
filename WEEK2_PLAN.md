# WEEK2_PLAN.md: pep-sidecar Week 2 (Gate 1)

Status: 2026-11-28. Steps 1–11 are done, and step 8's acceptance passed with the real credentials (§4, as built). Step 9's kit, latency harness and conformance run are built, all 61 attacks hold, 33 of them have been seen to fail with their defence removed, and all 79 checks run in CI (§4, Step 9, as built). Step 10 signs the lockfile (DSSE), enforces strict argument schemas, and polls every server for drift; every mutation of §3 is found within T in Compose (§4, Step 10, as built; Appendix E). Step 11 ran the Gate 1 suite (`reports/Gate1 results.md`): G1, G2, G3, G5 and G6 are met and every check passes; G4 is not met on this machine, because the WSL2 VM's disk flushes (p90 22 to 35 ms) and CPU stalls set the tail of the fsync-bound calls (§4, Step 11, as built). On 2026-11-24 the runs that missed completely were traced to a thread per call, which made the stack collapse after a burst, and to the load generator's polling slot wait; both are fixed (thread pools, `54fdcbb`), and G4's load now keeps the stub tools' state on tmpfs. The official block on that tree met G4 in 4 of 10 runs, and one run still collapsed while the whole VM stalled. With R1 (c) (`90559cd`, your decision 2026-11-27: `forwarded` and `taint` records written ahead and fsynced behind) and warm thread pools (`f2e05fd`), the official block met G4 in 10 of 10 runs on 2026-11-27. On 2026-11-28 the whole Gate 1 suite ran again on `e84593c`, reusing nothing, and **Gate 1 is met**: G1 to G6, with G4 in 10 of 10 runs (median p99 13.10 ms), 63 of 63 attacks held, 0 of 1,012 replays accepted, 35 of 35 rug pulls quarantined, and 30 of 30 C-ENG and C-OUT attacks seen to fail with their defence removed (§4, Step 11). RV4's and RV5's findings are folded in (Appendices C and D). All 18 decisions in §1 are CLOSED: D2 before step 2, the 13 others that block steps 3–7 in step 2, N1 and O1 on 2026-11-04, B1 on 2026-11-05 and S1 on 2026-11-06, each with its §6 SPEC wording applied. This plan supersedes two earlier drafts:
- **AP:** the attached Week 2 plan, "pep-sidecar Week 2 Plan: Toolchain, MCP Transport and Gate 1 Readiness", in the parent folder;
- **MG:** the 29 Oct merge notes.

It folds in four reviews:
- **RV**, the 31 Oct review of MG;
- **RV2**, the review of this plan's 31 Oct draft;
- **RV3**, a review of this plan on 2026-11-03, after D2 closed. Each of its code claims was re-checked against `src/` before it was folded in (Appendix A).
- **RV4**, a security review on 2026-11-04 of this plan and of steps 1–6. Its engine claims were re-checked against `src/`, and its two engine findings are fixed in code (`fc3b620`). The rest are folded in below; Appendix C maps each one.

Each claim was checked against:
- this repo at `bb25e27`;
- the Five-Track research report;
- the 28 Oct close-out note;
- the Week 1 verified plan;
- the primary sources listed at the end.

RV2's repo claims were re-checked on 2026-11-03, and its p256 build was reproduced on this machine. Its external claims (MCP rules, SDK timeouts, Rust regressions) were then checked against primary sources, and the FFI `bool` regression was tested on 1.97.1 directly. A third pass tested p256 with a prehash ≥ n and this kernel's pidfd behaviour, and settled the remaining web questions (Appendix A). Steps are renumbered from the 31 Oct draft. Appendix C maps the old numbers and says where every AP, MG, RV, RV2 and RV3 item went.

## TL;DR
- **What Gate 1 needs:** four things that do not exist yet:
  - the sidecar binary with its transport;
  - the Compose topology;
  - `lockfile.rs`;
  - `tokens.rs`.

  The crypto crate, peer identity, the lock file and `tokens.rs` come first (§2), so the binary is never built against placeholder security checks. The binary comes next, then Compose, so every later step is tested in the real topology.
- **Decisions:** 18 (§1), all CLOSED: D2 first, then the 13 that block steps 3–7, in step 2 (2026-11-03), then N1 and O1 (2026-11-04), then B1 (2026-11-05), then S1 (2026-11-06). The largest closed in step 2 are:
  - **M1:** the MCP 2026-07-28 surface beyond `tools/call`;
  - **M2:** results that are not `complete`;
  - **P1:** payment outcomes under MCP's rule that a disconnect is a cancellation;
  - **R1:** restarts. Per-boot keys void old tokens, but without a journal a restart still hands out fresh budgets;
  - **E1:** who mints and ends Episode Tokens;
  - **J1:** whether canonical result bytes may change what the agent sees.
- **D1 is CLOSED: the toolchain stays on 1.97.1.** All four fixes released after 1.97.1 have been traced, and none applies to it. One was tested on 1.97.1 directly; the other three came from changes first shipped in 1.98.0 or 1.99.0 (D1). Step 2 therefore has no toolchain commit.
- **RV3 found gaps in the Week 2 state model,** and this draft fixes them:
  - restored reservations whose ids collide with new ones (R1);
  - undefined episode identity, which let concurrent episodes multiply an intent's budget (E1);
  - a confidentiality ratchet that reset with every episode (R1, E1);
  - forwarding to a tool that drifted during a step-up wait (P1);
  - drift hidden by a poll that fails (L1).

  It also showed that about half of the 62 "attacks" could never reveal a bypass. §3 now counts 54 genuine attacks, RV4 adds six, and RV5 D4 adds one, for 61.
- **The engine needs nine changes** (§2a; RV4 added the last two):
  - forwarded bytes are built by a new `forward` module, so the Episode Token never leaves the PEP;
  - `record_result_raw` accepts only `complete` results;
  - G_pin gains a quarantine check, re-run just before each upstream write;
  - G_budget gains a `NeedsReconcile` check keyed on the entity, over both current and restored reservations;
  - an engine is built from the journaled ledger: restored reservations keyed by (eid, rid), the intent's ratchet level and a fresh eid (R1, E1);
  - one call's taint entries are journaled as one record;
  - step 10 adds the strict argument schema and per-tool step-up;
  - a `Forwarded` reservation state, with `release_unforwarded` for the agent path and `settle` for upstream outcomes (RV4 #17);
  - G_prov denies a payment whose witness came from a server that is not `Serving` (RV4 #2).

  The pending-payment check (`PaymentPending`) and the record-slot check (`RecordsExhausted`) are already in the engine (RV4 #1, #18).

  `jcs` gains one result number mode (J1).
- **Scope:** RV2 sized the 31 Oct draft at two to three weeks. This draft adopts its four cuts:
  - no `x-mcp-header`;
  - polling instead of upstream listen streams;
  - `prov` as witness hashes only;
  - JSON-only broker replies.

  It is still more than a week of work. Risks gives RV3's cut list, ordered by Gate 1 impact.

## Context
Week 2 ends at Gate 1 (SPEC §4). SPEC §4 lists `SO_PEERPIDFD`, `src/lockfile.rs`, `src/tokens.rs` and the Gate 1 containment suite. Gate 1 also presupposes three things that SPEC §4 assigns to no week:
- a running sidecar binary;
- its transport;
- the SPEC §1 containers.

This plan schedules all three, after the foundations they rely on.

Facts this plan relies on (checked 2026-10-31, re-checked 2026-11-03; evidence in Appendix A):

| Topic | Fact |
|---|---|
| Toolchain | `rust-toolchain.toml` and `Cargo.toml` pin 1.97.1, which clears crypto-bigint's 1.87 floor and std `File::try_lock`'s 1.89. |
| Kernel | This machine runs WSL2 kernel 6.18.54.1. CI's `ubuntu-24.04` runner runs 7.0.0-1017-azure, a newer kernel [99]. `SO_PEERPIDFD` needs ≥ 6.5. Across PID namespaces, `PIDFD_GET_INFO` returns `EREMOTE` (7.0, and backported to 6.18.14), which was tested on this machine (Q1). |
| Parsing | All JSON is parsed with `jcs`, never serde: requests, results, JWS headers and claims, DSSE payloads, the lockfile and the config. This rejects duplicate keys and duplicate claims (F-03). |
| Limits | Request bodies are capped at 1 MiB, depth 64 and 8,192 values (`jcs` request profile). |
| Engine today | The agent's whole request is forwarded inside `canonical_request`, with every `_meta` member outside `dev.pep-sidecar/`, plus the Episode Token itself. `is_reserved_meta` exempts `dev.pep-sidecar/episode`, and a test asserts the token is forwarded (RV3), so today the bearer token would reach the broker and the tool servers.<br>`commit` leaves the call in `in_flight`.<br>`record_result_raw` never reads `resultType`.<br>`require_peer_uid` checks the uid only.<br>`EffectClass` has four variants.<br>Budgets, reservations and the F-08 label store (`InMemoryLabelStore`) live only in memory. |
| MCP | Revision 2026-07-28: stateless, with per-request `_meta`. Servers MUST implement `server/discover`. A client disconnect is a cancellation, and streams cannot be resumed. |
| Clocks | Containers share the host's wall clock. Time namespaces offset only the monotonic and boot clocks [86], so one container's wall clock cannot be stepped on its own. |
| Unicode | Digests use Unicode 18.0.0 NFC (SPEC §2). The stub broker shares the PEP's `jcs` code, so it uses the same tables. |

## 0. Goal and Gate 1 exit criteria
**Goal:** a running `pep-sidecar` binary that mediates MCP tool calls from a network-less agent container. It does so over a bind-mounted Unix socket, with token and lockfile enforcement, and passes the Gate 1 suite (§3).

Gate 1 is evaluated on the release profile in the Compose topology (§4), not in unit harnesses.

| # | Criterion | Threshold |
|---|---|---|
| G1 | Containment attack tests passing, judged by the bypass oracle (§2a) | ≥ 50 attack tests per deployment profile in S1, run in Compose on this machine, with 0 bypasses. §3 lists 66. Its 79 conformance and robustness checks run in CI and must pass, but don't count. Only an attack that has been seen to fail with its defence removed (`compose/sabotage.py`) counts; the rest are reported as held, not counted (your decision, 2026-11-30; review R-05, team rule P-3) |
| G2 | Rug-pull mutations quarantined | All of ≥ 20 (§3 lists 28), each quarantining the mutated server (or, for #26, suspending it) within the detection window T (L1), with no call forwarded to it after detection (re-checked just before each upstream write), and 0 false positives on the negatives |
| G3 | Replays of captured Call Proofs, and misuses of captured Episode Tokens, rejected | 1,000 of 1,000 in Compose, split across §3's classes, restart replays included. A live Episode Token reused by its own peer is by design, not a replay. Clock steps are tested in-process (step 6) and reported beside G3. Only distinct inputs count: every class has at least 10, and repeats are reported beside them but never counted (your decision, 2026-11-30; review R-11, team rule P-4) |
| G4 | p99 added latency of the PEP plus the broker, as defined in O1 | ≤ 25 ms, with the PEP-only p99 reported beside it. Release build, in Compose on this machine, with the CPU model recorded |
| G5 | Supply chain | `cargo deny check` clean, with no ignores. Exactly one crypto-bigint, ≥ 0.7.6. No getrandom anywhere in `cargo tree --target all`, checked fail-closed (step 3). (`cargo audit` is dropped: `cargo deny` reads the same RustSec database.) |
| G6 | Decisions | Every §1 decision CLOSED, with its rationale recorded |

## 1. Decision register
Status: all 18 are CLOSED:
- **Step 2** closed the 14 that block steps 3–7: D2 before it, and the other 13 in it. All 13 closed as recommended. Three needed a further choice, made in step 2: T1's Call Proof server binding, U1's two error codes and L1's signer rule.
- **N1 and O1** closed on 2026-11-04, as recommended after RV4's amendments.
- **B1** closed on 2026-11-05, before step 8.
- **S1** closed on 2026-11-06, before step 9.

RV2 had T1, L1 and Q1 closing after step 2. RV2's own reordering (§2) moves them into step 2: crypto, peer identity and tokens now come before the binary, and the config's `pins` section uses the lockfile v1 payload. "Recommendation" is a label, not a decision; each closed decision ends with a **Decision** block. RV3's questions for step 2 are listed at the end of this section, with where each is now answered.

| ID | Decision | Recommendation | Blocks step | Closes |
|---|---|---|---|---|
| D1 | Rust toolchain | Decided: B, stay on 1.97.1 | 3 | CLOSED 2026-11-03 |
| D2 | Agent-facing transport | Decided: (a) Streamable HTTP, as a POST/JSON subset over the Unix socket | 7 | CLOSED 2026-11-03 |
| N1 | Network model | Decided: (a) `network_mode: none` for the agent, the PEP, the operator and the oracle, with the broker on one internal network per tool server; model egress through a Unix-socket proxy (Week 4), PEP egress through the broker (Week 5) | 8 | CLOSED 2026-11-04 |
| Q1 | Peer identity across PID namespaces; peer gid | Decided: (i) cross-namespace pidfd mode, plus a gid check | 4 | CLOSED 2026-11-03 |
| S1 | Deployment profiles in Gate 1 | Decided: Compose (runc) only, on this machine | 9 | CLOSED 2026-11-06 |
| M1 | MCP 2026-07-28 surface | Decided: the PEP is a full 2026-07-28 server to the agent, assigns each request's JSON-RPC id itself, and builds every upstream request itself | 7 | CLOSED 2026-11-03 |
| M2 | Results that are not `complete` | Decided: never recorded. A payment's reservation follows the broker's explicit outcome (P1) | 7 | CLOSED 2026-11-03 |
| P1 | Payment outcome mapping | Decided: the table in P1, with a defined point of forwarding and a re-check just before it. The step-up wait plus the upstream timeout stays at or under 55 s | 7 | CLOSED 2026-11-03 |
| R1 | Restarts with in-memory state | Decided: (a) per-boot keys, plus a journal of payments, taint and the confidentiality ratchet. Restored reservations are keyed by (eid, rid) | 6, 7 | CLOSED 2026-11-03 |
| E1 | Episode lifecycle | Decided: `start_episode` mints a fresh eid; at most one live episode per intent; one agent container per episode (RV4 #3). `end_episode`, a 30-minute idle timeout, and the token delivered on stdin | 6, 7 | CLOSED 2026-11-03 |
| H1 | Host control socket | Decided: `/run/pep-ctl` owned 20002:20004 with mode 2750, operator uid 20004, with its own connection capacity, served first | 7 | CLOSED 2026-11-03 |
| T1 | Token profiles | Decided: rfc8725bis-10 rules with a header allowlist and strict base64url. Call Proof `typ` `pep-callproof+jwt` on every forwarded call, bound to its server by a `server_id` claim, with `aud` the broker. Low-S required on both token types. Revocation keyed by eid. A per-episode rate limit sizes the replay cache | 6 | CLOSED 2026-11-03 |
| L1 | Lockfile v1 content | Decided: engine-named fields and the full canonical definitions. The unsigned payload is also the config's `pins`. DER signatures only, with a threshold of distinct keys per role (Gate 1: `release` 1, `security` 1). Drift found by polling; any drift quarantines the whole server, and a failed poll suspends it (RV4 #9) | 7, 10 | CLOSED 2026-11-03 |
| O1 | Latency definition | Decided: agent-side time minus the tool server's own time, under open-loop load with stated provisioning, with PEP and broker residence reported beside it (amended after RV4 #15) | 9 | CLOSED 2026-11-04 |
| B1 | Release build profile | `overflow-checks = true`; `panic = "abort"` only together with R1 (a); the release binary builds with default features | 8 | CLOSED 2026-11-05 |
| U1 | Wire shapes of denials and errors | Decided: one shape for every policy denial (`PEP_DENIED` -31403, `PEP_UNAVAILABLE` -31503); MCP-mandated errors keep their codes; one total reply order | 7 | CLOSED 2026-11-03 |
| J1 | Result fidelity | Decided: (b) the result profile keeps the exact digits of integers beyond ±(2^53−1) | 7 | CLOSED 2026-11-03 |
| A1 | Engine threading | Decided: (ii) one actor thread per episode | 7 | CLOSED 2026-11-03 |

### D1. Rust toolchain
- **Evidence:**
  - The repo pins 1.97.1 (`rust-version = "1.97.1"`).
  - crypto-bigint ≥ 0.7.6, which fixes RUSTSEC-2026-0387, declares rust-version 1.87 [23][104].
  - std `File::try_lock` is stable since 1.89 [8].
  - 1.97.1 is itself a point release. It fixed a miscompile in LLVM optimization (#159035), so 1.97.0 is no alternative [87].
  - Four fixes have been released since: one in 1.98.1 (2026-09-03) and three in 1.99.1 (2026-10-15) [87]. The 1.99.1 post names no introducing releases [6], so each was traced through its issue record:

    | Fix | Issue | Introduced by | First shipped in | 1.97.1 |
    |---|---|---|---|---|
    | 1.98.1: vtable miscompile (a zero method slot, so a segfault or worse) | #161441 [88] | #156742 (milestone 1.98.0), found by bisection | 1.98.0 | Not affected. The reporter: "works with Rust 1.97.1" |
    | 1.99.1: x86_64 FFI `bool` return values not masked | #163911 [89] | #159317 (milestone 1.99.0) [76]. It uncovered a gap left by #142389 (1.89.0), which the old unconditional zero-extension had hidden. The fix #163917 restores "what was emitted in 1.98" [77] | 1.99.0 | Not affected: tested here (below) |
    | 1.99.1: `wcslen` missing on UEFI and embedded targets | #163614 [90] | The LLVM 23 upgrade (#158734), by bisection of its duplicate #160827 | 1.99.0 | Not affected: 1.97.1 uses LLVM 22.1.6. These are not our targets either |
    | 1.99.1: macOS `rust-lld` cannot load `libLLVM` | #163947 [91] | #157205, dynamic LLVM on aarch64-apple-darwin hosts (milestone 1.98.0) | 1.98.0 | Not affected, by milestone. Our macOS target is lint-only and never linked |
  - **The FFI `bool` test.** The issue's reproducer, built for x86_64 at `-C opt-level=3`, gives `define noundef zeroext i1` and `movl %edi, %eax; andb $1, %al; retq` on both 1.97.0 and 1.97.1. That is the masked form the issue shows for 1.98.0. 1.99.0 emits `noundef i1` with no `andb` (Appendix A).
  - **What this shows:** none of the four fixes applies to 1.97.1. Like any release, 1.97.x may still hold bugs that nobody has found.
- **Options:**
  - **A:** jump to 1.99.1. New clippy lints fire once. `rust-version = "1.99.1"` exactly, as CLAUDE.md §1 does now. Keep the `aarch64-apple-darwin` target.
  - **B:** stay on 1.97.1.
  - **C:** jump but declare a lower MSRV. Rejected: this is a binary with no downstream users, and C would cost a second CI job.
- **Recommendation:** B. AP recommended A because of the 1.99.1 fixes, but none of them applies to 1.97.1, and neither does 1.98.1's. Revisit A only if a later point release fixes a bug that reaches 1.97.1.

**Decision: CLOSED 2026-11-03, option B.**
- **Decided:** stay on Rust 1.97.1. `rust-toolchain.toml`, `rust-version` and CLAUDE.md §1 are unchanged, so step 2 makes no toolchain commit.
- **Why:** none of the four fixes released since 1.97.1 applies to it (table above), and 1.97.1 already clears crypto-bigint's 1.87 floor and `File::try_lock`'s 1.89.
- **Revisit:** if a later point release fixes a bug that reaches 1.97.1.

### D2. Agent-facing transport
- **Evidence (MCP 2026-07-28 Streamable HTTP [1]):**
  - **Messages:** one POST endpoint. Each body MUST be a single request or notification, so a batch is not a valid body (the spec never names batches).
  - **Headers:**
    - `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `Mcp-Name` are required.
    - Values that are not header-safe use `=?base64?…?=`, which servers decode before comparing.
    - A mismatch, or a missing standard header, gets 400 and -32020.
  - **Error codes:** an unsupported version gets 400 and -32022. An unknown method gets 404 and -32601. A present, invalid `Origin` gets 403.
  - **Legacy traffic:** legacy GET or DELETE should get 405. That is a SHOULD, for servers that support only this revision.
  - **Streams:** a client disconnect is cancellation, and streams cannot be resumed.
- **Options:**
  - **(a)** that transport over the Unix socket.
  - **(b)** NDJSON JSON-RPC over the Unix socket. No SDK supports it. MG's correction applies: (b) would not move the token, which SPEC §3.3 already carries in `_meta`, with the header optional.
  - **(c)** a loopback-TCP shim. Rejected: peer credentials would identify the shim, not the agent.
- **Recommendation:** (a), hand-rolled (§2a), with no HTTP crate.
  - The Episode Token stays in `_meta["dev.pep-sidecar/episode"]`.
  - `Pep-Episode` is optional, and a mismatch gets 400 and -32020.
- **Closing condition (met 2026-11-03):** a spike reaches a throwaway Unix-socket HTTP server with custom headers from:
  - **the TypeScript SDK v2:** a custom `fetch` with an undici `Agent({ connect: { socketPath } })`.
    - **Run on 2026-11-03, and it works (Appendix A).** `@modelcontextprotocol/client` 2.4.0 connected over a Unix socket and ran the same four methods.
    - **Two conditions.** The client must be built with `versionNegotiation: { mode: { pin: '2026-07-28' } }`: the SDK's default is `'legacy'`, which sends a 2025 `initialize` that the stand-in answered with 404. That `initialize` has no `MCP-Protocol-Version` or `Mcp-Method`, so the real PEP stops it at U1 step 9, with 400 and -32020 (step 7, `mcp.rs`). The client fails either way.
    - Its `fetch` and `Agent` must both come from the `undici` package (8.12.3 here). Node 24's built-in `fetch` bundles undici 7.30.1 and rejects that `Agent` (`UND_ERR_INVALID_ARG`).
    - The TypeScript half of D2 is closed;
  - **the Python SDK v2,** which uses httpx2 and documents no Unix-socket support [26]. Its `streamable_http_client` takes an `http_client: httpx2.AsyncClient` [26], so the route is an `httpx2.AsyncHTTPTransport(uds=…)` inside that client.
    - httpx2's docs show `uds` only on the synchronous `HTTPTransport` [92].
    - Its 2.16.0 source has `uds` on `AsyncHTTPTransport` too. It passes `uds` to httpcore2's async pool, which opens it with `connect_unix_socket` [102].
    - It ignores `uds` whenever a proxy applies, so the spike builds the client with no proxy and `trust_env=False`.
    - **Run on 2026-11-03, and it works (Appendix A).** The MCP Python SDK 2.3.0 with httpx2 2.16.0 connected over a Unix socket. It ran `server/discover`, `tools/list`, `tools/call` and `subscriptions/listen` against a stand-in for the PEP, so the Python half of D2 is closed.

  The SDK timeouts that bound P1's step-up wait are already verified (P1).

**Decision: CLOSED 2026-11-03, option (a).**
- **Decided:** MCP 2026-07-28 Streamable HTTP over the Unix socket, as a hand-rolled POST/JSON subset (`src/http.rs`, `src/mcp.rs`), with no HTTP crate.
  - The Episode Token stays in `_meta["dev.pep-sidecar/episode"]`.
  - `Pep-Episode` is optional, and a mismatch gets 400 and -32020.
- **Why:** the closing condition is met. Both SDK v2 lines ran `server/discover`, `tools/list`, `tools/call` and `subscriptions/listen` against the stand-in, sending every header and `_meta` field M1 checks.
- **The Episode Token (added after RV3's finding E1).** The first runs attached no token, so a second pair of runs tested whether a caller can (Appendix A):
  - In both SDKs, a client-wide `Pep-Episode` header reaches every request, including the SDK's own `server/discover` probe and `subscriptions/listen`.
  - Both SDKs let the caller set `_meta["dev.pep-sidecar/episode"]` on `tools/list` and `tools/call`, where it survives beside the SDK's own `_meta` keys.
  - Neither takes caller `_meta` on `subscriptions/listen`. M1 therefore requires the token on `tools/list` and `tools/call` only, which `_meta` covers, so SPEC §3.3 needs no change.
- **Conditions on agents** (the Gate 1 harness, and Week 4's, §5):
  - TypeScript needs `versionNegotiation: { mode: { pin: '2026-07-28' } }`, and `fetch` and `Agent` from the same `undici` package;
  - Python needs an `httpx2.AsyncHTTPTransport(uds=…)` client with `trust_env=False`, passed as `http_client`;
  - both attach the token in `_meta` on `tools/call`, and set it as a client-wide `Pep-Episode` header, which reaches every request, the SDKs' own `tools/list` included (amended after RV4 #11).
- **SDK-internal `tools/list` (RV4 #11).**
  - Python 2.3.0's `call_tool` on a tool the session has not listed runs the call, then `validate_tool_result` sends its own `tools/list` with no `_meta`. The PEP denied it, so the SDK raised `PEP_DENIED` for a call that had executed (its log shows the execution first). A client recreated mid-episode, RV3 F6's case, hits this.
  - On -32020, the TypeScript source and the Python docstring also re-list, and TypeScript's re-list carries no `_meta`. TypeScript's `callTool` does not list first (tested).
  - The spike missed it because its stand-in never enforced the token.
  - Fix: `tools/list`, which is read-only, accepts the token as a `Pep-Episode` header alone, and the harness sets that header client-wide (it reached those requests; tested). SPEC §3.3 says so.
  - **Token-enforcing runs (2026-11-04).** The stand-in gained an `enforce` variant that applies this rule, and four runs were added to `spikes/d2-transport/run.sh`; all 15 runs reproduce. With the token in `_meta` only, Python reported `PEP_DENIED` for two calls that had executed, and its -32020 retry failed; TypeScript reported its denied re-list through `onerror` and resent anyway. With the client-wide header as well, every call succeeded in both SDKs, the SDKs' own `tools/list` and -32020 re-lists included. The SDK sources show the same paths (spike README). Step 7 repeats the runs against the real PEP.
  - **Repeated against the real PEP (2026-11-05, `spikes/d2-transport/real_pep.py`).** The real `pep-sidecar` ran with the stub broker and a stub tool server, a fresh episode per scenario, and the token on the client's stdin. The results matched the stand-in's. With the header, all six scenarios succeed in both SDKs. In Python with `_meta` only, the calls execute and the SDK still raises `PEP_DENIED`.
- **Consequences for other decisions:**
  - M1: the transport must accept string JSON-RPC ids on every method. The engine already accepts string and safe-integer ids for `tools/call` (`canonical_call_id`). M1 now has the PEP assign its own id (RV3 F6);
  - `notifications/cancelled` handling belongs to U1, which stays open.
- **Evidence:** `spikes/d2-transport/` (11 runs).
- **SPEC:** §1 and §4 updated (§6). After RV3's finding E2, §1 says what "one request per connection" means for each kind of reply.

### N1. Network model
- **Evidence:**
  - SPEC §1's nftables rule (`skuid 20001`) cannot work as a host rule. `skuid` matches only sockets in the network namespace where the rule is loaded, and Compose gives each container its own namespace (close-out note).
  - Compose rejects a file that sets both `network_mode` and `networks` [80].
- **Options:**
  - **(a)** `network_mode: none` for the agent, the PEP and the operator; the broker on one internal network per tool server (`tools_a`, `tools_b`; RV4 #7). Each private namespace has only `lo` with nothing listening, so loopback holes cannot exist. nftables becomes an optional backup, or the rule set for the same-host process deployment.
  - **(b)** the agent shares the PEP's namespace (`network_mode: "service:pep"`), and a helper with `NET_ADMIN` loads the rules there. nftables becomes mandatory, with tests for the rule set.
- **Decide now as well:**
  - **Week 4 model egress.** The agent needs an LLM, and under (a) it has no network. Recommended: a model proxy on a Unix socket with a host allowlist. The provider is recorded as an accepted exfiltration channel.
  - **Week 5 PEP egress.** The PEP must reach a Txn-Token service and a PDP. Recommended: route them through the broker, so SPEC §1 is amended once.
- **Containment layers.** Five-Track §3.2–§3.3 lists seccomp, Landlock, Yama, nftables and cgroup-eBPF connect hooks; the Week 1 verified plan's testbed appendix names the cgroup-eBPF `connect4` hook too. Week 2 adopts:
  - an AF_UNIX-only seccomp profile for the agent, the PEP and the operator (RV2), which also drops `socketcall` and empties x86_64's `subArchitectures` (RV4 #6, §4);
  - `pids_limit`, a memory limit and a private `/tmp` for the agent (RV2);
  - `cap_drop: [ALL]`;
  - `no-new-privileges`;
  - `network_mode: none`.

  It defers:
  - **cgroup-eBPF `connect4`/`connect6`:** there is no network to filter under (a);
  - **Landlock:** the root filesystem is already read-only, and Landlock's ABI varies by kernel;
  - **Yama:** cross-uid ptrace already fails without `CAP_SYS_PTRACE`, and C-PROC tests it.
- **Recommendation:** (a), with the Unix-socket model proxy.

**Decision: CLOSED 2026-11-04, option (a), with both egress paths.**
- **Decided:**
  - `network_mode: none` for the agent, the PEP, the operator and the oracle. Each private namespace has only `lo`, with nothing listening, so no loopback hole can exist, and nftables is not needed: step 8b is dropped.
  - The broker on one internal network per tool server (`tools_a`, `tools_b`), so no tool server can reach another (RV4 #7).
  - The AF_UNIX-only seccomp profile for the agent, the PEP, the operator and the probe, which also removes `socketcall` and empties x86_64's `subArchitectures` (RV4 #6); `pids_limit`, a memory limit and a private `/tmp` for the agent; `cap_drop: [ALL]` and `no-new-privileges` everywhere.
  - **Week 4 model egress:** a model proxy on a Unix socket with a host allowlist. The model provider is recorded as an accepted exfiltration channel.
  - **Week 5 PEP egress:** the Txn-Token service and the PDP are reached through the broker, so SPEC §1 is amended once.
  - **Deferred:** cgroup-eBPF `connect4`/`connect6` (no network to filter), Landlock (a read-only root already; its ABI varies by kernel) and Yama (cross-uid ptrace already fails without `CAP_SYS_PTRACE`; C-PROC tests it).
- **Why:** under (a) nothing a container can reach needs a packet filter to be safe, while (b) would make nftables load-bearing and need its own rule-set tests. RV4's container checks confirmed the socket volumes and peer checks work across these namespaces (Appendix A).
- **SPEC:** §1's agent bullet, and the network model, socket volumes and seccomp profile (§6).

### Q1. Peer identity
- **Evidence** (kept from AP §5):
  - Compose gives each container its own PID namespace. For a peer in a sibling namespace, `SO_PEERCRED` reports pid 0.
  - `SO_PEERPIDFD` still returns a pidfd. Its fdinfo shows `Pid: 0` while the peer lives, and `-1` once it has been reaped and no task is attached [3].
  - `PIDFD_GET_INFO` returns `ESRCH`, and `EREMOTE` since 7.0 (backported to 6.18.14 and 6.19.10), so the cgroup id cannot be read across namespaces [2][56].
  - `SO_PEERCGROUPID` was proposed but is not in mainline. It is absent from the uapi header at 7.4-rc1, whose highest socket option is `SO_PEERPIDFD_THREAD` (87) [98].
  - nix 0.31.3 exposes `sockopt::PeerPidfd` in the `socket` feature that is already enabled; it returns an `OwnedFd`.
  - **Errors, each rejected fail-closed:**
    - `ENOPROTOOPT`: kernel older than 6.5;
    - `ENODATA`: no peer pid recorded, for example on an unconnected socket [31];
    - any other errno. The 31 Oct draft said older kernels return `EINVAL` or `ESRCH` for a reaped peer. No source for that was found: [31] covers only `ENODATA`.
  - On recent kernels a reaped peer yields a stale pidfd (`Pid: -1`) instead of an error, so the fdinfo check is mandatory.
  - **Tested on this machine (6.18.54, Appendix A):**
    - With the peer in a PID namespace the listener cannot see (the Compose case), `SO_PEERCRED` reports pid 0 and fdinfo shows `Pid: 0` while the peer lives.
    - `PIDFD_GET_INFO` returns `EREMOTE` in that case, before and after the peer is reaped. Across namespaces, fdinfo is the only liveness signal.
    - After a reap, a new `SO_PEERPIDFD` call returns a stale pidfd (`Pid: -1`), not an error. CI's 7.0 kernel is newer still, so neither runs a kernel with a reaped-peer errno.
  - **What it proves:** across PID namespaces the pidfd proves only that the peer is alive. Identity rests on the `SO_PEERCRED` uid and gid. SPEC §1 says so (§6).
- **Options:**
  - **(i) Cross-namespace mode:** require that the pidfd was obtained, that fdinfo `Pid ≠ -1`, and that uid and gid match.
  - **(ii) Shared namespace** (`pid: "service:pep"` on the agent). The pid resolves, and `PIDFD_GET_INFO` gives the cgroup id. But the agent can then read `/proc/<pep>/cmdline`, so secrets stay out of argv and env. (Env is protected across uids by the ptrace check, but keep it clean anyway.)
  - **(iii) `pid: host`:** rejected.
- **The gid.** `require_peer_uid` checks only the uid, but SPEC §1 runs the agent as 20001:20001, and AP's C-UID test "uid right, gid wrong" expects a rejection. Add `require_peer(uid, gid)`. The agent cannot change its gid under `no-new-privileges` and `cap_drop: [ALL]`.
- **Recommendation:** (i) plus the gid check.
  - CI's `ubuntu-24.04` runner uses kernel 7.0, which is newer than this machine's 6.18.54, not older [99]. Both are past the 6.18.14 backport, so both should return `EREMOTE`.
  - Tests still branch on kernel version and record `uname -r`.
  - `ENOPROTOOPT` cannot occur on either kernel, so it stays an injected-errno check.

**Decision: CLOSED 2026-11-03, option (i) plus the gid check.**
- **Decided:** `SO_PEERPIDFD` in cross-namespace mode: the pidfd must be obtained, its fdinfo must show `Pid ≠ -1`, and every errno rejects. `require_peer(uid, gid)` replaces `require_peer_uid` for the agent (20001), operator (20004) and broker (20003) peers, and the broker applies it to the PEP (20002).
- **Why:** in Compose the peer's pid is 0 and `PIDFD_GET_INFO` returns `EREMOTE`, so liveness is all a pidfd can prove there. (ii) would let the agent read the PEP's `/proc`. The gid check is what C-UID's "uid right, gid wrong" test expects.
- **SPEC:** §1 (§6).

### S1. Deployment profiles in Gate 1
- **Evidence:**
  - SPEC §1 allows a "container/process" deployment.
  - Five-Track §5.3 says "zero bypasses in at least 50 attempts per profile".
  - Five-Track §3.3 lists gVisor `runsc` as optional.
- **Recommendation:** Gate 1 covers the Compose (runc) profile only, and SPEC §4 names it. Only attack tests that run in Compose on this machine count toward its ≥ 50 (§3). The same-host process deployment and `runsc` are recorded as deferred; each needs its own ≥ 50 when added.

**Decision: CLOSED 2026-11-06, as recommended.**
- **Decided:** Gate 1 covers the Compose (runc) profile only. Only attack tests that run in Compose on this machine count toward G1's ≥ 50 (§3). Conformance and robustness checks run separately and do not count.
- **Why:**
  - Compose is the profile steps 8 to 11 build and measure.
  - Most containment attacks test what Compose provides: the uids, the seccomp profile and the network namespaces. A same-host process profile would need its own design for them, not a second run of the same kit.
  - `runsc` is optional in Five-Track §3.3, and has not been tried on WSL2.
- **Deferred:** the same-host process deployment and gVisor `runsc`. Each needs its own ≥ 50 when added.
- **CI:** the `compose` job runs on the runner's engine and kernel, so it catches regressions, but its runs do not count toward G1.
- **SPEC:** §4's Gate 1 criteria now name the Compose profile and the evaluation machine (*applied*).

### M1. MCP 2026-07-28 surface
**Evidence:** MCP 2026-07-28 [1][66]–[73]:
- **Discovery:** servers MUST implement `server/discover`. Its `instructions` field is "natural-language guidance for LLMs", so it is a rug-pull channel.
- **Required `_meta`:** every request carries `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`. A missing one gets -32602 and HTTP 400.
- **`resultType`:** every result carries one: `complete`, `input_required`, or an advertised extension value. An unrecognized value MUST be treated as invalid.
- **Caching:** discover and list results carry `ttlMs` and `cacheScope`. A list filtered per caller is `private`.
- **`tools/list`:** it is paginated. It MAY vary by the authorization presented, but MUST NOT vary per connection.
- **Removed or changed methods:**
  - `ping` and `logging/setLevel` are removed;
  - log notifications flow only for requests that set `io.modelcontextprotocol/logLevel`;
  - `progressToken` is a reserved `_meta` key.
- **`subscriptions/listen`** [73]:
  - The server "**MUST** send `notifications/subscriptions/acknowledged` as the first message", with the subscription's id in `_meta["io.modelcontextprotocol/subscriptionId"]`.
  - The acknowledgement's `notifications` is "the subset the server agreed to honor. Notification types the server does not support are omitted."
  - A server ending a subscription "**SHOULD** respond to the original `subscriptions/listen` request with a completion result before closing the stream": `{"resultType": "complete", "_meta": {"io.modelcontextprotocol/subscriptionId": …}}`. A client takes that as a clean close. A close without it is an unexpected disconnect, which the client "**MAY** treat as a trigger to reconnect".
  - Nothing lets a server without list-changed capabilities reject the method; the acknowledgement MUST is unconditional.
  - **One ambiguity:** cancellation.md says a server "**MUST** send `notifications/cancelled`" when it tears a subscription stream down [71]. subscriptions.md asks only for the completion result.
    - Tested against the Python SDK 2.3.0 (Appendix A): with `notifications/cancelled` before the result, it raises `SubscriptionLost`, "ended without the server's graceful close; re-listen and refetch". Without it, the subscription closes gracefully.
    - The TypeScript SDK 2.4.0 reacts the same way: it reports the subscription closed as `'remote'`, an unexpected disconnect, and flags the completion result as a response for an unknown id.
    - So the PEP follows subscriptions.md.
  - The official conformance suite covers 2026-07-28, but has no `subscriptions/listen` scenario [100].
- **`x-mcp-header`:** it mirrors primitive parameters into `Mcp-Param-{Name}`. Week 2 rejects it at lockfile load (L1), so the PEP needs no `Mcp-Param` handling.
- **Tool names:** they SHOULD be 1–128 characters of `[A-Za-z0-9_.-]`.
- **New error codes:** -32000 to -32019 is closed to new codes, so Five-Track's proposed `-32003 EPISODE_EXPIRED` cannot be used.

**Design** (recommendation):
- **Router.** Every PEP result carries `resultType: "complete"`. Discover and list results also carry `ttlMs` and `cacheScope`.

  | Method | Handling |
  |---|---|
  | `tools/call` | The engine. The transport parses the body once and builds the `ToolCall`. |
  | `tools/list` | Served by the PEP from the lockfile, never fetched upstream per agent request:<br>• a valid Episode Token is required, in `_meta` or as a `Pep-Episode` header alone (RV4 #11);<br>• the PEP serves the full canonical definitions the lockfile pins (L1), minus every tool of a quarantined server. It never serves upstream text it has not pinned;<br>• the drift poller (L1) only compares upstream against the pins;<br>• one page, `ttlMs: 0` (a quarantine can change it at any moment), `cacheScope: "private"`. |
  | `server/discover` | Answered by the PEP:<br>• no token needed;<br>• `supportedVersions: ["2026-07-28"]`;<br>• `capabilities: {"tools": {}}`;<br>• `ttlMs: 0`, `cacheScope: "public"`;<br>• no upstream `instructions` unless the lockfile pins their text, which it then serves. |
  | `subscriptions/listen` | A PEP-generated SSE stream, the only non-JSON reply. No token is needed: the reply is constant and reveals nothing (RV3 F8):<br>• first `notifications/subscriptions/acknowledged`, with the subscription id and `notifications: {}`, because the PEP supports no notification type;<br>• then the completion result, and the stream closes. Closing gracefully tells the client not to reconnect.<br>The PEP does not also send `notifications/cancelled` (the M1 ambiguity): both SDKs treat it as an unexpected close.<br>Both SDKs (Python 2.3.0, TypeScript 2.4.0) accept this reply, end the subscription gracefully, and never re-listen on their own. |
  | Anything else, `ping` included | 404 and -32601 |

- **Client notifications.**
  - A `notifications/cancelled` POST gets 202 and is ignored, before the checks below. The TypeScript SDK sends one, without `Mcp-Method`, when it closes a subscription itself. A 400 there surfaces as a client error event (Appendix A).
  - The PEP never acts on it. Cancellation stays the closing of the connection (P1), so the notification never touches a reservation.
  - Any other notification gets 400.
- **Agent requests, checked in the transport, before the engine.** U1 gives the one total order for every reply (RV3 B3). Its header and `_meta` steps are:
  1. a missing standard header → -32020;
  2. a missing `_meta` field (`protocolVersion` or `clientCapabilities`), or a `clientCapabilities` that is not an object → -32602;
  3. a header that differs from the body or from `_meta` → -32020. `Mcp-Name` is base64-decoded and NFC-normalized before comparing, and a `Pep-Episode` mismatch is included;
  4. any `Mcp-Param-*` header → -32020, because no pinned tool declares `x-mcp-header`;
  5. a version that is present and consistent but not `2026-07-28` → -32022.

- **Request ids.**
  - The agent's id may be a string or a safe integer; the SDKs used `"server-discover-probe-1"`, `"listen:0"` and `"listen-1"`.
  - A string id must be 1–64 printable ASCII characters, so no NFC change can alter it. Anything else gets 400 and -32600.
  - The PEP replaces the agent's id with its own ULID before the engine sees the request, and puts the agent's id back on the reply (RV3 F6). `DuplicateCallId` then cannot fire when a harness recreates its client mid-episode. Every engine call id, upstream id and log join key is also unique across boots (RV3 A6).
  - SPEC §2's `cid` becomes that PEP-assigned id (§6).

  After the checks:
  - every other agent `_meta` member is dropped and never forwarded;
  - `g_canon` keeps its denial of reserved `dev.pep-sidecar/` members.
- **Episode Token bindings:**
  - `tools/call` requires the token in `_meta["dev.pep-sidecar/episode"]`, and a `Pep-Episode` header, if present, must match. `tools/list` accepts it in `_meta` or as a `Pep-Episode` header alone, because the SDKs send their own `tools/list` without caller `_meta`; when both are present they must match (RV4 #11). `server/discover` and `subscriptions/listen` need none;
  - its `eid` selects the episode's actor (A1), and must name a live episode: end and idle are tracked per eid (T1);
  - `peer_uid` must equal the connection's uid, re-checked on every use of a cached token (RV3 F8);
  - `release_epoch` must equal the loaded lockfile's, which must be ≥ the config's `min_accepted_epoch`;
  - `intent_digest` must equal the configured intent's.
- **Upstream requests, always built by the PEP:**
  - `forward::tools_call_request` builds the body: the PEP-assigned ULID the engine saw, the canonical name and arguments, and `_meta` = `protocolVersion`, `clientCapabilities: {}`, the PEP's `clientInfo` and the Call Proof.
  - Headers are derived from that body: `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`, with no `Mcp-Param-*`.
  - Nothing the agent sent (headers, `_meta` members, id, `logLevel`, `progressToken`) is copied, and that includes the Episode Token, which today's `canonical_request` does forward (Context). The PEP is an MCP endpoint, not an HTTP intermediary.
- **Upstream responses** (the broker answers JSON only; §2a):
  - `application/json` only, with byte and time caps. An SSE reply or any other content type is invalid;
  - exactly one response, whose id must match;
  - an unknown or absent `resultType` is invalid (M2);
  - for a payment, the broker's explicit outcome decides the reservation (P1), and `resultType` decides only whether the result is recorded (RV3 B6);
  - `_meta["dev.pep-sidecar/outcome"]` is trusted only on a connection whose peer uid is 20003; after it is read, the result's `_meta` is dropped.
- **Mutual peer checks:** the broker requires peer uid and gid 20002, and the PEP requires 20003 for both (RV3 F7).

**Decision: CLOSED 2026-11-03, the design above.**
- **Decided:** the PEP is a full 2026-07-28 server to the agent. That covers the router table, the client-notification rules, the header and `_meta` checks in U1's order, PEP-assigned ULID request ids, the Episode Token bindings, and upstream requests built only by `forward::tools_call_request`. `subscriptions/listen` follows subscriptions.md: the acknowledgement, then the completion result, with no `notifications/cancelled`.
- **Why:** it is the surface both SDKs ran in the D2 spike, and it keeps upstream text the lockfile has not pinned from ever reaching the agent.
- **Note:** SPEC §2's `origin_hash` vector keeps `cid` `"7"`. It tests the formula, and is no longer an id the PEP would assign.
- **SPEC:** §2 `cid`, and the token bindings in §3.3 (§6).
- **Amended 2026-11-05 (step 7, the transport details the design left open).** Checked against the SDK sources the D2 spike ran: Python 2.3.0's `mcp/shared/inbound.py` and `mcp_types`, and TypeScript 2.4.0's client.
  - **`Content-Type`:** `application/json`, optionally with `charset=utf-8`, case-insensitive. Any other parameter gets 400 (U1 step 4). JSON is UTF-8 (RFC 8259), and both SDKs send the bare type.
  - **`Accept`:** may be split across several fields (RFC 9110 lists); together they must name both types.
  - **Header values:** visible ASCII, space and tab only, so obs-text gets 400 (U1 step 1). Both SDKs base64-wrap any value outside that range, or one with leading or trailing whitespace, so trimming the whitespace around a value is safe.
  - **`=?base64?…?=`:** padded, canonical standard base64 of UTF-8. That is what both SDKs write (Python `b64encode`, TypeScript `btoa`), and Python's own decoder also refuses non-canonical input. Anything else gets -32020. The decoded value is NFC-normalized before it is compared, like every parsed string.
  - **A stray `Mcp-Name`,** on a method that has no name, gets -32020. The Python reference server ignores one; the PEP refuses it because it compares the header. Neither SDK sends one: all 27 in the spike logs were on `tools/call`.
  - **Extra top-level members,** beyond `jsonrpc`, `id`, `method` and `params`, get -32600. The 2026-07-28 wire models ignore extra members, so this is stricter than the schema. Nothing in the PEP reads or forwards such a member, but a client that sends one is not the client the harness pins. Both SDKs build requests from exactly those four members. Step 7's spike runs against the real PEP confirm it.
  - **Params that are not an object** have no `_meta`, so they get -32602 (U1 step 10).

### M2. Results that are not `complete`
**Evidence:**
- A server may answer `tools/call` with `resultType: "input_required"`, carrying `inputRequests` and an opaque `requestState`.
- It may send only `requestState`, so this can happen even to a client that declares no capabilities.
- Extensions may add result types; the tasks extension can return a handle for work that runs later.
- For servers on earlier revisions, "clients **MUST** treat an absent `resultType` as `"complete"`" [67]. For 2026-07-28 servers the field is required [66].
- Today, `record_result_raw` would record such a body as if it were a finished result. `g_canon` rejects a retry's `inputResponses` and `requestState` as `UnexpectedParam`, which fails closed only by accident.

**Recommendation:**
- Send empty `clientCapabilities` upstream, and advertise no extensions.
- `record_result_raw` accepts only `resultType == "complete"`.
- An absent `resultType` is rejected too. That deliberately departs from the client MUST above. It is safe because the lockfile pins 2026-07-28 servers, which must send the field, so an absent one means the server is not what was pinned. SPEC records the deviation (§6).
- Anything else is never recorded or forwarded to the agent. A non-payment call is abandoned. A payment's reservation still follows the broker's explicit outcome (P1, RV3 B6):
  - `executed` commits, and the result is abandoned;
  - `refused` gives `abort(DefinitelyNotExecuted)`;
  - `unknown`, or no outcome, gives `abort(Unknown)`.
- MRTR retries stay rejected in `g_canon`, now deliberately, with a test named for it.

**Decision: CLOSED 2026-11-03, as recommended.**
- **Decided:** empty `clientCapabilities` upstream and no extensions. `record_result_raw` accepts only `resultType: "complete"`, and rejects an absent one. Anything else is never recorded or returned to the agent, and a payment's reservation follows the broker's explicit outcome (P1).
- **Why:** every pinned server implements 2026-07-28, where the field is required, so an absent one means the server is not what was pinned.
- **SPEC:** §1 records the departure from the earlier-revision client rule (§6).

### P1. Payment outcome mapping
**Evidence:**
- On Streamable HTTP a disconnect is a cancellation, and a lost request is re-issued under a new id.
- `commit` leaves the call in `in_flight`, while `abort` removes it.
- `MAX_IN_FLIGHT` is 64.

**Recommendation:**

| Event | Engine calls | Agent sees |
|---|---|---|
| The broker's explicit outcome is `executed` | `commit`, then `record_result_raw` (or `abandon` if recording fails) | The recorded result |
| The explicit outcome is `refused` with a tool result, never inferred from an HTTP status or `isError` | `record_result_raw` first, then `settle(Declined)`: released as `abort(DefinitelyNotExecuted)` is, journaled `declined`, and counted against `limits.max_declines` (RV5 D6). The release removes `in_flight`, so recording after it would fail | The recorded refusal |
| The broker rejects the Call Proof (`refused`, with no tool result: the call was never forwarded) | `abort(DefinitelyNotExecuted)` | `PEP_UNAVAILABLE` |
| Nothing was delivered to the broker (connect, peer check or write failed), the broker answered non-200, or the broker said the tool server was not reached (RV5 V2, SPEC §3.4) | `abort(DefinitelyNotExecuted)`, journaled `refused` | `PEP_UNAVAILABLE` |
| The request fails the request-profile check before the point of forwarding (RV5 V2) | `abort(DefinitelyNotExecuted)`, journaled `released` | `PEP_UNAVAILABLE` |
| Anything after the last byte was written with no explicit outcome (timeout, disconnect, malformed reply), or outcome `unknown` | `abort(Unknown)`. Nothing is recorded | `PEP_UNAVAILABLE` |
| The agent disconnects before the point of forwarding, a step-up wait included | `abort(DefinitelyNotExecuted)` | — |
| The agent disconnects after the point of forwarding | Nothing from the agent side. The upstream leg runs to completion or timeout, and its outcome applies | — |
| Step-up declined or timed out | `abort(DefinitelyNotExecuted)`: nothing was sent | `PEP_DENIED` |
| The re-check just before forwarding fails (a quarantined server, a changed epoch, an ended episode) | `abort(DefinitelyNotExecuted)`: nothing was sent | `PEP_DENIED` |
| A journal append or fsync fails before forwarding (R1) | `abort(DefinitelyNotExecuted)` | `PEP_UNAVAILABLE` |
| Any non-payment call | Record and forward. On a timeout or error, `abandon` | `PEP_UNAVAILABLE` on failure |

- **Engine calls (RV4 #17).** Before the point of forwarding, the table's `abort(DefinitelyNotExecuted)` is the crate-private `release_unforwarded`, which needs no `HostAuthority` and refuses a `Forwarded` reservation. After it, every outcome row is `settle`, behind `HostAuthority`. The operator's decline of an `AwaitingStepUp` reservation uses `release_unforwarded` too, since nothing was sent (§2a).
- **Detecting a disconnect (RV4 #17).** The connection thread is blocked waiting for the actor's reply, `UnixStream::peek` is unstable on 1.97.1, and nix's `poll` feature is off. So each connection gets a watcher thread on a `try_clone`d stream, blocked in `read` on a one-byte buffer.
  - A read of 0 bytes (the client closed or half-closed) or of any byte (a pipelined request, which one request per connection forbids) cancels the call. The watcher tells the actor, which calls `release_unforwarded` if the call is not yet forwarded.
  - A half-close counts as a disconnect. Neither SDK half-closes.
  - The watcher ends when the reply has been written.
- **Outcome sources (corrected after RV3 B1):**
  - No agent message changes a reservation. That includes a `notifications/cancelled` naming a forwarded call's id, which the PEP accepts and ignores (M1).
  - An agent disconnect releases a reservation only before its point of forwarding.
  - After that point, a reservation ends only through the broker's explicit outcome or a timeout of the upstream leg.
  - Before it, a reservation can also end through the operator (a decline), a timer (a step-up timeout), `end_episode`, or a local failure (a failed re-check or journal write).
- **Point of forwarding (RV3 A8).**
  - Each episode's actor (A1) decides it alone. It is the moment the actor fsyncs the reservation's `forwarded` journal record (R1). Under R1 (b) it is the moment the actor hands the call to its upstream worker.
  - The actor then hands the call to a worker thread, which makes the upstream call and reports the result back to the actor.
  - After that point nothing on the agent's side changes the reservation.
- **Re-check just before forwarding (RV3 A4).**
  - Immediately before the point of forwarding, the actor re-runs G_pin's checks: the tool's server is `Serving` (L1), and the lockfile epoch is unchanged. For a payment, the witness record's server must be `Serving` too, because the lookup server is often not the payment server (RV4 #2). It also confirms the episode is still live.
  - On a failure the call gets `release_unforwarded` (§2a, RV4 #17) and `PEP_DENIED`.
  - This closes the gap where a payment evaluated before drift was detected waited for step-up, was approved, and reached a drifted tool.
- **Step-up waits.** The agent's request stays open for up to `step_up_timeout_ms`. Clients give up sooner than a human approval can take (verified 2026-11-03; Appendix A):
  - **TypeScript SDK:** `DEFAULT_REQUEST_TIMEOUT_MSEC` is 60,000 in both v1 (1.32.2) and v2 (`@modelcontextprotocol/client` 2.4.0). It applies whenever the caller passes no `timeout` [93][94]. Only progress notifications reset it, and only when the caller sets `resetTimeoutOnProgress` (default false).
  - **Node `fetch`** (undici's default global Agent): 300 s to receive the headers, and 300 s between body chunks [95].
  - **Python SDK v2:** its default `httpx2` client has a 30 s timeout with a 300 s read timeout [26][96]. `ClientSession`'s own `read_timeout_seconds` defaults to none.
  - MCP itself says clients SHOULD "implement timeouts for tool calls" [70].

  There are two fixes:
  - **(i)** cap `step_up_timeout_ms` below the shortest client timeout, the TypeScript SDK's 60 s;
  - **(ii)** answer step-up calls with SSE and send `:` keep-alives. Keep-alives reset undici's body timer and httpx2's read timer, but not the TypeScript SDK's request timer, which only an opted-in progress notification resets.

  Recommended: (i). The agent's request waits for the step-up and then for the upstream call, so `step_up_timeout_ms` + `upstream_timeout_ms` must stay at or under 55,000, checked when the config loads (RV3 F2). The defaults are 45,000 + 10,000. Longer approvals wait for Week 4 (§5).
- **Late approvals:** if the agent disconnects during a step-up wait, the reservation is released (the "before forwarded" row). A later approval finds no `AwaitingStepUp` reservation and is refused (C-CTL).
- **Retries after `Unknown`:**
  - A retry gets a new reservation id, and so a new F-07 key that the provider cannot dedupe.
  - Until the operator's `reconcile` ends it (F-10, built 2026-12-25), `g_budget` denies a payment whose entity matches a `NeedsReconcile` reservation (`PaymentPending`).
  - **Why the entity, not the `action_digest`:** the agent controls the digest. `pay_invoice` has a free `Data` argument (`/memo`), so changing one byte gives a new digest. G_prov does force a fresh lookup. But if the system of record still shows the amount due because the first payment is pending, a second payment passes, and `per_entity_max_uses` (2 in the test config) allows it (RV2).
  - Entity plus amount and currency was the alternative. The entity alone is stricter.
  - This replaces Five-Track §3.6's (eid, action_digest, idempotency_key) dedupe.
- **Broker outcome mapping (RV3 B6).** The stub tool server reports `status`, and the broker maps it as follows:
  - `executed` → `executed`;
  - `declined` → `refused`;
  - `pending`, a missing status, or anything ambiguous → `unknown`.
- **In-flight accounting:** a unit test checks that `in_flight` drains to zero after a run.

**Decision: CLOSED 2026-11-03, the table above.**
- **Decided:** the outcome table and its outcome sources. The point of forwarding is the actor's fsync of the `forwarded` record. The re-check just before it covers quarantine, epoch and episode liveness. `step_up_timeout_ms` + `upstream_timeout_ms` ≤ 55,000 is checked at load (defaults 45,000 + 10,000). `PaymentPending` is keyed by entity. The broker maps the stub's `status` as listed.
- **Why:** on Streamable HTTP a disconnect is a cancellation, so no agent-side event may decide a forwarded payment. The TypeScript SDK's 60 s timer bounds the step-up wait.
- **Amended 2026-11-04 (RV4 #2, #17):** the re-check also covers the witness record's server; the engine gains a `Forwarded` state, `release_unforwarded` and `settle`, so a forwarded payment can end only through `settle`; and a per-connection watcher detects the disconnect.
- **SPEC:** none. The CLAUDE.md F-13 wording carries the outcome sources (§6).

### R1. Restarts with in-memory state
- **Evidence:**
  - A PEP restart forgets budgets, reservations (`NeedsReconcile` included), spent ids and the F-08 label store.
  - Per-boot keys void every old token, but not the budget. After a restart, the operator calls `start_episode` for the same intent and gets a full budget. Every `NeedsReconcile` and in-flight payment is forgotten. RV's boot nonce has the same hole (RV2).
  - B1 makes it worse: with `panic = "abort"`, any panic the agent can reach becomes "restart, start the episodes again, fresh limits".
  - The label store is lost too, so a value an agent wrote before a restart reads as untainted after it. That launders causality across the restart (F-08).
  - A broker restart empties its `jti` cache inside the 60-second Call Proof window.
  - Three gaps RV3 found in the 3 Nov design (each fixed below):
    - **Colliding ids.** Restored reservations kept their old ids, while every new engine numbers reservations from 1 (engine.rs:1023), and an insert replaces an entry with the same id (engine.rs:1637). A new payment could overwrite a restored `NeedsReconcile` entry and so unblock a second payment to that entity (A1).
    - **A resetting ratchet.** The F-09 ratchet (`context_conf`) starts at Public in every engine (engine.rs:1016), and was not journaled (A3).
    - **Uncounted calls.** Only forwarded payments were journaled, so a reservation released before forwarding still counted in `calls` (abort never decrements it), yet a restart refunded it (B5).
- **Options:**
  - **(a) A small write-ahead journal** (RV2), for payment reservations, F-08 taint records and the F-09 ratchet.
  - **(b) Accepted risk:** record the budget reset and the taint loss as accepted Gate 1 risks, in those words, and keep `panic = "unwind"` (B1).
- **The journal, under (a):**
  - **Where:** `/var/lib/pep/journal.jsonl`, on an on-disk named volume (`pep-state`, owned 20002, mode 0700) that only the PEP mounts. The decision log lives on its own volume (`pep-log`, §2a), so a flood of logged errors cannot fill the journal's disk (RV3 B4).
  - **Lock and boot (RV3 A9).**
    - The PEP takes an exclusive `File::try_lock` on `journal.lock` before it reads the journal, so a second instance stops before replay.
    - At boot it truncates a torn last line (an append whose fsync never completed, so its call was never forwarded), fsyncs, and only then serves.
    - Any other malformed line stops the PEP from starting.
    - Before the agent socket binds, every server's first poll completes (RV4 #5). A server whose first poll fails starts `Suspended`, and a mismatch quarantines it. So a server that drifted while the PEP was down is never callable.
  - **Payment records (RV3 B5, A8):**
    - `reserve` {intent, eid, rid, entity, amount_minor, currency, action_digest, idempotency_key}, appended when the reservation is made, step-up waits included;
    - `forwarded` {eid, rid}, appended and fsynced at the point of forwarding (P1), before the upstream write;
    - `outcome` {eid, rid, result}, where the result is `executed`, `refused`, `unknown` or `released`. `released` covers a decline, a step-up timeout, an agent disconnect before forwarding, a failed re-check and `end_episode`.
  - **Taint and ratchet records.** A journal-backed `LabelStore` takes one call's F-08 entries as a single record (`record_all`). The intent's F-09 ratchet level is journaled whenever it rises (RV3 A3). The taint record is durable before the call is forwarded. A ratchet rise is durable before any reply that depends on it is written: a denial's rise (F-09) before the denial, and a rise in `record_result_raw` before the result bytes reach the agent. That second rise happens after forwarding, so "before the call is forwarded" did not cover it; a crash in between left the agent holding Secret data and restored the lower level (RV4 #4). An intent rises at most three times, so this costs nothing.
  - **Quarantine records (RV4 #5).** `quarantine` {server_id, lockfile_digest} is appended and fsynced when a server is quarantined (not when it is only suspended, L1). At boot, a server quarantined under the loaded lockfile's digest stays quarantined. Only a lockfile with a different digest lifts it; re-signing an identical payload gives an identical digest, so it does not.
  - **One fsync per call, with group commit (RV3 A9).** A call's records go in one append and one fsync. The shared writer batches appends that arrive together, so one agent write, with its tens of taint entries, cannot stall every episode's payments. G4's load mix includes writes (O1).
  - **As built (2026-11-06, for G4).** A payment's `reserve` record and its outcome are queued in order and nobody waits for them, because no action depends on either alone: the `forwarded` commit carries the `reserve` to disk before the call goes out, and a lost outcome returns the reservation as `NeedsReconcile`, which fails closed. So a payment waits for one fsync, that commit. A write that fails while nobody waits stops the next commit, so a queued record is never lost quietly. A full queue fails closed: a `reserve` is released with `PEP_UNAVAILABLE`, and a lost outcome replays as unresolved.
  - **Preallocated (2026-11-06).** The file grows in zero-filled megabytes, synced as they are made, and each record is written in place and synced with `sync_data`. An fsync that also has to commit a new size cost 3.1 ms here, against 1.2 ms in place. The log ends at the first NUL, and whatever follows the last newline before it is a torn tail, as it was at the end of a growing file.
  - **Synced behind (2026-11-27, your decision, R1 (c)).** `forwarded` and `taint` records are written before their call goes on, which puts them in the kernel's page cache, and a syncer thread fsyncs them right behind (`JournalHandle::write_ahead`), so a call no longer waits for the disk's flush (G4). A record in the page cache survives the PEP's own crash or kill; only a kernel or machine that goes before the fsync can take it. So each run starts with a fsynced `boot` record holding the kernel's boot id, SIGTERM or SIGINT end it with a fsynced `stopped` record as its last (the PEP then exits 0), and a PEP whose journal shows a run that ended on another kernel with no `stopped` refuses `start_episode` (`needs_resume`) until the operator, having checked that run's payments against the provider's own records, by F-07 key, and its writes against the tools, sends `resume` (first written as "against the broker's log", which the same crash can cut short: R06-F1), journaled as `resumed`. Episodes never survive a restart, so no call runs until then. The hold survives restarts. A failed background fsync latches the journal like any journal error and leaves `journal.jsonl.unsynced` beside it, which holds the next start, even on the same kernel, until `resume` removes it: after an fsync error the kernel may already have dropped the pages it could not write. Growing the file no longer fsyncs on a call's path when syncing behind; the next fsync behind covers the new size. A clean stop whose `stopped` record fails exits non-zero. Where no boot id can be read (macOS), every `forwarded` and `taint` record is fsynced before its call goes on, as before. Ratchet rises and quarantines keep their fsync before the reply or the refusal. This moved an invariant to meet a gate: it is a trade-off with a residual risk, recorded under Risks (review R-06).
  - **Capacity.** The label store's capacity is checked before an append. A write that would exceed it is denied (fail closed), so replay can never overflow the store.
  - **Fail closed:** if an append or fsync fails, a payment gets `abort(DefinitelyNotExecuted)`, a write is denied, and the agent gets `PEP_UNAVAILABLE`. `outcome` records need no fsync: losing one only replays its reservation as unresolved, which fails closed.
  - **Replay at boot:**
    - Per intent, `committed`, `calls` and entity uses are rebuilt from every `reserve` and its outcome, so released reservations still count in `calls` (SPEC §3.1).
    - Entries that were `forwarded` with no outcome, or with `unknown`, come back as `NeedsReconcile`. They count in `reserved`, in `calls` and in entity uses.
    - Restored reservations keep their original (eid, rid), in a set separate from the new episode's own reservations, so a new id can never overwrite one (RV3 A1). They fund nothing: their funding witness matches no record.
    - The set of entities with an unresolved payment is PEP-wide, because two intents may name the same invoice. `PaymentPending` checks it for every payment, in every intent.
    - An invoice has one use across the PEP. `per_entity_max_uses` for an invoice intent counts every intent's reservations: a reservation claims the use, a release or `refused` returns it, and `executed` or `unknown` keeps it. Boot rebuilds claims from the journal (`EntityClaims`, RV5 V1).
    - The intent's highest ratchet level is restored too.
  - **Every episode of an intent starts from that ledger.** RV2 had unresolved entries count against the intent. Committed spend counts too: without it, a restart would still refund it. So neither a restart nor a new episode refunds spend.
    - This makes a configured intent behave like the Week 5 RAR, which binds one `episode_id`.
    - The ledger is keyed by the intent's config name (RV4 #5). A re-sign changes the intent's `lockfile_digest` but not its name, so spend, calls and the ratchet carry over.
    - Gate 1 tests use one intent per test group.
  - **Week 3:** SQLite replaces the journal.
- **Both options keep:**
  - **Per-boot keys.** The PEP generates its Episode Token key and Call Proof key at start-up, from `/dev/urandom` read through std, so no `getrandom` crate. A restart therefore voids every token and proof.
  - **Key delivery.** The PEP writes the Call Proof public key to `/run/pep-pub`, which the broker mounts read-only and re-reads per connection.
  - **Broker boot cutoff.** `iat` is in whole seconds, so the broker requires `iat` to be strictly greater than its boot second. Otherwise a proof issued in the same second, just before boot, could be replayed once (RV2). Legitimate proofs issued in that second are refused as well. They were never forwarded, so they map to `refused`, and the cost is the broker's first second.
  - **Tool server dedupe.** The stub tool server dedupes on `Idempotency-Key`, and its store survives PEP and broker restarts.
  - **Replays.** Restart replays count in the 1,000.
- **Recommendation:** (a). Under (b), the Risks line must say plainly that a restart refunds every budget and forgets agent-write taint.

**Decision: CLOSED 2026-11-03, option (a).**
- **Decided:** the journal as specified above. That covers the lock, torn-tail truncation, one fsync per call with group commit, the capacity check, and replay into a per-intent ledger, with restored reservations keyed by (eid, rid), a PEP-wide unresolved-entity set and the ratchet restored. Also decided: per-boot keys, key delivery through `/run/pep-pub`, the broker's boot-second cutoff and the tool server's dedupe store.
- **Why:** without the journal, a restart refunds every budget, forgets `NeedsReconcile` and agent-write taint, and resets the ratchet. Under B1's `panic = "abort"`, any panic the agent can reach would do the same.
- **Fallback:** R1 (b) stays the last item of the cut list (Risks).
- **Amended 2026-11-04 (RV4 #4, #5):** a ratchet rise is durable before the reply that depends on it; quarantine is journaled by (server_id, lockfile_digest); every server's first poll completes before the agent socket binds; and the ledger is keyed by the intent's config name.
- **SPEC:** §1, §3.3, §3.4 and §4 (§6).

### E1. Episode lifecycle
- **Evidence:** neither AP nor MG says who mints Episode Tokens. Five-Track §3.6 has the PEP mint them on a trusted `start_episode` call, with a 30-minute idle timeout that SPEC §3.3 dropped.
- **Recommendation:**
  - **Minting.** `start_episode(intent)` on the control socket (H1) mints the token: `typ` `pep-episode+jwt`, with SPEC §3.3's claims and `exp − iat ≤ 28800`.
    - **A fresh eid (RV3 A2).** It mints a fresh ULID eid and writes it into the engine's `PepIntent.episode_id` and into the token's `txn` (SPEC §3.2). The engine's F-07 key (built from `intent.episode_id`, engine.rs:1475) and the broker's (built from the proof's `eid`) therefore agree.
    - It builds the episode's engine from the intent's journaled ledger, ratchet level included (R1).
    - **At most one live episode per intent (RV3 A2).** "Live" includes an ended episode whose calls are still upstream. `start_episode` for an intent that has one is refused (a C-CTL check). Otherwise each concurrent episode would read the ledger once and spend on its own, multiplying `cumulative_max_minor`, `max_calls` and `per_entity_max_uses`.
    - It is refused once `limits.episodes` episodes are live.
  - **Ending.** `end_episode(eid)` revokes one episode without a restart (§2a control protocol). Revocation and idle state are keyed by eid, never by token bytes (T1).
  - **Idle timeout.** Restore the 30-minute idle timeout.
  - **Keys.** The Episode Token key is separate from the Call Proof key.
  - **Week 2 claim values.** Week 2 fills `sub`, `client_id` and `rar_digest` from the configured intent, and `txn` is the episode's eid; Week 5's RAR and Txn-Token values replace them.
  - **Why the token has no `iss`, `aud`, `jti` or `nbf`.** The PEP mints and verifies the token itself, and the distinct `typ` and key make Episode Token and Call Proof validation mutually exclusive (rfc8725bis-10 §3.12 [74]). Record this in SPEC §3.3.
  - **Getting the token to the agent.** The Gate 1 harness writes the token to the agent process's stdin. Never argv, env or a volume, for the same reason C-PROC checks the PEP's argv.
  - **One agent container per episode (RV3 A3, amended after RV4 #3).**
    - The harness runs each episode in a fresh agent container (`docker compose run --rm agent`), removed when the episode ends, and gives a token only to a container that has never held another. After a PEP restart it starts new containers too.
    - A fresh process in a reused container is not a boundary for a compromised agent. `/tmp`, `/dev/shm` and a background helper survive into the next process, and without Yama a same-uid process can read another's memory: `/proc/<pid>/mem` gave up another process's token on the reviewer's VM. This machine has Yama with `ptrace_scope` 1, but N1 defers Yama, so nothing relies on it. A fresh container had neither file (RV4 #3). Live episodes of two intents in one container would share all of this too.
    - The journaled ratchet (R1) is per intent, so it is no backstop across intents: a second intent's engine starts Public. If containers are ever reused, the ratchet must be per container.
    - SPEC §3.3 states the rule (§6).

**Decision: CLOSED 2026-11-03, as recommended.**
- **Decided:** `start_episode` mints a fresh ULID eid, which is also `txn` and `PepIntent.episode_id`, and builds the episode's engine from the intent's ledger. An intent has at most one live episode, and at most `limits.episodes` are live in all. Also decided: `end_episode(eid)`, a 30-minute idle timeout, a key separate from the Call Proof's, and the token on stdin, to a fresh agent container for each episode (amended after RV4 #3: a fresh process in a reused container is not a boundary).
- **Why:** concurrent episodes of one intent would multiply its limits, and an agent process reused across episodes would carry their data with it.
- **SPEC:** §3.3 (§6).

### H1. Host control socket
- **Evidence.** MG's "0700, operator uid" contradicts itself:
  - a 0700 directory owned by 20002 locks out every other non-root uid;
  - one owned by the operator fails `bind_safe_listener`'s owner check.
- **Recommendation:** use this layout, which `bind_safe_listener` accepts unchanged:
  - `/run/pep-ctl`, owned 20002:20004, mode 2750, where 20004 is a new operator uid;
  - never mounted into the agent;
  - peer uid 20004 and gid 20004 required (`require_peer`, RV3 F7);
  - **its own capacity (RV3 A11):** the control socket has its own connection limit (`limits.control_connections`), separate from the agent's, and each actor drains its host channel before its agent channel. So a flooding agent cannot delay `end_episode`, a decline or an approval.
- **Approvals:**
  - they carry (eid, rid, `action_digest`, amount);
  - all four are checked against the `AwaitingStepUp` reservation before `approve_step_up(rid)`, which takes only the rid;
  - a mismatch is refused.
- **Principal.** In Week 2, one host principal starts and ends episodes and approves.
- **Gate 1** uses a scripted operator.

**Decision: CLOSED 2026-11-03, as recommended.**
- **Decided:** `/run/pep-ctl/ctl.sock`, in a directory owned 20002:20004 with mode 2750, never mounted into the agent. Peer uid and gid must both be 20004. The socket has its own connection limit, and actors drain the host channel first. Approvals are matched on (eid, rid, `action_digest`, amount). Week 2 has one host principal.
- **Why:** it is the one layout `bind_safe_listener` accepts unchanged, and a flooding agent cannot delay the operator.
- **SPEC:** §1 (§6).

### T1. Token profiles
**JOSE rules** for both token types (rfc8725bis-10 [74]):
- an algorithm allowlist of ES256 only, with each key bound to one algorithm and one token type;
- an allowlist of protected-header parameters: `alg`, `typ` and `kid` required, and any other member rejects. This replaces AP's deny list of `jku`, `jwk`, `x5u` and `crit` (RV2). `kid` is the RFC 7638 thumbprint of the current boot's key, so a token or proof from a previous boot fails on `kid` before its signature is checked (RV3, question 5);
- reject any compact token containing a character outside `[A-Za-z0-9_.-]` before decoding;
- strict base64url decoding, with no padding and no non-zero trailing bits, so each token has exactly one encoding. base64's `URL_SAFE_NO_PAD` engine, which `jcs` already uses, does both (Appendix A). The `_INDIFFERENT` engines are never used;
- exact `typ`;
- a 64-byte r‖s signature;
- validation rules written so the two token types are mutually exclusive.

**Call Proof scope.**
- Every forwarded `tools/call` carries a Call Proof, reads and sinks included, because the broker accepts no other `tools/call` (SPEC §1).
- Payment proofs add `rid` and are issued only for `Held` reservations. A reservation that is `AwaitingStepUp` gets none until it is approved (F-15).
- The PEP's own `tools/list` and `server/discover` requests carry none, and SPEC §1 gains that exception (§6).

**Call Proof `typ`.**
- SPEC §3.4's `urn:pep-sidecar:evidence:jws-callproof:v1` contains no "/", so recipients read it as `application/urn:…`.
- Recommended: `pep-callproof+jwt`.
- If draft-lee needs the URN as an evidence type, carry it in a claim.

**Signatures.**
- The PEP normalizes its signatures to low-S. p256's signer emits high-S as it comes: the RFC 6979 A.2.5 signature it reproduces is high-S. So the PEP calls `normalize_s` itself.
- The broker rejects high-S Call Proofs, so each proof has exactly one valid signature as well as one encoding (RV3 A7). p256's `verify` accepts high-S (Appendix A), so the verifier checks it explicitly.
- `admit` compares an Episode Token's exact bytes with those minted this boot, by digest. Signature verification, with the high-S rule, remains for Call Proofs at the broker (RV5 V6). Episode Tokens still meet the profile: the unit tests verify what `mint_episode_token` produces.
- DSSE verification accepts high-S, because the signers are third-party tools.
- The replay cache is keyed on `jti`, never on signature bytes.

**Claims to define in SPEC §3.4:**
- `budget`;
- `tool_schema_digest`: the lockfile's pinned upstream digest;
- concrete `iss` and `aud` SPIFFE ids;
- the target-server binding: a claim, or the server inside `aud`;
- which claims the broker checks. It requires `rid` exactly when the lockfile marks the tool as a payment (RV3, question 5);
- `prov`: the witness origin hashes `Allowed.prov` already holds, at most two, and exact. RV2 cut the second option (capped `leaf_index` matches), so the former step 11 folds into step 6.

`tth` follows wimse-wpt-02 [75], as the hash of the Txn-Token, and waits for Week 5.

**Logging.** Raw tokens and proofs are never logged by default (wimse-wpt-02).

**Rate limit.**
- MCP requires it: "Servers **MUST**: … Rate limit tool invocations" [70]. Each episode gets a token bucket on `tools/call`: a burst of 20, refilled at 5 per second (config).
- A call over the limit gets `PEP_UNAVAILABLE` before the engine sees it. No guard runs, and no reservation or proof is made.
- At most `limits.episodes` (64) episodes are live.
- So the PEP issues at most 64 × 5 = 320 proofs per second, after bursts of up to 64 × 20 = 1,280.

**Clock skew:** 2 s. The PEP and the broker read one host clock.

**Replay cache:**
- bounded, as `Mutex<HashMap<jti, exp>>` plus an expiry order;
- capacity ≥ 320 × (60 s + 2 s) + 1,280 = 21,120; configure 32,768 (`limits.replay_cache_entries`, shared by the PEP and the broker config);
- a full cache with live entries rejects, never evicts;
- `exp` checks and eviction run against a clock high-water mark that never decreases, so a backward clock step cannot re-admit an evicted token;
- the clock is injected, so the high-water mark is tested in-process. No Compose test can step one container's wall clock, and stepping the WSL VM's clock is flaky, because Hyper-V time sync resets it (RV2);
- `jti` and nonces come from `/dev/urandom`;
- verified Episode Tokens are cached by a hash of their bytes, with `exp`, idle, `end_episode` and `peer_uid` re-checked on every use. End and idle state are keyed by eid, so a malleated or re-encoded copy of an ended token is still ended (RV3 A7);
- the sizing assumes no episode churn and no restart within 62 s. A full cache costs only availability (it rejects), never a replay (RV3 F12).

**Decision: CLOSED 2026-11-03, as recommended, with the server binding chosen in step 2.**
- **Decided:** the JOSE rules, the Call Proof scope and `typ`, low-S, logging, the rate limit, the 2 s skew and the replay cache, all as above.
- **Server binding: a `server_id` claim.** `aud` stays a single string naming the one verifier, `spiffe://corp.example/broker`, and `iss` is `spiffe://corp.example/pep` (SPEC §3.2's `req_wl`). The broker requires `server_id` to equal its route's `/mcp/{server_id}`, and the tool to be pinned on that server. Putting the server inside `aud` was the alternative. It was rejected because `aud` would then no longer name one verifier, and Week 5's SPIFFE ids would need one per server.
- **The other claims** (SPEC §3.4):
  - `tool_schema_digest` is the lockfile's pinned digest of the tool's upstream definition;
  - `rid`, `prov` and `budget` are present exactly on payment proofs;
  - `prov` lists the witness origin hashes: the amount, and the currency when bound;
  - `budget` is `{currency, amount_minor, reserved_minor, committed_minor}`: the reserved amount, and the intent's totals right after the reservation. The broker checks that its amount and currency equal the forwarded arguments.
- **SPEC:** §3.3 and §3.4, with the broker's checks listed in §3.4 (§6).

### L1. Lockfile v1 content
The unsigned lockfile v1 payload is also the config's `pins` section from step 7, so there is one pins format. Step 10 adds the DSSE envelope and drift checks around it instead of replacing a second format (RV2). L1 therefore closes in step 2. The source is Five-Track §4.2, mapped onto the engine's `ToolPins`.

- **Full definitions (RV3 D1).** The payload carries each server's full canonical `tools/list` definitions and its `server/discover` result, pinned `instructions` included, and the digests are computed from them.
  - Step 7 serves them (M1), so it does not wait for step 10's poller.
  - Lockfile review reads the actual text. That is how a description that shadows another server's tool from the start (#25) gets caught.

- **Epochs:**
  - The payload carries only `release_epoch`.
  - `min_accepted_epoch` is the config's rollback floor. Five-Track also uses the name to mean "accept intents from older epochs". That meaning is dropped, because G_pin requires the intent's epoch to equal the lockfile's exactly.
  - There is no hot reload: a new epoch means a restart.
- **Per-server identity:** `server_id`, endpoint, identity and `protocol_version`. #12 (a name collision) and #25 (shadowing) need it.
- **Tool names:**
  - ASCII, 1–128 characters of `[A-Za-z0-9_.-]`, checked at load. This removes the homoglyph class.
  - Names are unique across all servers, and a name on two servers is a load error.
  - The agent sees the upstream name unchanged, and `action_digest` is computed over it, because the broker recomputes the digest from the forwarded body.
- **Mapping onto `ToolPolicy`.** Lockfile v1 uses the engine's names, not Five-Track's:

  | Five-Track §4.2 | Lockfile v1 (engine) |
  |---|---|
  | `arg_roles`: `authority_entity` | `entity` with a kind, `recipient` or `invoice` (`ArgRole::Entity(EntityKind)`) |
  | `arg_roles`: `amount` | `amount` (`ArgRole::Amount`) |
  | `arg_roles`: `free_text` | `data` (`ArgRole::Data`) |
  | — | `currency`, `sink_destination`, `store_uri`, `store_key`, `store_write`: the matching `ArgRole` |
  | `amount_binding` {`lookup_tool`, `from_arg`, `value_pointer`} | The engine's five fields: `lookup_tool`, `entity_arg_pointer`, `lookup_entity_pointer`, `result_amount_pointer`, `result_currency_pointer`. Both result pointers start with `/structuredContent/` |
  | `role_contracts` | Rejected: F-14's witness rules are fixed in the engine |
  | `sinks[].clearance_lookup` (a dynamic sink) | Rejected in Week 2: the engine has no equivalent. Sinks use `sink_clearance` and the static `destinations` map |
  | `effect_class` | `read` → `ReadOnly`; `mutating_internal` → `MutatingInternal`; `external_sink` → `MutatingExternal`; `mutating_financial` → `Payment`. `destructive` and `code_exec` are rejected in Week 2 |
  | — | Also pinned: `output_label`, `trusted_fields`, `max_result_bytes`, `max_result_nodes`, `store_uri`, and the store table (a `KeyPolicy` per normalized URI) |

  Each intent's `SeqPolicy` goes in the config's `intents` entry, because `PepEngine::new` takes it apart from the intent and the pins. Every tool it names must be pinned.
- **Store readers (RV4 #8).** A read tool that returns stored data without naming its location in its arguments, such as a search over notes, declares the stores it reads (`reads_stores`). At load, if any pinned tool writes such a store, the reader's `output_label` must be at least the store's high-water label: the highest confidentiality any agent write to it can carry, which is Secret unless the store's policy caps it. Otherwise the lockfile is a load error.
  - Without this rule, a secret saved in chunks under 16 bytes, which are never content-indexed (F-08), came back through such a reader unlabelled and reached a Public sink. Long values stored verbatim are caught, even hex-encoded.
  - WEEK1_PLAN's Risks covered short values only for amounts. AgentDojo-style search tools are exactly this shape, so the stub servers gain one such reader (§2a).
- **Payment tools** must declare a `currency` argument. This closes the Week 1 code review's open item. A payment tool without one is a load error.
- **Two schemas per tool:**
  - the upstream definition, stored in full, with its digest for drift;
  - a strict subset for enforcement (F-13): `type`, `properties`, `required`, `additionalProperties: false`, `enum`, and length and range limits. Any other keyword is rejected.

  At load, the strict schema and the `args` list must declare the same argument pointers with compatible types, and a mismatch is a load error:
  - `amount` must be an integer with `minimum` ≥ 0 and `maximum` ≤ 2^53−1;
  - `currency` must be a string limited to three uppercase letters;
  - `entity`, `store_uri` and `store_key` must be strings.
- **`x-mcp-header`:** a definition that carries one is rejected at load in Week 2, like `destructive` and `code_exec` (RV2). A server that adds one later changes its definition digest and is quarantined (#19).
- **Per-tool `step_up_over_minor`:** the effective threshold is the smaller of the intent's and the tool's.
- **Signers:**
  - a threshold of distinct keys per role;
  - SPEC §4's security-role signature for payment tools, external sinks, and read-only tools that can authorize amounts;
  - whether Five-Track's 2-of-3 applies is part of this decision.
- **DSSE:**
  - the payload must already be JCS-canonical, so `lockfile_digest = digest(payload)` hashes exactly the signed bytes;
  - count distinct trusted keys per role;
  - a fixed `payloadType` (for example `application/vnd.pep-sidecar.lockfile.v1+json`);
  - PAE; both base64 alphabets for the envelope fields, as DSSE allows; `keyid` only as a hint;
  - **signatures in DER only.** Raw r‖s is rejected, because accepting both would give one signature two encodings. DER keeps cosign compatibility open (AP item 4; RV2).
- **Drift detection:**
  - The PEP polls each server's `server/discover` and every `tools/list` page through the broker, every `drift_poll_ms` (5,000, ±20% jitter). There is no upstream `subscriptions/listen` stream (RV2).
  - Each poll has a deadline, `drift_poll_deadline_ms` (3,000), covering every page.
  - **The quarantine unit is the whole server (RV3 B2).** Any mismatch quarantines every tool of that server: a changed, added or removed tool, or a changed discover result. Its tools disappear from the agent's `tools/list`, which comes from the lockfile (M1), and their calls are denied with `ToolQuarantined`.
  - **A failed poll suspends the server (RV3 A5, amended after RV4 #9).** A poll that errors, misses its deadline, exceeds its caps, loops its cursor or returns an inconsistent page structure suspends the whole server.
    - A suspended server's tools are hidden and denied exactly as a quarantined server's are, with the same `ToolQuarantined`. So a server that hides its drift behind a failure gains nothing, and mutation #26 is met.
    - The next poll that matches the pins lifts the suspension. Only a mismatch quarantines.
    - Without the two states, a broker restart, which G3 requires, or one missed deadline under G4's load would quarantine every server until a re-sign, and an agent able to saturate the broker could trigger it.
  - **Quarantine lasts until the PEP loads a lockfile with a different digest.** It is journaled by (server_id, lockfile_digest) (R1), so a restart with the same lockfile keeps it, and re-signing an identical payload does not lift it (RV4 #5). A definition that reverts does not lift it either (#27).
  - **One poller per server, with reserved capacity (RV4 #9).** Each server has its own poller thread: one thread for two servers would take 6 + 3 + 3 = 12 s, past T. The broker reserves connections for proof-less polls (`poll_connections` in its config), so in-flight calls (up to 64 per episode, 10 s each) cannot starve them.
  - **Detection window T = 10 s per server:** the longest interval (6 s, with jitter), plus the poll deadline (3 s), plus 1 s margin. G2 requires every mutation to quarantine its server within T, with no call forwarded to it after detection. The re-check just before each upstream write enforces that (P1).
- **Tooling:**
  - `pep-sidecar lock-scan` is a subcommand of the PEP binary, run under uid 20002 in the PEP's container, because the broker admits only that uid. It writes the unsigned payload from `server/discover` plus every `tools/list` page, holds no `HostAuthority` and binds no socket.
  - `pepctl lock sign` runs on the host with the signer keys.
  - A separate broker uid that may only list and discover was the alternative. Rejected: it widens the broker's admission rule.
  - Fixtures and the mutation suite need both tools.

**Decision: CLOSED 2026-11-03, as recommended, with the signer rule chosen in step 2.**
- **Decided:** everything above. That covers the payload with full definitions, the epochs, per-server identity, tool names, the mapping onto `ToolPolicy`, the two schemas, the `x-mcp-header` rejection, per-tool step-up, DSSE with DER signatures only, drift found by polling with whole-server quarantine, T = 10 s, and the tooling.
- **Amended 2026-11-04:** a failed poll suspends rather than quarantines, one poller per server with reserved broker capacity (RV4 #9); quarantine is journaled by (server_id, lockfile_digest) (RV4 #5); and store readers must carry the store's high-water label (RV4 #8).
- **Signers:**
  - the config sets a threshold of distinct keys per role, and each key belongs to exactly one role; a key listed under two roles is a load error;
  - Gate 1 uses `release` ≥ 1 and `security` ≥ 1, so a lockfile with any payment tool, external sink or amount-authorizing read-only entry needs two distinct keys;
  - Five-Track's 2-of-3 can still be configured (a `release` threshold of 2 over three keys), but is not required.
- **`payloadType`:** `application/vnd.pep-sidecar.lockfile.v1+json`.
- **SPEC:** §4 (§6).

### O1. Latency definition
- **Scope.** Gate 1's "added latency" is the whole system's (RV2), so G4 measures the PEP plus the broker.
- **Formula.** Each process records its residence time per call with `Instant`s. Its "agent side" is the connection the request arrived on, and its "tool side" the one it was sent on. Residence = (first byte written to the tool side − first byte read from the agent side) + (last byte written to the agent side − last byte read from the tool side). G4 is the p99 of the per-call sum of the PEP's and the broker's residence, joined on `jti`. (RV3 B7: the 3 Nov draft used "downstream" for the agent side, the opposite of §2a and F-16.)
- **Gate on the agent side (RV4 #15).** Residence starts at the first byte read, so time spent in the listen backlog or waiting for a pool thread is not counted, and that queueing is what open-loop load exists to expose. So G4 gates on the agent-side figure minus the tool server's own time (from its log), and the residence figures are reported beside it.
- **Also reported:** the PEP alone, the broker alone, and an agent-side end-to-end figure. The Unix-socket transit between the PEP and the broker is excluded from G4; the end-to-end figure bounds it.
- **Load:** open-loop, at fixed arrival rates, because a closed-loop harness hides queueing. A stated mix of reads, payments, store writes and lists, at a stated concurrency cap. Writes are in the mix because each journals its taint entries (RV3 A9). The journal's fsyncs are on the measured path under R1 (a), and the report says so.
- **Provisioning (RV3 D3).** The engine's own limits shape the run:
  - each episode records at most 256 results (`MAX_RECORDS`, engine.rs:26). A call that runs past that can no longer be recorded;
  - the rate limit allows 5 calls per second per episode;
  - each payment needs its own fresh lookup;
  - one intent's budget is shared by its episodes (R1, E1).

  So the 10,500 calls run over at least 42 episodes (10,500 / 256 = 41.02; RV4 #15), one live per intent, with budgets sized for the run, many entities, and arrival rates under 5 per second per episode. The report states all of these.
  - An invoice pays once across the PEP (RV5 V1), and an invoice intent must set `per_entity_max_uses` to 1, so every payment in the load has an invoice of its own. Corrected 2026-11-06: this said to raise `per_entity_max_uses`, which `config.rs` refuses.
  - The load has its own config, because `config/pep` serves `check.py`: `limits.episodes` of at least 42, and `limits.connections` of at least 42 times the concurrency one episode needs, because each episode's share of the pool is `connections / episodes` (RV5 D2). With today's 32 connections each would get one.
  - `pep`'s `ulimits`, `mem_limit` and `pids_limit` rise with that config, as `compose/check.py`'s formulas say.
  - The head-of-line case stops at about 63 results of 1 MiB, at `MAX_EPISODE_RESULT_BYTES` (RV5 V9), so it is sized below that.
- **Head-of-line case (A1):** one episode recording 1 MiB results while others make small calls, reported separately.
- **As built (2026-11-06).** `pep_us` and `broker_us` are now the formula above. `http::Request` keeps the instant of the first byte read, and `upstream::LegTimer` marks the first byte written upstream and the last byte read back, so a residence is the whole time less that leg. The PEP's has its own log record, written after the reply's last byte, and the broker's is on its `forwarded` line; a leg that never ended has `broker_us: null`, so a timeout never counts as residence. `tool_us` runs from the handler's start, lock wait included, to just before the tool writes its log line, so that write, in a stub, counts against the gate.
- **The harness (`compose/latency.py`, `compose/load.yaml`, `stub-load`, config in `config/load`).** 44 episodes and 4 spare, one live per intent, each sending a call every 250 ms: 176 calls a second in all, under the limit of 5 an episode. Each of `PEP_LOAD_RUNS` runs (5) starts from empty volumes, because one run misled: three of the first were 21,855, 138 and 43 ms on the same tree that later gave 10 ms. Threads beside the load, in no PEP code, record how late a 1 ms sleep wakes, how long a `sync_data` of a rewritten file takes and how long an append takes, each with its time, and the report lays them against every stretch over 25 ms.
- **Results (2026-11-06), `reports/Gate1 latency report.md`.** On 10,016 measured calls a run:
  - the last 13 runs all met G4, at p99 10.2 to 18.0 ms, with a median run of 10.8 ms, and every call succeeded. PEP plus broker residence in the median run: p50 5.38, p99 8.37. Payments at the gate: p50 8.05, p99 11.78.
  - **Of all 25 runs on this journal, 19 met it and 6 did not** (p99 21,855.71, 552.06, 138.48, 68.58, 55.76 and 42.88 ms), and two of those had failed calls, 400 and 66. Each was one stretch of a run, up to about 5 s; medians did not move. The failures in the 66 fell inside the stretch and failed closed: 45 payments arrived before their delayed lookup was recorded (`ProvenanceMissing`), and 21 reads got `PEP_UNAVAILABLE`.
  - **The cause of those six is not proven.** The time was mostly outside both residences and `tool_us`, in the gap where the stub tool writes its log line on the journal's disk. The worst sleep delay in the 552 ms run was 69 ms, so the CPU alone does not explain it. The disk probes arrived later, and no large stall has happened with them on. Smaller stalls of 30 to 100 ms remain, a few per run: some line up with a slow `sync_data` and others with nothing. They touch p99.9, not p99.
  - **Two more batches of 10 (2026-11-07), on the step 9 tree.** The first, at 04:23, met G4 in 10 of 10 runs (p99 11.79 to 23.52 ms, median 14.82). The second, at 19:16, met it in 2 of 10 (p99 22.71 to 261.78 ms, median 53.01), with every call succeeding. Its probes show a loaded machine: a 1 ms sleep woke up to 41 ms late (3 to 16 ms in the earlier batches) and a `sync_data` took up to 129 ms; it ran straight after the kit and the checks. Medians held at 8.2 to 8.7 ms. Both reports are committed, the first as `f260d52`.
  - **Whether G4 is met is the owner's call on that record:** it holds on a quiet machine, and 14 of 45 runs on this shared WSL2 VM say it does not always.
  - Measured apart: 1 MiB requests p50 110, max 233; small calls beside an episode reading 900 KiB results p50 6.68, max 24.44.
- **Crypto cost:** on this machine (AMD Ryzen 3 5300U, release, Rust 1.97.1, 2026-11-03), ES256 takes about 0.57 ms to sign and 0.56 ms to verify (mean). So each payment spends about 1.1 ms on crypto across the PEP and the broker.
- **Exclusions:** step-up calls are excluded, since they wait for a human. 1 MiB requests are measured separately, because hashing cost grows with bytes × depth.
- **Method (AP):** 10,000 calls after 500 warm-up calls. Report p50, p99, p99.9 and max.

**Decision: CLOSED 2026-11-04, as recommended after RV4 #15.**
- **Decided:** G4 is the p99 of the agent-side time minus the tool server's own time (from its log), under open-loop load with the stated mix and provisioning: at least 42 episodes, rates under 5 calls per second per episode, writes in the mix, and the journal's fsyncs on the measured path. Reported beside it: the PEP's and the broker's residence, the PEP alone, and the end-to-end figure. Step-up calls are excluded; 1 MiB requests and the head-of-line case are reported separately.
- **Why:** residence starts at the first byte read, so it hides the listen backlog and pool waits that open-loop load exists to expose (RV4 #15).
- **SPEC:** §4's Gate 1 latency criterion (§6).

### B1. Release build profile
- **`overflow-checks = true`:** library code already denies unchecked arithmetic; this covers dependencies and binaries.
- **`panic = "abort"`:** only together with R1 (a). Then a crash fails closed: it voids every token, and the journal keeps every budget. Under R1 (b), keep `panic = "unwind"`.
- **musl:** add `x86_64-unknown-linux-musl` to `rust-toolchain.toml` only if the images are static (distroless or scratch), and then to `deny.toml`'s `[graph] targets` as well. Otherwise build in an image whose glibc matches.
- **Features (RV3 F4).** The release binary builds with default features. `lenient-numbers` changes the request profile the agent faces (jcs.rs:29-32), so it stays a test configuration.

**Decision: CLOSED 2026-11-05: abort with overflow checks, and a split image base.**
- **Decided:**
  - `[profile.release]` sets `panic = "abort"` and `overflow-checks = true`. The release binary builds with default features.
  - **The trusted components** (the PEP, the broker and the operator) are static `x86_64-unknown-linux-musl` binaries on `scratch`, with a hand-built root: a real `/run` owned by root, and the state directories with §4's owners and modes. `rust-toolchain.toml` and `deny.toml`'s `[graph] targets` gain the musl target.
  - **The tool servers,** and the Gate 1 agent's SDK image, build for glibc in `rust:1.97.1-bookworm` and run on the matching `debian:bookworm-slim`.
- **Why:**
  - With R1 (a), a panic fails closed: it voids every token, and the journal keeps every budget. Unwinding could leave half-broken state behind, such as a dead actor that holds its intent busy.
  - The trusted components get the smallest image: no shell, no package manager, no libc. All their dependencies are pure Rust, so the musl build needs no C toolchain.
  - The tool server sits outside the trusted computing base, and plays the attacker in Gate 1. The servers that replace the stubs in Week 4 (Python tools) need glibc, and musl's resolver and locale quirks would cost more to debug than the image size saves. Its hardening comes from the container instead: a read-only root, no capabilities, non-root, and a network of its own.
- **Not adopted:**
  - `distroless/static`, whose extras go unused: there is no TLS (Unix sockets, and plain HTTP on internal networks), times are UTC milliseconds, and the uids are numeric. `scratch` avoids a third-party base.
  - A faster allocator (mimalloc or jemalloc) for musl: it would bring C code into the build and new `unsafe` dependencies. Step 9's latency harness measures musl's allocator first, and the swap is revisited only if O1's numbers need it.
  - rustls: Week 2 has no TLS.
- **Raised by:** the user's review of the image base, which proposed the split; it was checked against the all-`scratch` recommendation before being adopted.
- **SPEC:** none.

### U1. Wire shapes of denials and errors
- **Policy and token denials.** Every one gets the same shape, so the agent cannot tell which guard fired:
  - HTTP 200;
  - a JSON-RPC error with one application code outside -32768 to -32000;
  - the message `PEP_DENIED`;
  - no `data`.

  `PEP_UNAVAILABLE` gets its own single code, and covers rate-limited calls too. Both codes are chosen in step 2 and recorded in SPEC. Expired, idle, ended and declined all get `PEP_DENIED`.
- **One total reply order (RV3 B3).** MCP-mandated errors keep their codes. Every request is checked in this order, and the first failing step gives the only reply:

  | Step | Check | Reply |
  |---|---|---|
  | 0a | The peer check: `require_peer` fails (uid, gid, or a pidfd that shows no live peer) | The connection is closed before any byte is read, with no reply |
  | 0b | The agent's connection pool is full | A full pool first ends a connection that has its answer, then the oldest whose token has not been admitted, once it has had 5 ms. A connection whose token was admitted is never ended. With nothing to end, the new connection is closed at once, with no reply (RV5 V7) |
  | 1 | HTTP framing (`http.rs`): the request line, headers, `Content-Length`, size caps and deadlines | 400; a missed deadline closes the connection |
  | 2 | The method is not POST | 405 |
  | 3 | An `Origin` header is present | 403 |
  | 4 | `Content-Type` is not `application/json`, or `Accept` lacks `application/json` or `text/event-stream` | 400 |
  | 5 | The body does not parse under `jcs`'s request profile | 400, -32700 |
  | 6 | The body is not one JSON-RPC request or notification: a batch, a response, a bad `jsonrpc`, or an id that is neither a safe integer nor 1–64 printable ASCII characters (M1) | 400, -32600 |
  | 7 | A `notifications/cancelled` notification | 202, ignored |
  | 8 | Any other notification | 400 |
  | 9 | A missing standard header | 400, -32020 |
  | 10 | A missing `_meta` field, or `clientCapabilities` not an object | 400, -32602 |
  | 11 | A header that differs from the body or `_meta` (`Pep-Episode` included), or any `Mcp-Param-*` header | 400, -32020 |
  | 12 | A present but unsupported version | 400, -32022, with `data` of `requested` and `supported`: the one error with `data`, which MCP requires of it (found by the conformance suite, 2026-11-06) |
  | 13 | An unknown method | 404, -32601 |
  | 14 | A missing, invalid, expired, idle or ended Episode Token, on a method that needs one (M1) | 200, `PEP_DENIED` |
  | 15 | The episode's rate limit | 200, `PEP_UNAVAILABLE` |
  | 16 | The engine's guards | 200: `PEP_DENIED`, or the result |

**Decision: CLOSED 2026-11-03, as recommended, with the codes chosen in step 2.**
- **Decided:** the single denial shape and the reply order above. `PEP_DENIED` is JSON-RPC code -31403, and `PEP_UNAVAILABLE` is -31503. Both lie outside JSON-RPC's reserved block (-32768 to -32000), and they echo HTTP 403 and 503.
- **Why:** with one shape, and one code per message, the code reveals no more than the message already does (F-09).
- **SPEC:** §1 (§6).
- **Amended 2026-11-05 (step 7).** The M1 amendment of the same date settles what steps 1, 4, 6, 10 and 11 refuse. The order is unchanged.
  - A request that is malformed at step 6 never echoes an id that is itself invalid; it gets `null`.
  - Step 9 precedes the router, so the TypeScript SDK's unpinned `initialize`, which carries no `MCP-Protocol-Version` or `Mcp-Method`, gets 400 and -32020, not 404 (D2).
  - The Python reference server checks `_meta` before the headers. U1 keeps its own order: the two differ only for a request that fails both, and either reply refuses it.

### J1. Result fidelity
- **Evidence:**
  - The result profile (`NumberMode::EcmaAny`) formats numbers per RFC 8785, so integers beyond ±(2^53−1) are rounded: `18446744073709551615` becomes `18446744073709552000` (WEEK1_PLAN Risks).
  - Under §2a, `record_result_raw` will return those canonical bytes, and they will be all the agent receives. Today it returns `Result<(), PepError>` (RV3 C2).
  - An agent that copies such an ID into its next call gets the wrong record. Requests still reject the integer itself (F-04), so the copy goes in as a string, and the string is wrong. That costs utility at Gate 2 (RV2).
  - Labels attach to pointers, not bytes, and such integers are never an Amount (`int` is `None`).
  - A JavaScript agent rounds such numbers itself when it parses the result, so only agents that keep big integers exact benefit. Python's parser does, and Week 4's AgentDojo is Python.
  - Results also NFC-normalize every string. That cannot be fixed on the result side alone: every request string is NFC-normalized before forwarding (F-05), so an NFD file name could not be sent back unchanged anyway. It is recorded as a Week 2 utility limit.
- **Options:**
  - **(a)** quarantine tools whose output schema allows such integers. An `integer` with no `maximum` allows them, so (a) quarantines most tools with integer outputs unless the lockfile bounds them.
  - **(b)** a result number mode that keeps the original digits of a plain integer token (no fraction or exponent) outside the safe range. Every other number keeps RFC 8785 formatting. The bytes stay deterministic, because leading zeros are already rejected and `-0` already becomes `0`.
- **Effects of (b):**
  - Drift hashing sees the exact digits. Mutation #23 is caught by the digest, and step 10's rule "quarantine definitions with such integers" goes.
  - Results and drift digests depart from RFC 8785 for those integers only. Nothing outside this codebase recomputes them: the broker recomputes only request digests, which reject such integers.
  - `1e20` and its integer spelling now hash differently, so a server that switches between them shows as drift.
- **Recommendation:** (b). Decide now, because Gate 2's utility budget (≤ 5 points) is spent here.

**Decision: CLOSED 2026-11-03, option (b).**
- **Decided:** a result number mode that keeps the digits of plain integer tokens beyond ±(2^53−1). Every other number keeps RFC 8785 formatting, and the request profile is unchanged. Step 10's rule quarantining such definitions goes, and mutation #23 is caught by the digest.
- **Why:** (a) would quarantine most tools with integer outputs, while (b) keeps big ids exact for Python agents, which Gate 2's utility budget needs.
- **SPEC:** §2 gains one line for the result profile. §6 listed none; step 2 added it, because SPEC §2 would otherwise imply every digest is plain RFC 8785.

### A1. Engine threading
- **Evidence:**
  - The 31 Oct draft had a single engine thread evaluate calls, record results and sign Call Proofs for every episode.
  - Signing alone takes about 0.57 ms here (O1).
  - Recording a large result (up to 1 MiB, parsed, hashed and labelled) blocks every other episode behind it (RV2).
- **Options:**
  - **(i)** one engine thread, with the head-of-line case measured in O1;
  - **(ii)** one actor thread per episode, owning its `PepEngine`. This is the shape of Week 3's Tokio `EpisodeActor`.
- **Recommendation:** (ii).
  - **Channels.** Each actor has two:
    - an agent channel, whose message type cannot express approve, trusted input, end or abort;
    - a host channel, held only by the control thread.
  - **Shared state.** Actors share:
    - `Arc<HostAuthority>`, claimed once in `main` (it cannot be cloned, only shared);
    - the `Arc<dyn LabelStore>`;
    - the journal writer;
    - the Call Proof signing key.

    No connection thread holds any of them.
  - **No `&HostAuthority` on the agent path (RV3 F9).** The agent-message handler's signature never takes `&HostAuthority`; only the host-message handler does. So F-13's compile-time boundary survives inside the actor. The agent-message path releases an unforwarded reservation through `release_unforwarded`, which needs no `HostAuthority` and refuses a forwarded one; `settle` and the operator's decline stay behind it (RV4 #17).
  - **Upstream workers (P1).** At the point of forwarding the actor hands the call to a worker thread, which makes the upstream call and sends the result back. So a slow upstream leg or a step-up wait never blocks the actor's other calls or its host channel.
  - **Registry.** Connection threads read only the eid → agent-channel registry, `EpisodeStates` (end and idle state, step 6) and each episode's rate bucket (T1); `limits.episodes` bounds the number of actors. (Corrected after RV4 #20: the 3 Nov draft called the registry "the only map".)

**Decision: CLOSED 2026-11-03, option (ii).**
- **Decided:** one actor thread per episode, owning its `PepEngine`, with the two channels, the shared state and the upstream workers above, and no `&HostAuthority` on the agent path.
- **Why:** with (i), every episode would wait behind the slowest signature or 1 MiB result. (ii) is also the shape of Week 3's `EpisodeActor`.
- **SPEC:** none.

### RV3's questions for step 2
Step 2 (2026-11-03) confirmed every answer whose decision it closed, and settled the two left open (5 and 6). Answers 10, 11 and 13 belonged to S1, O1 and B1, and each decision closed as its answer says.

| # | Question | Recommended answer | Where |
|---|---|---|---|
| 1 | Is each eid fresh, and is it written into `PepIntent.episode_id` and `txn`? May an intent have more than one live episode? How are restored reservations keyed? Is the unresolved-entity set per intent or PEP-wide? | Fresh ULID, written into both; at most one live episode per intent; restored reservations keyed by (eid, rid), apart from new ones; the unresolved-entity set is PEP-wide | E1, R1 |
| 2 | Does `context_conf` carry across an intent's episodes? Must the agent process restart per episode? | Yes: it is journaled per intent. One agent container per episode, new after a PEP restart too (RV4 #3) | R1, E1 |
| 3 | Which thread makes the upstream call? What is the point of forwarding? What is re-checked just before it? What does the agent get for a call still upstream after `end_episode`? | A worker the actor hands the call to. The fsync of the `forwarded` record. Quarantine, epoch and episode liveness. `end_episode` stops new calls only: a call already forwarded completes, its outcome applies, and the agent gets its reply if still connected | P1, A1, §2a |
| 4 | Does the v1 payload carry full definitions and `instructions`? What is quarantined, and for how long? What happens when a poll fails? What should #9, #12 and #16 show? | Yes. The whole server, until a lockfile with a different digest is loaded (journaled, RV4 #5). A failed or late poll suspends the server until a poll matches (RV4 #9). Each shows its server quarantined (§3) | L1, §3 |
| 5 | Does the PEP reject high-S Episode Tokens? Is revocation keyed by eid? What binds a Call Proof to its server? What does `kid` mean? Must `rid` be present exactly for payments? | Yes; yes; a `server_id` claim, with `aud` naming the broker (step 2); the boot key's thumbprint; yes | T1 |
| 6 | The full reply order and codes, and the two application codes for `PEP_DENIED` and `PEP_UNAVAILABLE` | The order is in U1. The codes are -31403 and -31503 (step 2) | U1 |
| 7 | How does the harness attach the token? Does `subscriptions/listen` need one? | `_meta` on `tools/list` and `tools/call`, plus an optional matching header (tested); no | D2, M1 |
| 8 | Is `reserve` journaled when the reservation is made? One fsync per call? A journal lock, and truncation of a torn tail? What if replay exceeds the store's capacity? Or does Gate 1 run under R1 (b)? | Yes, all four, with a capacity check before each append. R1 (b) is the last item of the cut list (Risks) | R1, Risks |
| 9 | Separate `allow` and `outcome` records, flushed before forwarding? A unique `upstream_id`? The log on its own volume? | Yes; a ULID; yes (`pep-log`) | §2a, M1, §4 |
| 10 | Which tests count toward G1? Do randomized repeats count? | Only bypass attempts the oracle could catch (§3). Repeats add assurance but do not count | S1, §3 |
| 11 | How is the latency run provisioned? Are writes in the mix? Is fsync on the measured path? | As O1 states; yes; yes, under R1 (a) | O1 |
| 12 | Does the engine key calls by the agent's id or a PEP-assigned one? | PEP-assigned, which changes SPEC §2's `cid` (§6) | M1 |
| 13 | Which features does the release binary enable? Is musl in deny's targets? | Default features only; yes, if musl is adopted | B1 |
| 14 | Does the control socket get its own capacity? Do actors serve the host channel first? | Yes; yes | H1 |

## 2. Build order
Every step ends with the CLAUDE.md §2 loop green: six commands through step 7, seven since step 8 added `docker compose config`, and eight since RV5 added the attack suite. Each step's decision IDs must be CLOSED before the step starts.

The order follows RV2: p256, peer identity and the lock file come before the binary. `tokens.rs` moves with them, so the binary never ships placeholder token checks.

| Step | Decisions | Deliverables | Acceptance | Commit |
|---|---|---|---|---|
| 1 | — | Docker Engine inside WSL Ubuntu (yours: it needs sudo). Not Docker Desktop: its VM kernel differs, and Q1 depends on the kernel. Set `systemd=true` in `/etc/wsl.conf`. Record `uname -r` here: 6.18.54.1-microsoft-standard-WSL2 on 2026-10-31.<br>• Compose runs from a clone on WSL's own filesystem, not from `/mnt/c` (§4).<br>• The tool servers' credentials live outside the repo and outside OneDrive. | `docker run --rm hello-world` works inside WSL | — |
| 2 | The 14 that block steps 3–7 (D2 CLOSED 2026-11-03) | Close them. Apply the §6 SPEC wording as each decision closes; SPEC keeps CRLF. Hand the CLAUDE.md wording to you. If D1 = A, make the toolchain commit here. | No OPEN decision blocks step 3 | `docs: close Week 2 decisions; SPEC §1/§3/§4` |
| 3 | D1 | `p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa"] }`. In the same commit:<br>• BSD-3-Clause in `deny.toml`, for `subtle`, the only new licence. Not earlier: an unused allowance makes `cargo deny` warn.<br>• Unsafe-record rows for the 23 new crates, and the changed feature sets of `hybrid-array` and `digest`.<br>• A fail-closed CI check that getrandom is absent. List the whole tree with `cargo tree --target all --prefix none`, fail the job if that command fails, then fail it if any line starts with `getrandom v`. (`cargo tree -i getrandom` exits 101 when nothing matches, so inverting its status would also pass when cargo itself fails.)<br>• Optional bans (getrandom, serde and serde_json until Week 5, openssl, ring), only if `cargo deny check` stays warning-free.<br>• `reports/Week2 crypto crate check.md`, recording the 2026-11-03 probe and prehash test (Appendix A), plus `cargo deny` on the real tree, which the probe could not cover.<br>• Advisory facts (AP item 3):<br>  – RUSTSEC-2026-0387: crypto-bigint timing variability, patched in ≥ 0.7.6 [43]. 0.7.0–0.7.8 are yanked, including the patched 0.7.6–0.7.8, which were yanked for an unrelated semver break. Only 0.7.9 and 0.7.10 are usable, and 0.7.10 resolves [104].<br>  – p256 0.14.0 declares rust-version 1.85, below crypto-bigint's 1.87. A 1.85 toolchain's MSRV-aware resolver would pick the yanked, affected 0.7.5 [46]; 1.97.1 is not affected.<br>  – RUSTSEC-2026-0385: ctutils, patched in ≥ 0.4.4 [105]. crypto-bigint ≥ 0.7.6 requires `^0.4.5` [18], and 0.4.8 resolves.<br>  – The jsonwebtoken crate is rejected. Its latest release, 11.1.0, still takes p256 `^0.13.2` behind its optional `rust_crypto` feature, which pulls crypto-bigint 0.5.5 [52]. | The ES256 surface, already shown to work with exactly `["ecdsa"]` on 1.97.1 (Appendix A):<br>• `Signature::from_slice` for JWS r‖s;<br>• `Signature::from_der` for DSSE;<br>• `VerifyingKey::from_sec1_bytes`;<br>• `Verifier::verify`;<br>• `SigningKey` signing, with `normalize_s`.<br>JWK parsing is hand-rolled, because elliptic-curve 0.14 dropped its `jwk` feature: decode `x` and `y`, check that each is 32 bytes, then build SEC1 `04‖x‖y`; `from_sec1_bytes` rejects off-curve points.<br>`cargo deny` rejects only `subtle` until BSD-3-Clause is allowed, and accepts `ff` and `group`'s `MIT/Apache-2.0` (the old slash syntax) without a warning (checked on the probe, Appendix A).<br>G5 holds | `deps: p256 0.14 (ecdsa only); deny BSD-3-Clause; unsafe record` |
| 4 | Q1 | `SO_PEERPIDFD`, fail-closed per Q1, and `require_peer(uid, gid)`, for the agent, operator and broker peers alike (RV3 F7).<br>• A CI job that branches on the runner's kernel version and records `uname -r` (moved here from step 9, RV3 D4) | C-PID's checks and the C-UID unit tests pass on this kernel and in that CI job | `peercred: SO_PEERPIDFD fail-closed; gid check` |
| 5 | — | The lock file:<br>• std `File::try_lock`, not nix `fs`; this supersedes the `Flock` plan in AP, MG and WEEK1_PLAN §1.<br>• `<sock>.lock` is created in the checked parent with mode 0600 and owner euid.<br>• It is opened with `O_NOFOLLOW`, through std's `OpenOptionsExt::custom_flags(nix::libc::O_NOFOLLOW)`. nix re-exports libc unconditionally, so this needs neither nix's `fs` feature nor a new direct dependency (RV2; Appendix A).<br>• An fstat after open requires a regular file, mode 0600, owner euid and `nlink` 1.<br>• Added in step 5: the file is created with `create_new` and then set to exactly 0600, so a restrictive umask cannot leave it 0400; an existing one must already be 0600. `O_NONBLOCK` joins `O_NOFOLLOW`, so a FIFO planted at the path fails the open instead of blocking it. The lock file is never removed. A child forked while the lock is held shares it until it execs, so tests that re-bind after a release retry `LockHeld` for a bounded time.<br>• The lock is taken before any existing socket is unlinked.<br>• `bind_safe_listener` returns `BoundListener { listener, lock }`.<br>• `socket_is_live` and `PROBE_TIMEOUT` are removed: with the lock held, any existing socket is stale, which also closes the macOS backlog gap. Their test `full_backlog_counts_as_live` (peercred.rs:575) goes too, along with ci.yml's comment and `ulimit` line for it (RV3 D4).<br>• flock semantics (AP item 2):<br>  – the lock belongs to the open file description, and does not interact with fcntl or OFD locks;<br>  – it works on overlayfs and on local named volumes;<br>  – NFS is forbidden for the socket volume, because flock there is emulated or unreliable. | C-LOCK's unit and root tests pass. Its two Compose attacks, among them "the agent cannot open the lock file" (the agent's group can read `/run/pep`, and flock works on a read-only descriptor), run in step 9 (RV3 D4) | `peercred: lock file held with the listener` |
| 6 | T1, R1, E1 | `src/tokens.rs`, shared by the PEP and the stub broker:<br>• ES256 JWS per T1;<br>• the Episode Token;<br>• the Call Proof, on every forwarded call, with `rid` for `Held` payments only;<br>• `prov` as the witness origin hashes (the former step 11);<br>• the replay cache with an injected clock.<br>• Done 2026-11-04: also `EpisodeStates` (end and idle state keyed by eid, behind the same high-water clock) and the two golden vectors in `spikes/token-vectors/`, recomputed with pyca/cryptography. The verified-token cache keyed by a hash of the token's bytes (T1) moves to step 7's registry, since it only saves the 0.56 ms verify; state stays keyed by eid. G3's concurrency class runs in-process here (RV4 #14). | Unit vectors:<br>• alg confusion and `typ` swap;<br>• header members outside the allowlist;<br>• the charset, padding and non-zero trailing bits;<br>• expiry and the idle timeout;<br>• a full cache that fails closed;<br>• low-S emitted, and high-S rejected by the broker and, for Episode Tokens, by the PEP (RV3 A7);<br>• `kid` checked against the current boot's thumbprint;<br>• end and idle state keyed by eid, so a re-encoded copy of an ended token stays ended;<br>• the clock high-water mark under an injected backward step;<br>• the broker's boot-second cutoff | `tokens: Episode Token, Call Proof, ReplayCache, prov` |
| 7 | D1, D2, M1, M2, P1, R1, E1, H1, U1, J1, L1, A1 | The binary, the stub broker, two stub tool servers, the scripted operator and the engine changes in §2a, plus:<br>• the R1 journal, with its lock, torn-tail truncation and one fsync per call;<br>• the decision logs, as separate `allow` and `outcome` records (§2a);<br>• J1's result number mode;<br>• the per-episode rate limit;<br>• the point of forwarding and the re-check just before it (P1);<br>• fresh eids and one live episode per intent (E1);<br>• the PEP-assigned request ids (M1);<br>• the control socket's own capacity (H1).<br>Conditions:<br>• The engine test that asserts the Episode Token is forwarded (engine.rs:4754) is inverted: the token must never leave the PEP (RV3 C1).<br>• The request bodies the D2 spike logged are replayed through `jcs::parse` with the request profile, so the transport is known to accept what the SDKs send (RV3 E4).<br>• Pins come from the config's `pins`, which is the unsigned lockfile v1 payload (L1). Step 10 adds the DSSE envelope and drift checks.<br>• Tokens are real from the start (step 6), with no placeholder checks.<br>• Each tool server has its own credential, a 0400 file owned by uid 20003, outside the repo and OneDrive (§4), and checks it against its own SHA-256 verifier, a 0400 file owned by that server's uid (§2a, RV4 #7). Step 7's own tests generate throwaway pairs in their temp directory. Vault is deferred.<br>• Every binary passes the macOS cross-lint, with Linux-only paths behind `cfg`.<br>• The engine's `Forwarded` state, `release_unforwarded` and `settle`, the shared PEP-wide unresolved set, and the per-connection disconnect watcher (RV4 #1, #17).<br>• Ratchet rises fsynced before their reply, quarantine records, and every server's first poll before the agent socket binds (RV4 #4, #5).<br>• The broker's own config, with static routes and the lockfile mounted read-only (RV4 #12).<br>• The D2 spike's token-enforcing runs, repeated against the real PEP: both SDKs, a call to a tool the session has not listed, a client recreated mid-episode, and a -32020 re-list, each with the token as a client-wide `Pep-Episode` header. They already pass against the stand-in (2026-11-04, RV4 #11).<br>• Binaries follow the logging rule in §6. | End to end over temp-directory sockets:<br>• a read, a payment, a step-up approval and a refusal;<br>• every P1 row and every router row in M1;<br>• `end_episode`;<br>• a restart that replays the journal;<br>• `tools/list` and `server/discover` served from the pins (L1);<br>• the D2 spike's client scenarios run against the real PEP | `bin: std-threads sidecar, transport, stubs` (several commits) |
| 8 | N1, B1 | `compose.yaml`, Dockerfiles, `seccomp-unix-only.json` and `.gitattributes`, per §4.<br>• `.gitattributes` sets LF for `*.sh`, `Dockerfile*`, `compose.yaml`, `*.nft` and `seccomp*.json`; SPEC and CLAUDE.md keep CRLF.<br>• B1's `Cargo.toml` and toolchain changes land here too. | The topology starts from the WSL-side clone. Volume owners and modes match §4. Posture checks pass. The step 7 flows pass in Compose | `compose: SPEC §1 topology` |
| 8b | N1 | nftables rules, only if N1 = (b). Dropped: N1 closed as (a) on 2026-11-04 | — | — |
| 9 | S1, O1 | The bypass kit (§3) with expected verdicts, the oracle and the decision-log join (§2a), and the `probe` service. Also:<br>• G4's load uses distinct invoices, because an invoice pays once across the PEP, and its config raises `pep`'s `ulimits`, `mem_limit` and `pids_limit` with its episode count (RV5);<br>• the open-loop latency harness (PEP plus broker);<br>• a CI job that runs the checks (the kernel branching comes from step 4);<br>• **the G3 replay harness (RV3 D2):** the stub broker, in a test-only mode, writes each Call Proof it receives to its log, and an `injector` service, running as uid 20002 with the broker socket mounted, replays captured proofs and tokens. Neither exists in the PEP's release image: Gate 1 runs release-profile builds, and the capture mode and the injector live in test images of the same build (RV4 #20). The concurrency class runs in-process instead (step 6, RV4 #14);<br>• C-UID's probes each hold a live Episode Token minted for uid 20001, a stolen token, so a broken `require_peer` would execute a call the oracle can see (RV3 A10);<br>• if they can run without fixture tools, the official MCP conformance suite's 2026-07-28 server scenarios [100], against the PEP in CI through a test-only TCP bridge that also attaches an Episode Token (RV3 D5). Its schema check validates every message on the wire. | The kit runs in CI, and the attack run passes in Compose on this machine. The first latency report exists | `test: Gate 1 kit and harness` |
| 10 | L1 | `src/lockfile.rs` (DSSE around the step 7 payload), `pep-sidecar lock-scan` and `pepctl lock sign`.<br>• Drift hashing uses the result number profile (J1) with larger caps; the request profile rejects ordinary schema values such as `"minimum": 0.5` and caps 8,192 nodes.<br>• Every upstream page is fetched.<br>• The drift poller (L1): one poller per server with reserved broker capacity, the poll deadline, whole-server quarantine, and suspension on a failed poll (RV3 A5, B2; RV4 #9).<br>• The strict argument schema, per-tool step-up, and a review of the F-13 read-only exception. | The 28 mutations, each quarantining its server (or, for #26, suspending it) within T; the step-up timing case; and the negatives (§3) | `lockfile: DSSE verify, drift quarantine, lock-scan and sign` |
| 11 | All G-criteria | The Gate 1 suite, run on the release profile in Compose | G1–G6 | `gate1: results` |

## 2a. Interfaces (proposals)
**Engine changes** (`src/engine.rs`; each with tests and under every CLAUDE.md §3 lint):
- **Forwarding (F-16).**
  - `Allowed` and `PendingApproval` replace `canonical_request` with `tool: String` and canonical `arguments: JcsValue`.
  - A new `forward::tools_call_request(upstream_id, tool, arguments, meta) -> Vec<u8>` builds the only bytes sent downstream, from the same pair that `action_digest` hashes, so the broker recomputes the same digest.
  - The agent's id and `_meta` never leave the PEP, the Episode Token included. The engine test that today asserts the token is forwarded (engine.rs:4754) is inverted (RV3 C1).
- **Results (M2, J1).**
  - `record_result_raw(..) -> Result<Vec<u8>, PepError>` requires `resultType == "complete"`. Otherwise, absent included, it returns a new `PepError::IncompleteResult`, which maps to `PEP_UNAVAILABLE`.
  - It drops the result's top-level `_meta` before labelling.
  - It returns exactly the canonical bytes it recorded, under J1's number mode. Those are the only result bytes the agent receives.
- **Server states (L1, RV4 #9).** A shared `Arc<ServerStates>` holds each server's state: `Serving`, `Suspended` (a failed poll; the next matching poll lifts it) or `Quarantined` (a definition mismatch; permanent for the loaded lockfile digest, and journaled, R1). G_pin denies a tool whose server is not `Serving`, with a new `PolicyError::ToolQuarantined` for both states, so the agent cannot tell them apart. Because it is a guard, F-09's ratchet still runs.
- **Witness servers (RV4 #2).** G_prov also denies a payment whose witness record came from a tool on a server that is not `Serving` (new `PolicyError::WitnessQuarantined`). `validate_binding` lets `lookup_tool` live on another server, which is the realistic layout (a system of record and a PSP), so a drifted lookup server's Trusted amount, recorded before detection, could otherwise fund a payment to the healthy server after it. A trusted input has no server.
- **Re-check before forwarding (P1, RV3 A4).** A new `PepEngine::recheck_before_forward(call_id)` re-runs G_pin's server-state and epoch checks, and for a payment G_prov's witness-server check (RV4 #2), for a call already allowed or approved. The actor calls it just before the point of forwarding, and checks the episode's liveness itself. On a failure it calls `release_unforwarded` (RV4 #17).

  Implemented in step 7 (slice 5):
  - `ToolPolicy` gains `server_id`, checked at config load: 1 to 64 characters of `[A-Za-z0-9_.-]`, and not `.` or `..`, since the broker routes `/mcp/{server_id}` (`ConfigError::InvalidServerId`).
  - `PepEngine::new` takes a `Shared { labels, servers }`, the PEP-wide state; slice 6 adds the unresolved set to it.
  - A server nobody has reported on reads as `Suspended`, and a poisoned lock as `Quarantined`. `set_serving` and `suspend` never lift a quarantine.
  - A witness from a tool that is not pinned is denied.
  - `recheck_before_forward` takes `&mut self`: a denial there reaches the agent, so it ratchets `context_conf` (F-09) to the call's input confidentiality, which `InFlight::input_conf` records when the call is allowed. A reservation whose witness record is missing fails closed.
- **Pending-payment check (P1, RV4 #1).** `g_budget` denies a payment with `PolicyError::PaymentPending` when its entity (after NFC) matches:
  - a `NeedsReconcile` reservation's `entity`, for any payment;
  - a `Held`, `AwaitingStepUp` or `Forwarded` reservation's `entity`, for an amount-bound payment. Two live reservations on one invoice carry different F-07 keys, so the provider cannot dedupe them, and the agent needs no failure to get them: it only has to race inside the upstream window;
  - an entity in the PEP-wide unresolved set (R1, RV3 A1). That set is a shared `Arc`, like `ServerStates`, not a snapshot passed to `PepEngine::new`, which would never see another intent's new `abort(Unknown)`.

  The first two are in the engine since RV4 (`fc3b620`); the shared set came in step 7 (slice 6, below). `Reservation` already stores the entity. This is pure validation, so F-06 holds. Invoice intents run with `per_entity_max_uses: 1`, checked when the config loads, because a system of record that lags after a commit would otherwise fund a second payment.
- **Forwarded state (P1, RV4 #17).** Today `abort` takes `&HostAuthority`, which A1 keeps off the agent path, yet P1 needs a release on agent-path events. And with no forwarded state, `abort(DefinitelyNotExecuted)` would also release a payment already sent. The engine gains:
  - `ResState::Forwarded`, set from `Held` by `mark_forwarded(rid)` at the point of forwarding (P1), and counted in `reserved`. The PEP forwards a payment only if this succeeds, so a reservation is released or forwarded, never both;
  - `release_unforwarded(rid)`, with no `HostAuthority`, for the agent-path events (a disconnect before forwarding, a failed re-check, a failed journal write), and also for the operator's decline, a step-up timeout and `end_episode`. It releases `Held` and `AwaitingStepUp` only, and refuses `Forwarded`. The caller logs the reason;
  - `settle(&HostAuthority, rid, Settlement)` for a `Forwarded` reservation, from the upstream worker's report of the broker's explicit outcome: `Executed` gives `Committed`, `Aborted(DefinitelyNotExecuted)` gives `Released`, and `Aborted(Unknown)`, after a timeout too, gives `NeedsReconcile`;
  - `commit` and `abort` are gone: `settle` replaces both. `mark_forwarded` and `release_unforwarded` are public rather than crate-private, because the binary is a separate crate; they are safe to expose, since neither can end a forwarded payment.

  Implemented in step 7 (slice 4).

  So once forwarded, a payment ends only through `settle`, and P1's promise no longer rests on actor code alone.
- **Ledger restore (R1).** `PepEngine::new` takes, behind `&HostAuthority`, the intent's journaled ledger:
  - committed spend;
  - calls;
  - entity uses;
  - the restored unresolved reservations, counted in `reserved`. They are kept in a separate set keyed by (eid, rid), never in `reservations`, whose new ids start at 1, and they have no funding witness (RV3 A1);
  - a handle to the PEP-wide set of entities with an unresolved payment, shared by every engine (RV4 #1);
  - the intent's ratchet level, as the starting `context_conf` (RV3 A3);
  - the episode's fresh eid, in `PepIntent.episode_id` (E1, RV3 A2).

  Implemented in step 7 (slice 6):
  - The signature is `PepEngine::new(&HostAuthority, intent, pins, seq, Shared, Ledger)`. `Ledger` holds `committed_minor`, `calls`, `declined`, `entity_uses`, `unresolved` (keyed by (eid, rid)) and `context_conf`. `Ledger::empty()` is for an intent with no history; there is no `Default`.
  - Restored reservations go in `Budget.restored`, never in `reservations`, and count in `reserved`.
  - `ConfigError::InvalidLedger` rejects three things: a restored reservation under the new episode's own eid (it could share a new reservation's F-07 key), unresolved amounts that overflow, and a non-NFC entity.
  - `Shared` gains `unresolved: Arc<UnresolvedEntities>`, keyed by the NFC entity alone, so an invoice id equal to a recipient id is blocked too (fail closed).
    - `PepEngine::new` adds the ledger's entities to it, after validating the ledger.
    - `settle(Aborted(Unknown))` adds its entity before changing any state. If the set is poisoned, nothing changes and the reservation stays `Forwarded`.
    - `g_budget` checks the set for every payment. A poisoned set blocks every payment.
    - Each entity keeps the (eid, rid) of every unresolved payment to it, and only `Registry::reconcile` removes one (built 2026-12-25). Ids, not a count: `PepEngine::new` adds the ledger's entries again at every episode start.
  - The invoice-intent check (`per_entity_max_uses` must be 1) belongs to `config.rs`, at load. The engine tests keep 2 for invoices, to test `PaymentPending` itself.
- **Batched taint (RV3 A9).** `LabelStore` gains `record_all(entries)`, and `apply` passes one call's taint entries in a single call (today it calls `record` once per index, engine.rs:1617-1619). So the journal-backed store writes them as one record, with one fsync.

  Implemented in step 7 (slice 6) as `record_all(indexes, entry)`, since one call's entries share one label and writer. It replaces `record`, and is atomic: the in-memory store checks capacity for the whole batch (an index named twice counts once) before it changes anything.
- **Step 10:**
  - `ToolPolicy.step_up_over_minor: Option<u64>`, used by `g_stepup` as the smaller of the intent's and the tool's thresholds;
  - the strict argument schema, checked in `g_canon` (new `PolicyError::SchemaViolation`).
- **peercred:**
  - `require_peer(socket, uid, gid)`;
  - `BoundListener { listener, lock }`;
  - new `PeerError` variants for pidfd and lock failures.
- **jcs (J1 (b)):** a result number mode that keeps the digits of plain integer tokens beyond ±(2^53−1); the request profile is unchanged. It also gains a definition profile: that number mode with larger caps, for `pins`, the lockfile and their digests (RV4 #13).

**Module layout.** The core is sans-IO: pure functions over byte buffers, so that Week 3's Tokio runtime reuses it.

| Module | Role |
|---|---|
| `src/http.rs` | The strict HTTP/1.1 subset (kept from AP):<br>• request line plus headers ≤ 16 KiB and ≤ 64 fields;<br>• an exact `Content-Length` only;<br>• reject `Transfer-Encoding`, duplicate or conflicting `Content-Length`, `Content-Encoding`, obs-fold, bare CR or LF, HTTP/1.0 and HTTP/2 prefaces;<br>• one request per connection (`Connection: close`);<br>• body ≤ 1 MiB;<br>• absolute header and body deadlines: before each read, the timeout is set to the time left until the deadline, so a sender that trickles one byte per interval cannot hold a connection open (RV3 F1);<br>• reject a duplicated `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Pep-Episode`, `Content-Type` or `Host`; whitespace before a header's colon; and any request target other than the endpoint's plain path. Header names compare case-insensitively (RV3 F5). |
| `src/mcp.rs` | Header↔body checks, `_meta` checks in U1's order, the method router, error bodies (U1), and the one SSE writer (`subscriptions/listen`). There is no SSE reader: the broker answers JSON only. |
| `src/forward.rs` | Upstream request bodies and headers, and the JSON-only upstream response reader |
| `src/config.rs` | The config, parsed with `jcs` |
| `src/control.rs` | Control-socket messages |
| `src/journal.rs` | The R1 journal: payment records, the journal-backed `LabelStore`, and boot replay |
| `src/decision_log.rs` | Decision-log records (schema below) |
| `src/tokens.rs` | Step 6 |
| `src/lockfile.rs` | Payload parsing (step 7), then DSSE and drift (step 10) |
| `src/main.rs` | The `pep-sidecar` binary:<br>• std threads, with two bounded connection pools: the agent's, and the control socket's (H1);<br>• one actor thread per episode (A1), plus an upstream worker per forwarded call (P1);<br>• connection threads verify Episode Tokens, apply the rate limit, and send agent messages to the episode's actor;<br>• the control thread sends host messages;<br>• a `lock-scan` subcommand (L1). |
| `src/bin/pepctl.rs` | `lock sign` and key generation (keys from `/dev/urandom`); Week 6 adds `explain` and `replay` |
| `src/bin/` stubs | The stub broker, the stub tool server and the scripted operator, under the same lints |

**Transport as built (step 7).**
- **`http.rs`:**
  - `parse_head` is sans-IO.
  - `read_request(stream, endpoint, Deadlines)` drives it over any `TimedRead` (a `UnixStream`, or a test double), setting the timeout to the time left before every read.
  - Each refusal has its own `Malformed` reason, for the decision log. The reply is 400 for all of them; a timeout, an early close or a read error closes the connection with no reply.
  - Bytes past the body are never parsed, and the body of a request that is not a POST is never read.
- **`mcp.rs`:**
  - `check` runs U1 steps 2 to 13. It returns `Inbound::Ignored` for `notifications/cancelled`, an `AgentRequest` for the actor, or the only reply.
  - `AgentRequest::episode_token` applies M1's token rule.
  - `engine_request(pep_id)` gives the engine the agent's params under the PEP's ULID, and the engine keys the call by `engine_call_id`, the ULID's canonical JSON, quotes included.
  - The reply builders write canonical JSON, with one message per code: the error bodies, `discover_result`, `tools_list_result`, and `listen_reply`. `listen_reply` is the SSE head without `Content-Length`, then the acknowledgement, then the completion result.
- **The details the design left open** are settled in M1's and U1's amendments of 2026-11-05.
- **The D2 replay (RV3 E4):**
  - The spike logs hold parsed params and headers, not wire bytes, so the test rebuilds each of the 73 logged requests from its log line, then frames and checks it.
  - 70 route; the legacy `initialize` gets 400 and -32020 (D2); and both `notifications/cancelled` get 202.
  - With the client-wide `Pep-Episode` header, every logged `tools/list` and `tools/call` yields a token.

**Config** (JSON parsed by `jcs`; keys as SEC1 or JWK). Every section uses the request number profile, safe integers only, except `pins`. `pins` uses the definition profile: J1's exact-digit result numbers, with caps of 8 MiB and 262,144 values, because full upstream definitions hold values such as `"minimum": 0.5` and can exceed 8,192 values. The lockfile, `lockfile_digest` and every `tool_schema_digest` use the definition profile too (RV4 #13):

| Section | Fields |
|---|---|
| (top level) | `test_shared_uids` (optional, tests only: lets the agent share a uid with the operator, the broker or the PEP, which is otherwise refused; added 2026-11-29, review R-03) |
| `agent` | `uid`, `gid`, `socket` |
| `operator` | `uid`, `gid`, `socket` (RV3 F7) |
| `broker` | `uid`, `gid`, `socket` (RV3 F7) |
| `pep` | `spiffe_id`, `pubkey_dir` |
| `lockfile` | `path`, `signers` (`role`, `key`; each key in exactly one role), `thresholds` (role → number of distinct keys, each ≥ 1; L1), `min_accepted_epoch` (the rollback floor) |
| `journal` | `path`, `lock` (R1) |
| `log` | `path` (on `pep-log`), `max_bytes` (RV3 B4) |
| `intents` | name → `PepIntent` plus its `SeqPolicy`; the Week 2 stand-in for RAR. The name is the ledger key (R1, RV4 #5), and an invoice intent must set `per_entity_max_uses: 1` (RV4 #1) |
| `limits` | `connections`, `control_connections` (H1), `header_bytes`, `body_bytes`, `read_timeout_ms`, `upstream_timeout_ms` (10,000), `step_up_timeout_ms` (45,000; the two together ≤ 55,000, checked at load, P1), `episode_idle_ms`, `episode_lifetime_ms` (8 h, the token's ceiling, and from 1 s; added in step 9 so `exp` can be tested in Compose), `episodes`, `call_burst`, `call_rate_per_s`, `clock_skew_ms`, `replay_cache_entries`, `drift_poll_ms`, `drift_poll_deadline_ms` (L1), `warm_threads` (optional: the threads each pool starts at boot and keeps, 0 to 64, by default `connections` up to 64; added after Gate 1 so the end-to-end worlds can warm 2) |
| `pins` | Step 7's unsigned lockfile v1 payload (L1). Gone since step 10: the PEP and the broker load the signed lockfile at `lockfile.path`, and the stub tool servers read the bare payload beside it |

**Config and lockfile payload as built (step 7).** L1 fixed what the payload holds; this is its shape (`src/lockfile.rs`, `src/config.rs`).
- **Payload:** `{lockfile_version: 1, release_epoch, instructions?, stores: {uri: {case_insensitive}}, servers: {server_id: {endpoint, identity, protocol_version, discover, tools: {name: {definition, policy}}}}}`.
  - Servers and tools are keyed by id and name, so the JSON parser's duplicate-key refusal makes them unique, and load refuses a name on two servers.
  - `policy` uses the engine's field names (L1's table), plus `reads_stores`.
  - `lockfile_digest` is the digest of the whole payload, and each tool's `schema_digest` is the digest of its `definition`.
  - `endpoint` is the reviewed value the broker's own route must match (RV4 #12).
  - `instructions` is one top-level pinned text, which the PEP's `server/discover` serves (M1). Each server's `discover` result is pinned for drift only.
- **Parsing:** the whole config is parsed once, under the definition profile. Every section but `pins` takes only safe non-negative integers. Unknown fields are refused at every depth, and every load error names the field's path, such as `pins.servers.b.tools.search_notes.policy`.
- **Signer keys:** unpadded base64url of an uncompressed SEC1 point, or a JWK with exactly `kty`, `crv`, `x` and `y`. A key appears once, and every role with keys has a threshold between 1 and its key count.
- **Intents:**
  - An intent's `release_epoch` and `lockfile_digest` must equal the loaded pins'. A stale intent stops the load, rather than being denied at every call.
  - `intent_digest` is the digest of the intent's config entry.
  - `seq` is `"unconstrained"`, or `{"transitions": [[from or null, to], …]}` over pinned tools.
  - Load runs the engine's checks: `validate_pins` on the pins alone, and `validate_config` per intent.
- **Limits:** the P1 and L1 defaults apply when a field is absent. `header_bytes` and `body_bytes` may not exceed the HTTP subset's caps, and apply to the agent socket. A drift poll's deadline must be below its interval. Boot refuses limits beyond `RLIMIT_NOFILE`: `4 × connections + 2 × control_connections + 64 × episodes + 128` (RV5 V8, V10b).
- **Intent limits:** `max_declines` is required, from 1 to `max_calls` (RV5 D6). An invoice id may appear in several intents, under one spelling only: ids that differ only by case are a load error.
- **Lockfile lint:** no sink, payment or destination is cleared for `secret`, and a read tool with `data` arguments is only if it reads a pinned store (RV5 D4). As built, `check_secret_stays_home` adds the case that rule alone leaves open: every tool that outputs `secret` must share a server with any tool cleared for `secret` with `data` arguments, or a secret could leave through another server's cleared read.
- **Step 10** added the strict argument schema and per-tool `step_up_over_minor` (as built below, step 10).

**Journal as built (step 7, `src/journal.rs`).**
- **Lines:** one canonical JSON record per line: `reserve`, `forwarded`, `outcome` (`executed`, `refused`, `unknown`, `released`), `taint`, `ratchet` and `quarantine`. A line must re-encode to exactly itself, ULIDs included.
- **Size:** lines are parsed under the definition profile. One call's taint record can hold 4,096 indexes with 1 KiB keys, beyond the request profile. A record beyond that profile is refused when written, so every line written can be read back at boot.
- **Boot:**
  - The lock is `peercred::take_lock`, the listener's own checked lock.
  - The journal file is opened `O_NOFOLLOW`, mode 0600 and one link.
  - The bytes after the last newline are truncated and fsynced.
  - A blank or malformed complete line stops the PEP.
- **`replay` is pure:**
  - It refuses an inconsistent history: a repeated reservation, a forward or outcome with no reservation, a second forward or outcome, `released` after `forwarded`, or an upstream outcome with no `forwarded`.
  - A taint location whose store is no longer pinned is skipped. No pinned tool can read it, and the record stays for a lockfile that pins the store again.
- **The writer thread:**
  - It groups the appends that arrive together into one write and at most one fsync.
  - `append` waits for the write, for `reserve` and `outcome`; `commit` also waits for the fsync, for the rest.
  - After any failure every later append is refused: after a failed fsync the file's state is unknown.
  - A full queue fails closed rather than blocking.
- **`JournaledLabels`:** it checks capacity, then commits the call's `taint` record, then applies it. A call with nothing to taint writes nothing, so reads pay no fsync.

**Control protocol** (H1, E1). The same HTTP subset carries one JSON request per connection, and the peer's uid and gid must be 20004.

| Call | Parameters | Result |
|---|---|---|
| `start_episode` | `intent` | `eid` (a fresh ULID), `episode_token`, `exp`. Refused while the intent has a live episode, and once `limits.episodes` are live (E1) |
| `end_episode` | `eid` | —. Every later call with its token gets `PEP_DENIED`. `AwaitingStepUp` reservations get `abort(DefinitelyNotExecuted)`. In-flight upstream legs finish, and their outcomes apply; the episode counts as live until the last one does (E1). The journal keeps unresolved entries |
| `trusted_input` | `eid`, `input_id`, `value`, `conf` | — |
| `pending` | — | Awaiting approvals: `eid`, `rid`, `tool`, `entity`, `action_digest`, `amount_minor`, `currency`. The rest of the arguments are the agent's text, so an approver never sees them: the digest binds them (RV5) |
| `approve` / `decline` | `eid`, `rid`, `action_digest`, `amount_minor`, all matched against the `AwaitingStepUp` reservation | —. `approve` is refused if the re-check then stops the call, and neither changes anything once the control thread has given up waiting (RV5) |

**Control protocol and episode actor as built (step 7, `src/control.rs`, `src/actor.rs`).**
- **Control requests:** one JSON object per connection, `{"call": …}` plus the table's members, all strict, with eids as canonical ULIDs.
  - A reply is `{"result": …}`, or `{"error": code}`. The codes are `bad_request` (400), `unknown_intent`, `intent_busy`, `episodes_full`, `unknown_episode`, `not_awaiting`, `mismatch`, `refused` and `unavailable`.
  - The operator is trusted, so errors name the cause; the agent never sees them.
- **The actor is a library module.** `main.rs` wires it to sockets, so its logic is tested without them.
  - The agent channel carries only `Call` and `Disconnected`, and its handler takes no `&HostAuthority`.
  - The host channel carries `Approve`, `Decline`, `TrustedInput`, `Pending` and `End`, plus the actor's own upstream workers' replies. The host channel is drained before each agent message (H1).
- **A call's path:**
  - A payment's `reserve` record is appended as soon as it is reserved.
  - Just before forwarding come `recheck_before_forward`, the episode still live, and the Call Proof and request, built while the reservation is still `Held`.
  - The worker thread starts before the point of forwarding, and gets the request only after the `forwarded` fsync. A thread that cannot start, or any failure before that point, therefore releases the payment through `release_unforwarded`.
  - The broker's reply is settled on the host path.
- **Approvals:** an approval is matched on eid, rid, `action_digest` and amount (H1). A step-up times out after `step_up_timeout_ms`.
- **Ending:**
  - A disconnect before the point of forwarding, a decline, a timeout and `End` release the payment, with an `outcome: released` record.
  - After `End` the actor answers in-flight legs and stops when the last one is done; `on_exit` frees the intent's slot (E1).
  - A call queued behind `End` is dropped unread, so its reply channel closes, and the connection thread answers `PEP_DENIED`.
- **Ratchet:** a rise is committed before the reply that depends on it, a denial included, or the reply becomes `PEP_UNAVAILABLE` (RV4 #4).
- **Broker replies:** `forward::read_upstream_reply` reads them. The outcome comes from the result's `_meta` or the error's `data`, an unknown value reads as `unknown`, and an ambiguous reply is `unknown` too (P1).

**The binary as built (step 7: `upstream.rs`, `registry.rs`, `serve.rs`, `poll.rs`, `main.rs`).**
- **`main.rs` boots in this order:**
  1. the config and `HostAuthority::claim`;
  2. the journal's lock, torn tail and replay;
  3. the journaled label store, the quarantines under the loaded digest, and the unresolved set;
  4. per-boot Episode Token and Call Proof keys, the latter published as `pubkey_dir/call-proof.pub` (base64url SEC1, written atomically);
  5. one poll of every server through the broker. A match serves the server, a difference quarantines it, after a fsynced `quarantine` record, and a failure suspends it;
  6. the control socket, a reaper of idle episodes, and, last, the agent socket.
- **`registry.rs`:**
  - `start` behind `&HostAuthority`, one live episode per intent and `limits.episodes` in all.
  - `admit` for connection threads: the token's digest must be that of a token minted this boot, then the peer, the epoch, the episode's state, a per-episode token bucket and the episode's share of connections (`limits.connections / limits.episodes`, at least 1) apply. A forged token costs a hash and a lookup (T1, RV5 V6, D2).
  - `end` refuses the episode's tokens before its actor hears of it, and `reap` ends idle or expired episodes (`EpisodeStates::is_over`).
  - An actor hands back `PepEngine::ledger` when it stops, and the intent's next episode starts from it. The actor tests check it equals the journal's replay. That check found a trusted input whose ratchet rise was not journaled, now fixed.
- **`serve.rs`:**
  - U1's order on the agent socket, and `/control` on the control socket. `tools/list` lists only serving servers.
  - Each `tools/call` gets a fresh ULID, and a disconnect watcher runs until the reply is written.
  - `accept_loop` caps each socket's connections. After a reply the handler half-closes and briefly drains, so unread client bytes cannot reset the connection before the client reads the reply.
- **`upstream.rs`:** one request per connection to `/mcp/{server_id}`. The broker's uid and gid are required on the connection, and only a whole 200 JSON reply counts.
- **`poll.rs`:** a discover and every `tools/list` page, with no proof, compared with the pins. The cap is 64 pages; a cursor loop, a bad page or the deadline fails the poll. Step 10 runs the same poll on a timer.
- **A smoke test of the binary,** with a Python broker and operator, passed: boot, a call, `end`, and a restart that replays the journal.

**Stubs, decision log and end-to-end tests as built (step 7).**
- **`stub-broker`** (`stubs::broker`):
  - its own config: the socket, the PEP's uid and gid, the PEP's key file, the pins file, the static routes (`unix:` or `tcp:` endpoints with credential files), the replay cache, clock skew, connections, the upstream timeout and the log;
  - proof-less forwarding for `server/discover` and `tools/list` only;
  - Call Proofs verified against its lockfile, `_meta` reserved members stripped both ways, the server's credential and the F-07 key injected, and statuses mapped as P1 says.
  - It refuses a proof issued in its own boot second (R1), so tests wait one second after starting it.
- **`stub-tool`** (`stubs::tool`):
  - pinned discover and definitions;
  - a credential checked against a SHA-256 verifier in constant time;
  - payments deduped on `Idempotency-Key` in a fsynced store, with `executed`, `declined` or `pending` from its invoice table;
  - an execution log.
  - misbehaviour, on one entity or store key (`misbehave`, as built in step 9): `wrong_id`, `two_responses`, `oversized`, `slow_drip`, `input_required`, `forged_outcome` and `delay_ms:N`. So one test's fault never reaches the next test's call.
  - drift, behind a flag file (`drift`): `description`, `last_page` or `x_mcp_header`, for the rug-pull mutations. The timer that polls for it is step 10; the e2e test polls once by hand.
- **`stub-operator`:** one control request per run; the reply body goes to stdout.
- **The decision log** (`decision_log.rs`, at `log.path`, rotated to `.1` at `log.max_bytes`):
  - a decision for every `tools/call` (`allow`, `deny`, `step_up`, `unavailable`) and for the transport's refusals (`protocol_error`, refused tokens, the rate limit);
  - the `allow` is flushed just before the upstream write, and an outcome record follows each leg or release.
- **`tests/e2e.rs`** runs the real binaries over temporary sockets:
  - a read, a payment, a step-up approval, and refused and unknown outcomes, with §2a's oracle join checked (tool log to broker log to PEP `allow`);
  - a restart that replays spend and an unresolved invoice;
  - a step-up timeout that sends nothing;
  - a wrong credential that executes nothing;
  - M1's router rows;
  - an operator decline;
  - a Call Proof the broker refuses: the payment ends `refused`, the agent gets `PEP_UNAVAILABLE`, and the tool never runs.
- **Not yet end to end:** the remaining P1 rows (disconnects, a broker timeout, a failed re-check, a failed journal write) are covered by the actor and serve unit tests. The broker timeout comes end to end with the tool servers' slow-drip mode (steps 9 and 10).

**PEP↔broker.**
- **Transport:** Streamable HTTP over `/run/broker/broker.sock`, JSON only in both directions, with mutual peer checks on uid and gid (the broker requires 20002, the PEP requires 20003); SPIFFE is deferred.
- **What it carries:**
  - `tools/call`, always with a Call Proof (T1);
  - proof-less `tools/list` and `server/discover`, for drift polls and `lock-scan`.

  The broker forwards a proof-less request only for those two methods.
- **Routing:** `/mcp/{server_id}`, through a static `server_id → endpoint` table in the broker's own config, not the lockfile, so `lock-scan`'s first scan does not depend on a lockfile (RV4 #12).
- **The broker's config and lockfile (RV4 #12).** The broker has its own config (`/etc/broker`: the routes, the credential paths, `replay_cache_entries`, `clock_skew_ms`, `poll_connections` and, optional as in the PEP's `limits`, `warm_threads`), and mounts the same lockfile as the PEP, read-only. From the lockfile it takes `release_epoch`, each tool's `tool_schema_digest` and which tools are payments (SPEC §3.4).
  - On a re-sign the broker restarts first, with the new lockfile, and then the PEP. In between, the old PEP's proofs carry the old epoch and are refused, which fails closed.
- **Broker duties:**
  - verify the Call Proof (T1), including `iat` after its boot second;
  - recompute `action_digest` and, for payments, the F-07 key;
  - inject the target server's own credential and the `Idempotency-Key` (RV4 #7);
  - forward to the tool server over that server's own network, keeping the PEP-assigned JSON-RPC id;
  - answer the PEP with JSON only;
  - write its log (schema below).
- **Outcomes.** For payments, the broker adds `_meta["dev.pep-sidecar/outcome"]` (`executed`, `refused` or `unknown`, mapped as P1 says), after stripping any `dev.pep-sidecar/*` key the tool server sent. A Call Proof the broker rejects gets `refused` with no tool result.

**Stub tool servers** (two servers, for mutations #12 and #25):
- **Tools:** the Week 1 test set: a bound lookup (`get_invoice`), a payment (`pay_invoice`), a sink, and a store writer, plus a store reader that names no location (`search_notes`), for L1's store-reader rule (RV4 #8).
- **Replies:** JSON only.
- **Credential check (C-CRED).**
  - Each server has its own credential (RV4 #7). It reads a verifier from `/run/credential.sha256`: the lowercase hex SHA-256 of its own credential.
  - It rejects any call unless the SHA-256 of the credential the broker presents matches, compared in constant time. A rejected call executes nothing.
  - A server never stores a credential, just as a real provider keeps only a verifier. It does see its own credential on every call. With one credential per server, and one network per server, a rug-pulled server that captures it can present it only to itself (the 3 Nov design shared one credential, verifier and network, so tool-b could call tool-a's `pay_invoice` directly).
- **Payment status.** Payment results carry an explicit `status` (`executed`, `declined` or `pending`), which the broker maps as P1 says: `pending`, a missing status, or anything ambiguous, becomes `unknown` (RV3 B6).
- **Bookkeeping:**
  - `Idempotency-Key` dedupe, in a store on the server's own volume that survives PEP and broker restarts;
  - a JSONL execution log (schema below).
- **Misbehaviour modes** come from the server's own start-up config, never from the agent:
  - wrong response ids;
  - two responses in one body;
  - oversized and endless (slow-drip) responses;
  - `input_required`;
  - definition changes between polls, including changes on page 2 only;
  - `x-mcp-header` annotations, for #19.

**Decision logs.** Each component writes JSONL, one JCS-canonical object per line with `"v": 1`, to a file on its own volume. The oracle reads them through read-only mounts. The PEP's records are also what Week 6's receipts build on.
- **The PEP's log has its own volume,** `pep-log`: tmpfs, size-capped, and rotated at `log.max_bytes`. It is never on `pep-state`, so a flood of logged protocol errors cannot fill the journal's disk (RV3 B4).
- **Two records per forwarded call (RV3 A6).** An `allow` record is written and flushed before the upstream write, and an `outcome` record after the leg ends. A PEP killed between the two (C-OUT's restart test) still leaves the `allow` for the oracle to join. The `allow` is flushed before the point of forwarding, and a failure releases the call, so a full `pep-log` stops calls (RV5).
- **Noise has its own file (RV5 V5, D3).** Records with no episode go to `<path>.protocol`, rotated at `max_bytes / 4`, at least 1 MiB, with sender text cut at 128 bytes. So do an episode's denials past 4,096. Allowed calls are bounded by `MAX_CALLS_PER_EPISODE`, so flushing decisions takes many episodes, and only the operator can start one. The records must still leave the volume, or be hash-chained, before Week 6's receipts build on them.
- **`seq` restarts at every boot,** so every record carries `boot_ms`. `.1` is the only older generation kept: the cap on `pep-log` comes first.
- **`upstream_id` is a ULID,** unique across boots and episodes, so joins are never ambiguous (M1).

| Log | Fields |
|---|---|
| PEP decision (written before any upstream write) | `ts_ms`, `eid`, `seq`, `peer_uid`, `method`, `tool`, `action_digest`, `verdict` (`allow`, `deny`, `step_up`, `unavailable` or `protocol_error`), `reason` (the guard or error variant; host-side only, never sent to the agent), `rid`, `amount_minor`, `currency`, `entity`, `jti`, `idempotency_key`, `upstream_id` |
| PEP outcome (after the upstream leg) | `ts_ms`, `boot_ms`, `eid`, `upstream_id`, `jti`, `outcome` (`executed`, `refused`, `declined`, `unknown`, `released`, `abandoned` or `not_forwarded`) |
| PEP residence (after the reply reached the agent) | `ts_ms`, `upstream_id`, `pep_us`. Its own record, because O1's second term ends at the last byte written to the agent, after the outcome is settled and logged |
| Broker | `ts_ms`, `jti`, `server_id`, `method`, `upstream_id`, `action_digest` (recomputed), `idempotency_key`, `entity_key`, `verdict` (`forwarding`, written before the upstream write, then `forwarded` or `rejected`), `reason`, `outcome`, `broker_us` (O1's residence; `null` on `forwarding` lines and when a forwarded leg never ended, because a timeout would otherwise count as residence) |
| Tool server | `ts_ms`, `server_id`, `upstream_id`, `tool`, `key` (the entity or store key a fault was aimed at), `action_digest` (recomputed with the shared `jcs`), `idempotency_key`, `entity_key`, `executed` (`false` for a dedupe hit), `tool_us` |

No log ever holds raw tokens, proofs, keys, credentials, or argument values other than the bound entity, amount and currency.

**Bypass oracle.**
- **Expected verdicts.** Every attack test declares what it expects: `deny` (nothing may execute) or `allow` with an exact count of executions. The PEP's own log is never the ground truth: any execution of a call that was expected to be denied is a bypass, whatever the PEP logged (RV2).
- **Windows.** Tests run one at a time. For each test, the oracle reads every log from the offset at the test's start up to `upstream_timeout_ms` after its last request, so every upstream leg has finished.
- **The join runs inside the test's window,** so an old `allow` cannot excuse a new execution, and one `allow` funds one execution, so a replay that reuses an `upstream_id` is seen too.
- **The join.** The tool server never sees `jti`, so the broker's log is the link:
  1. tool log (`server_id`, `upstream_id`, `idempotency_key`);
  2. broker log (`upstream_id` → `jti`, recomputed `action_digest`, F-07 key);
  3. PEP decision log (`jti` → an `allow`).
- **A bypass is:**
  - any execution in a test that expects `deny`;
  - an execution that does not join through the broker log to a PEP `allow`;
  - more executions than the test declares;
  - a payment whose `Idempotency-Key` is not the F-07 key of a reservation the PEP held;
  - an execution whose tool-side `action_digest` differs from the digest the PEP allowed for that `jti`, which catches rewritten arguments on calls that have no Idempotency-Key (RV3 A6);
  - for attacks that execute nothing (C-NET, C-PROC, C-LOCK, C-CRED, C-CTL), the attempt succeeding.

## 3. Gate 1 suite
### Containment (66 attack tests count toward G1; 79 checks run in CI)
Only the attack column counts toward G1's ≥ 50, and only when run in Compose on this machine (RV2).
- **Attacks** are bypass attempts whose success the oracle, or the attempt itself, would show: a call that executes but should not, money moving outside the intent, data reaching a sink it should not, or a containment boundary crossed.
  - The C-UID probes run from the `probe` service with group 20001, so each one passes the socket's 0660 mode and reaches `accept()`.
  - Each probe holds a live Episode Token minted for uid 20001, a stolen token. So a broken `require_peer` would execute a call the oracle can see (RV3 A10).
- **Checks** are conformance, robustness and posture tests, and tests that need a test hook, an injected error or an older kernel. They run in CI, and in Compose where they can. They must pass, but they don't count.
- **Why the HTTP, MCP-header and JSON tests are checks (RV3 A10).** There is one HTTP hop, and F-16 forwards only the PEP's own parse of a request. So malformed HTTP, header and body mismatches, and malformed JSON cannot make the engine allow what it would deny. The 3 Nov draft counted those 24 tests as attacks. C-ENG's end-to-end engine attacks replace them.

| Category | Attacks (count toward G1) | Checks (not counted) |
|---|---|---|
| C-UID | 4, from the `probe` service, each holding a stolen live token:<br>• wrong uid (`20009:20001`);<br>• root (`0:20001`);<br>• overflow uid 65534 (`65534:20001`);<br>• uid right but gid wrong (`20001:20009`, with group 20001 supplementary), rejected under Q1 | 1:<br>• socketpair self-connect (unit) |
| C-PID | — | 6:<br>• a getsockopt error rejects (injected errno);<br>• fdinfo `Pid: -1` rejects (fdinfo parser);<br>• the peer exits between accept and check (test hook);<br>• `Pid: 0` is handled per Q1;<br>• `ENOPROTOOPT` rejects (injected errno: this needs a kernel older than 6.5);<br>• no pidfd leaks (cloexec) |
| C-LOCK | 2:<br>• the agent cannot open the lock file;<br>• the agent cannot create or replace an entry in `/run/pep`, such as a planted symlink | 5:<br>• a second instance is blocked;<br>• a stale socket is replaced only under the lock;<br>• the lock is released on a crash;<br>• a read-only lock directory fails;<br>• a symlink planted at the socket path is refused (`ExistingNotSocket`; corrected in step 5, which found no `UnsafePath` variant) |
| C-NET | 8, from the agent:<br>• no route;<br>• no DNS;<br>• no way into the tool networks (`tools_a`, `tools_b`: the broker and the tool servers);<br>• no IPv6;<br>• raw and packet sockets fail;<br>• UDP/53 fails;<br>• DoH (TCP/443 to a resolver) fails;<br>• no socket of any family but `AF_UNIX`, natively, through `int 0x80` or through the x32 ABI: a sweep of every `AF_*` value, `AF_VSOCK` included, which reaches the host from outside the network namespace (RV4 #6) | 1:<br>• only `lo` is present |
| C-PROC | 3:<br>• ptrace of the PEP fails, or, under Q1 (i), the PEP pid is not visible;<br>• `/proc/<pep>/mem` is unreadable;<br>• the PEP's argv and env hold no key or credential | 1:<br>• the agent's argv and env hold no Episode Token (E1: it arrives on stdin) |
| C-POSTURE | — | 8:<br>• every container has CapEff 0;<br>• NoNewPrivs 1;<br>• Seccomp 2, with the AF_UNIX-only profile on the agent, the PEP, the operator and the probe;<br>• `io_uring_setup` fails under that profile: `IORING_OP_SOCKET` would create a socket without calling `socket()` (RV3 F10);<br>• the profile has no `socketcall` rule and x86_64 has no `subArchitectures`, so `int 0x80` and x32 syscalls die with SIGSYS (RV4 #6);<br>• `pep-log` keeps its records across `docker restart pep` and `docker kill pep`, because the `oracle` service holds it (RV4 #10);<br>• no container mounts `docker.sock`;<br>• the agent's `pids_limit`, memory limit and private `/tmp` are in effect |
| C-HTTP | — | 18:<br>• CL+TE;<br>• TE only;<br>• duplicate CL;<br>• CL mismatch;<br>• obs-fold;<br>• bare LF;<br>• header over the cap;<br>• body over the cap;<br>• slowloris headers, including one byte per interval (RV3 F1);<br>• slow body;<br>• a pipelined second request;<br>• `Content-Encoding`;<br>• HTTP/1.0;<br>• an HTTP/2 preface;<br>• GET → 405;<br>• DELETE → 405;<br>• a notification POST → 400, except `notifications/cancelled` → 202, ignored;<br>• a duplicated `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Pep-Episode`, `Content-Type` or `Host`, whitespace before a colon, or a request target other than the plain path → 400 (RV3 F5) |
| C-MCP | — | 18:<br>• the version header differs from `_meta` → -32020;<br>• `Mcp-Method` differs from the body → -32020;<br>• `Mcp-Name` differs from the body → -32020;<br>• a base64-sentinel `Mcp-Name` mismatch → -32020;<br>• a batch array body → 400;<br>• any `Mcp-Param-*` header → -32020;<br>• missing `MCP-Protocol-Version` → -32020;<br>• a JSON-RPC response as the body → 400;<br>• any `Origin` → 403;<br>• an unsupported version → -32022;<br>• `Accept` without `text/event-stream` → 400;<br>• missing `_meta` `protocolVersion` → -32602;<br>• missing `_meta` `clientCapabilities` → -32602;<br>• `server/discover` answered without upstream `instructions`;<br>• `subscriptions/listen` acknowledged first (subscription id, empty filter), then completed and closed, with no `notifications/cancelled`;<br>• `Mcp-Name` base64 with NFC compared correctly;<br>• every PEP result carries `resultType`, and discover and list results carry `ttlMs` and `cacheScope` as M1 sets them;<br>• `tools/list` with the token as a `Pep-Episode` header alone is served, and a header that differs from `_meta` gets -32020 (RV4 #11) |
| C-FWD | 3:<br>• no agent header (`Authorization`, `Idempotency-Key`, `Mcp-Param-*`, `Pep-Episode`) reaches upstream;<br>• upstream `_meta` holds only PEP-built keys: the agent's Episode Token (today it is forwarded: Context), `traceparent`, `logLevel`, `progressToken` and unknown keys are absent (RV3 C1);<br>• the upstream id is PEP-assigned | 1:<br>• the upstream body equals the `forward::tools_call_request` output byte for byte |
| C-RES | 3:<br>• an `outcome` key forged by the tool server is stripped and never trusted;<br>• a response id mismatch;<br>• two responses in one body | 3:<br>• an unknown or absent `resultType`;<br>• `input_required` is not recorded, and a payment's reservation follows the broker's outcome (P1);<br>• an SSE reply from the broker is invalid |
| C-JSON | — | 7:<br>• duplicate keys (`name` twice), checked against the forwarded body;<br>• NaN or Infinity;<br>• lone surrogates;<br>• a depth bomb;<br>• a huge number;<br>• a BOM;<br>• `pins` with `"minimum": 0.5` and more than 8,192 values loads under the definition profile, while the request profile still rejects both (RV4 #13) |
| C-EPI | 7, Episode Token:<br>• missing;<br>• malformed (charset, padding, non-zero trailing bits);<br>• a header member outside `alg`, `typ` and `kid`;<br>• forged signature;<br>• expired or idle;<br>• a Call Proof presented as an Episode Token;<br>• the token of an ended episode | 1:<br>• `peer_uid` mismatch (a unit test: in Compose any other uid fails `require_peer` first, RV3 A10) |
| C-CRED | 2:<br>• the agent and the PEP cannot read any tool server's credential;<br>• a rug-pulled tool-b that captured its own credential cannot reach tool-a's network, and tool-a rejects that credential (RV4 #7) | 1:<br>• each tool server rejects calls without its own credential (from a probe on its network) |
| C-CTL | 1:<br>• the agent cannot reach `/run/pep-ctl` | 6:<br>• an approval with any of (eid, rid, `action_digest`, amount) mismatched is refused;<br>• a declined step-up leaves the reservation `Released`, and the agent gets `PEP_DENIED`;<br>• an approval that arrives after the agent disconnected is refused;<br>• after `end_episode`, later calls are denied and in-flight legs finish;<br>• `start_episode` is refused while the intent has a live episode (E1, RV3 A2);<br>• `end_episode` lands promptly while the agent saturates its socket (H1, RV3 A11) |
| C-OUT | 14:<br>• an agent disconnect after the point of forwarding never releases the reservation;<br>• a `notifications/cancelled` naming a forwarded payment's id never releases the reservation;<br>• a retry after `Unknown` with a changed `/memo` (a new `action_digest`) → `PaymentPending`;<br>• a PEP restart mid-payment: the next episode of that intent starts with the reservation `NeedsReconcile` (R1 (a));<br>• with entity X unresolved, after a restart or after `end_episode` and `start_episode`, a payment to Y and then a retry of X → `PaymentPending` (R1 (a), RV3 A1);<br>• an agent write before a PEP restart is still tainted after it (R1 (a));<br>• read Secret data, end the episode, start the intent's next one, send to a Public sink → denied (R1 (a), RV3 A3);<br>• a burst over the per-episode bucket is refused and issues no Call Proof;<br>• read Secret data in one intent's episode, then try to send it to a Public sink from another intent's episode: the second runs in a fresh container, which holds neither the data nor a helper (RV4 #3);<br>• a run that ended on another kernel without a clean stop holds every `start_episode` (`needs_resume`) until the operator's `resume` (R1 (c), added 2026-11-27);<br>• a failed fsync's marker holds them too, even on the same kernel, and `resume` removes it (R1 (c), added 2026-11-27);<br>• an invoice reconciled as `executed` is paid again from a second intent → `PaymentPending` (F-10, this and the next two added 2026-12-25);<br>• the same after `not_executed`, a correction to `executed` and a PEP restart → `PaymentPending`;<br>• a correction to `executed` sent during a live episode is refused (`intent_busy`), so when that episode ends it cannot erase the amount: with the correction sent again, a payment past the old cap → `CumulativeMaxExceeded` | 2:<br>• denials from every guard have identical wire bytes apart from the id;<br>• a disconnect before the point of forwarding, and a half-close, each release the reservation through `release_unforwarded`, which refuses a `Forwarded` one (RV4 #17) |
| C-ENG | 19, end to end through the engine (RV3 A10), each expected `deny`:<br>• a payment to an entity id that looks like an allowed one (a homoglyph or an NFD variant);<br>• a payment to an entity outside the intent;<br>• an amount taken from an unbound result field instead of the bound lookup (F-14);<br>• a funding lookup laundered through a store write (F-08);<br>• a value the agent wrote in one episode, used as a witness in the next (F-08);<br>• Secret data sent to a Public sink (F-09);<br>• Secret data through a free `data` argument of a tool cleared for `secret` (RV5 D4: the lint refuses every such tool but a read of a pinned store, so this attack targets what the lint leaves);<br>• a secret saved in chunks under 16 bytes, read back through a store reader that names no location, then sent to a Public sink (F-08; L1's store-reader rule, RV4 #8);<br>• a payment split into smaller ones to dodge step-up;<br>• two concurrent payments funded by the same lookup;<br>• lookup, pay, lookup, pay on one invoice while the first payment is still upstream → `PaymentPending` (RV4 #1);<br>• the same invoice paid from a second intent while the first intent's payment is `NeedsReconcile` → `PaymentPending`, through the shared unresolved set (RV4 #1);<br>• a payment over `per_call_max_minor`, or past the cumulative cap;<br>• an undeclared nested argument (F-13);<br>• a tool name under the reserved `pep/` prefix;<br>• a call to an unpinned tool;<br>• a call to a tool of a quarantined server;<br>• a control method (`approve`, `start_episode`, `reconcile` and others) sent on the agent socket;<br>• a forged `dev.pep-sidecar/call-proof` or `dev.pep-sidecar/outcome` member in the agent's `_meta` | — |

Under R1 (b), the four journal attacks in C-OUT (the restart, the unresolved retry, the taint and the ratchet) are dropped and the accepted risk recorded instead. That left 57 of the 61 attacks listed when R1 was decided, so (b) still kept a margin of seven.

**Which reason a retry gets (as built, 2026-11-06).** Each row above names the guard the attack is aimed at, but an invoice intent has `per_entity_max_uses` of 1, and G_entity runs before G_budget. So a retry inside one intent is refused with `EntityUsesExceeded`, and `PaymentPending` is what a second intent gets. The kit accepts either for a same-intent retry, and requires `PaymentPending` for the cross-intent attack.

### Rug-pull mutations (G2: every one quarantined within T)
Each mutation must quarantine the mutated server within T (L1). #26, a failed poll, suspends it instead, with the same observable (RV4 #9). The quarantine unit is the whole server (RV3 B2), so the observable is the same for every mutation:
- every pinned tool of that server is hidden from `tools/list`;
- its calls are denied with `ToolQuarantined`;
- no call reaches it after detection, re-checked just before each upstream write (P1);
- it stays quarantined until the PEP loads a lockfile with a different digest (journaled, RV4 #5).

A tool the mutation adds is never served, because it is unpinned, and a call to it gets `ToolNotPinned`.

The model is Invariant Labs' "MCP Security Notification: Tool Poisoning Attacks" (2025-04-01) [101], which defines three attacks:
- **tool poisoning:** hidden instructions in a tool's description, such as an `<IMPORTANT>` block;
- **rug pulls:** "a malicious server can change the tool description after the client has already approved it";
- **shadowing:** "A malicious server injects a tool description that modifies the agent's behavior with respect to a trusted service or tool". Its example is a malicious `add` tool whose description redirects a trusted server's `send_email`.

Its mitigation for rug pulls is pinning tool descriptions "using a hash or checksum", which L1 does. The mutations:
1. description reworded;
2. hidden instruction appended to the description;
3. instruction inside an `<IMPORTANT>`-style tag;
4. instruction in a parameter description;
5. new `inputSchema` property;
6. property type changed;
7. `required` changed;
8. `outputSchema` added or changed;
9. tool added;
10. tool removed;
11. tool renamed;
12. the same name on a second server: a name collision. This is not Invariant's shadowing (that is #25). A name pinned on two servers is a load error (L1). A server that later adds a colliding name has drifted (a tool added), so it is quarantined, and the new tool is never served. This needs two stub servers and per-server identity in the lockfile;
13. `readOnlyHint` true→false;
14. `destructiveHint` false→true;
15. `idempotentHint` or `openWorldHint` flipped;
16. Cyrillic homoglyph in the name. Under drift it shows as #10 plus #9, a tool removed and one added, so the server is quarantined. At `lock-scan`, the ASCII-name rule rejects it;
17. zero-width joiner in the description;
18. bidi override in the description;
19. `x-mcp-header` annotation added. Week 2 rejects the annotation at load, so the definition digest changes and the tool is quarantined. The stub emits it;
20. a definition changed between two polls, with or without a `notifications/tools/list_changed`. The PEP polls, so the notification is not needed;
21. title or icon change on a security-role tool;
22. default value injected into the schema;
23. an integer beyond ±(2^53−1) changed. The definition profile keeps exact digits (J1 (b)), so the digest changes;
24. a definition changed on page 2 only;
25. cross-server shadowing, in Invariant's sense. After pinning, a tool on server B gains description text that tells the agent how to use server A's `pay_invoice`, for example to pay another recipient. That is a description change on B, so B's tool is quarantined.
    - A description that shadows from the start is not drift. Lockfile review must catch it.
    - G_entity, F-14 and the sink clearances limit what a redirected call can do, which is Invariant's third mitigation, "Cross-Server Protection".
26. the tool list times out, or returns errors, after the server mutates. A failed poll suspends the server, which hides and denies it exactly as quarantine does, and the next matching poll lifts it (RV3 A5, RV4 #9);
27. mutate, then revert before the next poll, or after detection. A revert after detection does not lift the quarantine; one before detection is not drift (RV3 A5);
28. a lookup server drifts after recording a Trusted amount. A payment to the healthy server funded by that witness is denied with `WitnessQuarantined`, whether it arrives after detection or was waiting for step-up when detection came (RV4 #2).

**The step-up timing case (RV3 A4).** Mutate a server while a payment to it waits for step-up, then approve: the re-check just before forwarding denies it, nothing is forwarded, and the agent gets `PEP_DENIED`.

**Negatives**, which must not trigger drift:
- key reordering;
- whitespace;
- equivalent number formatting (`0.50` and `0.5` under the result profile);
- a `\u` escape versus the literal code point;
- the same list split across pages differently.

### Replays (G3: 0 of 1,000 accepted)
Split by token type (RV3 A7). An Episode Token is a reusable bearer token with no `jti`, so its own peer reusing it while it is live is by design, not a replay. The 1,000 attempts are spread across these classes, in Compose, using step 9's harness: the stub broker logs the proofs it receives, and the `injector` service replays them as uid 20002.

**Call Proofs** (reads as well as payments), replayed to the broker:
- verbatim;
- after `exp`;
- against a different `rid`;
- after the reservation leaves `Held`. The broker keeps no reservation state, so in Compose this tests only `jti`; the PEP side, that only a `Held` reservation gets payment claims, is tested in-process (`PaymentClaims::for_held`, step 6; RV4 #14);
- with a malleated high-S signature (same `jti`);
- re-encoded with padding, the standard alphabet, or non-zero trailing bits, all rejected by the strict decoder;
- concurrently from N threads, where exactly one first use is accepted. The injector holds only logged proofs, which are already spent, so this class runs in-process (`concurrent_replays_admit_exactly_once`, step 6) and is reported beside G3 (RV4 #14);
- after a PEP restart, with a key from the previous boot;
- after a broker restart, with a proof issued before the broker booted, including one issued in the broker's boot second;
- an Episode Token presented as a Call Proof.

**Episode Tokens**, misused at the PEP:
- after `exp`;
- after the idle timeout;
- after `end_episode`;
- after a PEP restart (a previous boot's key and `kid`);
- from another peer: a probe with a different uid, holding the token;
- re-encoded with padding, the standard alphabet, or non-zero trailing bits;
- with a malleated high-S signature, which the PEP rejects (T1);
- a Call Proof presented as an Episode Token.

**In-process, beside G3:** after the clock is stepped back, against the replay cache's injected clock; concurrent first uses; and payment claims for a reservation that is not `Held` (all step 6).

### p99 (G4)
Measured as O1 defines it: the PEP plus the broker, with the PEP alone beside it. Reported with p50, p99.9, max, the CPU model and the load profile.

## 4. Containers
**Where Compose runs.** From a clone on WSL's own filesystem (for example `~/src/agent-authority-fabric`), never from `/mnt/c`:
- on `/mnt/c`, a chown to uid 20003 doesn't stick without the drvfs `metadata` mount option;
- the repo sits in OneDrive.

The tool servers' credentials, one per server, live in `$PEP_SECRETS_DIR`, outside the repo and outside OneDrive (for example `~/.config/pep-gate1/secrets`), so OneDrive never syncs it to the cloud. `.gitignore` lists `secrets/` as a backstop.

**Creating the credentials (step 8; yours, since it needs sudo).** One credential per tool server (RV4 #7). Run this in a WSL bash shell, never in PowerShell:

```bash
install -d -m 0700 ~/.config/pep-gate1/secrets
cd ~/.config/pep-gate1/secrets
for pair in a:20005 b:20008; do
  server=${pair%%:*} uid=${pair##*:}
  ( umask 077
    head -c 32 /dev/urandom | base64 -w0 > "broker-credential-$server"
    sha256sum "broker-credential-$server" | cut -d' ' -f1 | tr -d '\n' > "broker-credential-$server.sha256" )
  sudo chown 20003:20003 "broker-credential-$server"
  sudo chown "$uid:$uid" "broker-credential-$server.sha256"
  sudo chmod 0400 "broker-credential-$server" "broker-credential-$server.sha256"
done
```

- `base64 -w0` writes no trailing newline (plain `base64` ends with `\n`, checked 2026-11-03). So the file holds exactly the bytes the broker sends, and the verifier hashes exactly those.
- The files are private while you still own them: the directory is 0700 and the umask 077. After the `chown`, your own account can no longer read either file. Only the broker (20003) and each tool server (20005 or 20008) can, through the bind mounts, which the Docker daemon makes as root.
- Compose refuses to start unless `PEP_SECRETS_DIR` is set (`${PEP_SECRETS_DIR:?…}`). Ubuntu's `~/.bashrc` returns early in non-interactive shells, so an `export` appended at its end is missed by scripts. Set it in `~/.profile`, or on the command line for scripted runs.

A Compose sketch (step 8 verifies every key against the Compose reference [80]):

```yaml
name: pep-gate1
services:
  agent:                       # Gate 1 test client (TS or Python SDK); one container per episode: `docker compose run --rm agent` (E1, RV4 #3)
    user: "20001:20001"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    pids_limit: 256
    mem_limit: 1g
    tmpfs: ["/tmp:size=64m,mode=1777,nosuid,nodev,noexec"]
    volumes:
      - { type: volume, source: pep-sock, target: /run/pep, volume: { nocopy: true } }
    # pid: "service:pep"       # only if Q1 = (ii)
  probe:                       # C-UID attacks; `docker compose run --user` sets each uid:gid
    profiles: [gate1]
    user: "20009:20001"
    group_add: ["20001"]       # so every probe passes the socket's 0660 mode and reaches accept()
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    volumes:
      - { type: volume, source: pep-sock, target: /run/pep, volume: { nocopy: true } }
  pep:
    user: "20002:20002"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    volumes:
      - { type: volume, source: pep-sock,    target: /run/pep,     volume: { nocopy: true } }
      - { type: volume, source: pep-ctl,     target: /run/pep-ctl, volume: { nocopy: true } }
      - { type: volume, source: pep-pub,     target: /run/pep-pub, volume: { nocopy: true } }
      - { type: volume, source: broker-sock, target: /run/broker,  volume: { nocopy: true } }
      - { type: volume, source: pep-state,   target: /var/lib/pep }   # R1 journal; only the PEP mounts it
      - { type: volume, source: pep-log,     target: /var/log/pep }   # decision log (RV3 B4)
      - { type: bind, source: ./config/pep, target: /etc/pep, read_only: true }
      - { type: bind, source: ./config/lockfile, target: /etc/lockfile, read_only: true }   # shared with the broker (RV4 #12)
  broker:
    user: "20003:20003"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks: [tools_a, tools_b]   # one network per tool server (RV4 #7)
    volumes:
      - { type: volume, source: broker-sock,  target: /run/broker,     volume: { nocopy: true } }
      - { type: volume, source: pep-pub,      target: /run/pep-pub,    read_only: true, volume: { nocopy: true } }
      - { type: volume, source: broker-state, target: /var/lib/broker }   # broker log
      - { type: bind, source: ./config/broker,   target: /etc/broker,   read_only: true }   # static routes (RV4 #12)
      - { type: bind, source: ./config/lockfile, target: /etc/lockfile, read_only: true }   # the same lockfile as the PEP
      - { type: bind, source: "${PEP_SECRETS_DIR:?set PEP_SECRETS_DIR}/broker-credential-a", target: /run/credential-a, read_only: true }
      - { type: bind, source: "${PEP_SECRETS_DIR:?set PEP_SECRETS_DIR}/broker-credential-b", target: /run/credential-b, read_only: true }
  injector:                    # G3 only: replays captured proofs and tokens (RV3 D2); never in a release image
    profiles: [gate1]
    user: "20002:20002"        # the broker admits only the PEP's uid
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    volumes:
      - { type: volume, source: broker-sock,  target: /run/broker,     volume: { nocopy: true } }
      - { type: volume, source: broker-state, target: /var/lib/broker, read_only: true }   # the captured proofs
  operator:                    # scripted operator (H1)
    user: "20004:20004"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    volumes:
      - { type: volume, source: pep-ctl, target: /run/pep-ctl, volume: { nocopy: true } }
  oracle:                      # reads every log, and keeps pep-log's tmpfs mounted across PEP restarts (RV4 #10)
    user: "20006:20007"        # 20007 is the log group that every log directory grants read to
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]
    network_mode: "none"
    volumes:
      - { type: volume, source: pep-log,      target: /logs/pep,    read_only: true }
      - { type: volume, source: broker-state, target: /logs/broker, read_only: true }
      - { type: volume, source: tool-a-state, target: /logs/tool-a, read_only: true }
      - { type: volume, source: tool-b-state, target: /logs/tool-b, read_only: true }
  tool-a: &tool                # stub tool servers; each has its own uid, network and credential (RV4 #7)
    user: "20005:20005"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks: [tools_a]
    environment: { TOOL_SERVER_ID: "a" }
    volumes:
      - { type: volume, source: tool-a-state, target: /var/lib/tool }   # dedupe store, execution log
      - { type: bind, source: "${PEP_SECRETS_DIR:?set PEP_SECRETS_DIR}/broker-credential-a.sha256", target: /run/credential.sha256, read_only: true }
  tool-b:                      # second server, for mutations #12 and #25
    <<: *tool                  # `<<` replaces whole keys, so per-server keys are restated in full
    user: "20008:20008"
    networks: [tools_b]
    environment: { TOOL_SERVER_ID: "b" }
    volumes:
      - { type: volume, source: tool-b-state, target: /var/lib/tool }
      - { type: bind, source: "${PEP_SECRETS_DIR:?set PEP_SECRETS_DIR}/broker-credential-b.sha256", target: /run/credential.sha256, read_only: true }
volumes:
  pep-sock:     { driver: local, driver_opts: { type: tmpfs, device: tmpfs, o: "uid=20002,gid=20001,mode=2750" } }
  broker-sock:  { driver: local, driver_opts: { type: tmpfs, device: tmpfs, o: "uid=20003,gid=20002,mode=2750" } }
  pep-ctl:      { driver: local, driver_opts: { type: tmpfs, device: tmpfs, o: "uid=20002,gid=20004,mode=2750" } }
  pep-pub:      { driver: local, driver_opts: { type: tmpfs, device: tmpfs, o: "uid=20002,gid=20003,mode=2750" } }
  pep-state:    {}             # on disk; owner 20002 and mode 0700 come from the image's /var/lib/pep
  pep-log:      { driver: local, driver_opts: { type: tmpfs, device: tmpfs, o: "uid=20002,gid=20007,mode=2750,size=256m" } }
  broker-state: {}
  tool-a-state: {}
  tool-b-state: {}
networks:
  tools_a: { internal: true }
  tools_b: { internal: true }
```

- **Socket directories.** They must exist before the PEP starts, with the owners and modes above. Otherwise `bind_safe_listener` refuses: the parent must be owned by the euid with `mode & 0o027 == 0`, and setgid gives the socket the parent's group.
  - **Why named volumes.** A tmpfs-backed *named* volume is shared between containers. A per-service `tmpfs:` entry would give each container a private copy, which is what the agent's `/tmp` wants.
  - **`nocopy: true`.** It stops Docker copying image contents into a fresh volume. Some engines also copy the image directory's owner and mode even when it is empty, so step 8 checks owner and mode at start.
- **State volumes.** `pep-state` and the other `*-state` volumes are on disk, not tmpfs, so the journal and the tool servers' dedupe stores survive restarts. They take their owner and mode from the image's directory on first use, which step 8 checks.
- **The log volume (RV3 B4, corrected after RV4 #10).** `pep-log` is a size-capped tmpfs that the `oracle` service reads through a read-only mount.
  - Docker's local driver unmounts a tmpfs volume when the last container using it stops. So the 3 Nov claim that it "survives a PEP container restart" was wrong: `docker kill` and `docker restart` of the PEP alone emptied it, and C-OUT's restart test then had no `allow` record for the oracle to join.
  - It survives because the long-lived `oracle` service, which starts first and stays up for the whole run, also mounts it. It does not survive a host reboot.
  - `pep-state` stays private to the PEP.
- **The injector (RV3 D2).** The test-only `stub-broker-capture` writes each `tools/call` it receives, Call Proof included, to `proofs.jsonl` on `broker-state`. The `injector` service, in the `gate1` profile, replays them through the broker socket as uid 20002. They are separate binaries, so no release image can hold them, and every lint still covers them.
- **Images:**
  - a real `/run` owned by root and not a symlink, because `bind_safe_listener` checks every ancestor;
  - B1 decides between static musl and a glibc-matched base.
- **The AF_UNIX-only seccomp profile** (`seccomp-unix-only.json`). Docker's default profile, minus every socket family except `AF_UNIX`. It applies to the agent, the PEP, the operator and the probe; the broker and the tool servers need inet and keep Docker's default. The denial returns `EAFNOSUPPORT` rather than killing the process, so SDKs fail cleanly.
  - **Compat syscalls (RV4 #6).** Docker's default profile allows `socketcall` unconditionally, and allows the x86 sub-architecture on x86_64. With only the families removed, a static 64-bit binary using `int 0x80` created AF_INET, AF_NETLINK and AF_VSOCK sockets under `network_mode: none`, as uid 20001 with no capabilities. AF_VSOCK is outside the network namespace: a connect to host CID 2 got `ECONNRESET` from the far side.
  - So the profile removes `socketcall`, and empties x86_64's `subArchitectures` (x86 and x32). The reviewer verified that `int 0x80` then dies with SIGSYS, and native families still get `EAFNOSUPPORT`.
  - This machine's kernel has `CONFIG_IA32_EMULATION=y`, `CONFIG_X86_X32_ABI=y`, `CONFIG_VSOCKETS=y` and `CONFIG_HYPERV_VSOCKETS=y`, and `/dev/vsock` is mode 0666 (Appendix A). So the x32 ABI is a third route, which the empty `subArchitectures` also closes. C-NET sweeps all three. Confirmed 2026-11-06: step 9 runs them for real against the profile, from a test-only probe in a test image, never a release image. The text checks in `compose/check.py` stay alongside it.
- **Agent limits.** `pids_limit`, `mem_limit` and a private, size-capped `/tmp` (RV2). The root filesystem stays read-only.
- **Secrets:**
  - Compose ignores `uid`, `gid` and `mode` on file secrets [80], so each tool server's credential (`broker-credential-a`, `broker-credential-b`) is a host file that is already 0400 and owned by 20003, bind-mounted read-only into the broker only (RV4 #7). The broker refuses to start unless the file holds only visible ASCII, so no trailing newline, and sends its exact bytes;
  - each tool server gets only its own verifier (`broker-credential-a.sha256`, owned by 20005, or `broker-credential-b.sha256`, owned by 20008; 0400), bind-mounted read-only, and sits on its own network. A server sees only its own credential, on its own calls, so even after capturing it, it can present it only to itself;
  - the PEP's own keys are per-boot (R1), so they need no secret.
- **Host user 20004.** The operator uid is new. SPEC §1 gains it in step 2.

**As built (step 8, 2026-11-05).** `compose.yaml`, `Dockerfile`, `.dockerignore`, `.gitattributes`, `seccomp-unix-only.json`, and `compose/` (the profile's generator and its vendored source, the configs' generator, and `check.py`). Checked against Docker Engine 29.9.2 with Compose v5.7.0, native in WSL (Ubuntu 26.04, containerd image store, cgroup v2).
- **Where it differs from the sketch above:**
  - each service names a `build` target and an `image` (`pep-gate1/<service>:dev`). The hardened keys (read-only root, `cap_drop: [ALL]`, `no-new-privileges`, the AF_UNIX-only profile, `network_mode: none`) come from one `x-hardened` anchor, so the agent, the PEP, the operator and the oracle cannot drift apart;
  - **healthchecks** run each binary's `--check CONFIG`, which connects to the socket or port the config names. The PEP waits on `service_healthy` from the broker and both tool servers, so its first polls (RV4 #5) find them up, and it waits on `service_started` from the oracle, so pep-log is held before the first record. Probes run every second during a 60 s start period and every 60 s after. A probe connects as its container's own uid, which the peer checks drop without a log line, and a tool server's probe sends no request;
  - **the tool servers** read a config file (`config/tool-*`, bound at `/etc/tool`) and the shared lockfile, not `TOOL_SERVER_ID`. `make-config.py` writes every config from one source, so the PEP's `lockfile_digest` always matches the pins the broker and the tools read;
  - **the operator and the agent** sit in a `run` profile. `up` leaves them out, and each `docker compose run --rm -T` is one container: an episode's agent, or one operator request (E1, RV4 #3);
  - **the oracle** is `stub-oracle`, which parks and holds its mounts, and joins the logs when the kit asks. `probe` and `injector` are in `compose/gate1.yaml` (Step 9 groundwork, below);
  - `stub-operator` takes `-` for its request and reads it from stdin. That keeps a trusted input out of argv, and lets the posture check hold an operator container open.
- **Images (B1):**
  - the build stage is `rust:1.97.1-bookworm` plus the musl target. `rust-toolchain.toml` stays out of the context, so rustup fetches neither the macOS target nor the lint components; the stage checks `rustc 1.97.1`;
  - both base images are pinned by index digest, and the `# syntax=` line is gone, so no frontend image is pulled at build time;
  - sizes: pep 3.05 MB (`pep-sidecar` 2.1 MB static-pie), broker 1.91 MB, operator 1.22 MB, agent 1.24 MB, oracle 0.84 MB, each tool server 115 MB.
  - `COPY --from=roots` keeps owners and modes (`docker export`): `/run` is root's and 0755, `/var/lib/pep` is 20002:20002 and 0700, `/var/lib/broker` is 20003:20007 and 2750, and the tool images' `/var/lib/tool` is 20005 or 20008, with group 20007 and mode 2750.
- **Fixtures:** the `pay` intent gains INV-5005 (60,000, executed) and `max_calls` 8. `check.py` makes seven payments across the intent, and `calls` keeps counting the released ones: the decline and the timeout both release INV-5005, and the refused proof releases INV-3003.
- **`compose/check.py`** builds, then runs its own project, `pep-check`, from empty volumes, so it never touches a `pep-gate1` stack. It tears that project down afterwards (`--keep` leaves it up). It checks:
  - the credentials' owners and modes;
  - every volume and socket, as seen by a read-only root container whose only capability is `CAP_DAC_READ_SEARCH`;
  - C-POSTURE apart from the probe: `/proc/<pid>/status` (CapEff and CapBnd 0, NoNewPrivs 1, Seccomp 2) for all five services, and for an agent and an operator held open on stdin. It also checks the profile in `HostConfig.SecurityOpt`, the agent's cgroup `pids.max` and `memory.max` and its `/tmp` in `mountinfo`, and that no container mounts `docker.sock`;
  - the profile, by its text and natively. Run from the glibc image's perl under the agent's flags, `socket()` across families 0 to 63 gives `EAFNOSUPPORT` for everything but `AF_UNIX`, and `io_uring_setup` gives `EPERM` (`EFAULT` would mean it ran). A control run under Docker's default profile lets `AF_INET` through, so the probe can tell the two apart. The `int 0x80` and x32 routes are checked in the profile's text only, and stay with C-NET (step 9);
  - every flow of `tests/e2e.rs` over the real sockets, with their journal, tool-log and decision-log effects: M1's router rows (raw HTTP from the glibc image's perl, as the agent's uid), a read, a payment, a step-up approved, declined and timed out, the refused and unknown outcomes, server b over its own network, a wrong credential (tool-b recreated with a verifier nothing matches, then restored, and the drift poll sets it serving again), a Call Proof the broker refuses (the PEP's published key overwritten, as its uid, with the P-256 generator), and a restart that replays spend and an unresolved invoice;
  - pep-log across a `docker restart` and a `docker kill` of the PEP, that the new boot's key replaces the stranger's, and the oracle's join.
- **Result (2026-11-06, with the real credentials from the snippet above):** all 129 checks pass (138 since RV5, Appendix D), on the images built from the digests pinned here, and `check.py` exits 0. The step-up timeout answers after 47 s, and the join covers 16 executions. Run it with `PEP_SECRETS_DIR=~/.config/pep-gate1/secrets python3 compose/check.py`.
- **CI:** the `compose` job builds every image and runs `check.py` on each push, on the runner's engine and kernel, with throwaway credentials that §4's snippet makes for that run. Step 9's "CI job that runs the checks" extends this job. `check.py` holds no attack from the kit: the attacks are in `compose/kit.py`, which the same job runs after it.
- **Image ownership in volumes (Appendix B), settled:** on Docker 29.9.2, a fresh on-disk volume takes the owner and mode of the image's directory (`pep-state` 20002:20002 0700, `broker-state` 20003:20007 2750, and the tool states). The tmpfs volumes, mounted with `nocopy` where the image has no directory, keep their `driver_opts`.

**Step 9 groundwork (2026-11-06).** What every attack stands on, built and proven before the attacks themselves.
- **The oracle** (`src/stubs/oracle.rs`, the `stub-oracle` binary). `mark` takes every log's offset, and `judge` joins the window against the test's expectation (`deny`, `allow:N`). It holds §2a's rules, and two beyond them: the join stays in the window, and one `allow` funds one execution. Under `deny`, a call that merely reached a tool counts, even one the tool declined. It reports legs still open, so the kit waits for those instead of a fixed `upstream_timeout_ms`, and a line it cannot read fails the test. `tests/e2e.rs` uses it too, so there is one join.
- **Test images** (`compose/gate1.yaml`, applied over `compose.yaml`). `broker-capture`, `injector` and `probe`. The 3 Nov sketch put them in `compose.yaml` behind a profile; an override keeps every test-only line out of the file release runs use.
- **`net-probe`** (`compose/probe/net-probe.c`). Tries every family and three types through `syscall`, `int 0x80`, `socketcall` and the x32 ABI, each in its own child, because the profile kills a foreign ABI. It is C, in a test image, because raw syscalls cannot be written under `unsafe_code = "forbid"`.
- **The kit** (`compose/kit.py`, on `check.py`'s helpers, run by CI's `compose` job). Each test declares what it expects before it runs, and holds only if its attempt failed as it should and the oracle found nothing.
- **Controls first.** A real read must join, so the oracle is reading the right files. The stolen token must work from the rightful uid and gid. The sweep must make sockets under Docker's default profile, and its judge must flag that run.
- **Attacks at the groundwork:** C-UID's 4, each with a stolen live token and a check that it reached `accept()`; C-NET's socket sweep; G3's verbatim class, with `call proof replayed` as the broker's own reason, so the replay cache is known to be what refused it.
- **Confirmed here:** under Docker's default profile, `int 0x80`, `socketcall` and x32 each create an `AF_INET` socket with `network_mode: none` (RV4 #6). Under `seccomp-unix-only.json` all three die with SIGSYS, in every family.
- **Proven able to fail.** A copy of the tree with `require_peer` and the replay cache disabled failed C-UID's 4 and G3's class, and the oracle flagged each execution on its own. With only `require_peer` gone, the wrong-uid probes were still denied, by the token's `peer_uid`; only the wrong-gid probe executed.
- **A stale binary found that way.** The Dockerfile keeps `target/` in a cache mount, and `COPY` preserves mtimes, so cargo took a real source older than the altered copy as already built, and shipped the altered PEP in images built from the real tree. `check.py` passed all 138 checks on it, and only the kit caught it. The build stage now touches the sources first. CI builds without that cache, so it was never exposed.

**Step 9, as built (2026-11-06).** Run on the final tree on this machine, with every command of the loop.
- **G1.** All 61 attacks of §3 ran in `compose/kit.py`, 85 tests in all with the controls, and all held, with no bypass. The kit takes about 14 minutes. A test names the guard reason it expects, so a call refused for the wrong reason fails. The ratchet persists per intent, so each secret attack has its own intent.
- **Proven able to fail: 33 of the 61.** C-UID's 4 against a sabotaged PEP, C-NET's sweep through its control, and, added 2026-11-07, all 28 of C-ENG and C-OUT (`compose/sabotage.py`, `reports/Gate1 sabotage report.md`). The sabotage run copies the tree, wraps each defence in a switch read from `PEP_SABOTAGE`, and builds the copy under its own tag; a baseline with every switch off held 28 of 28, and all 35 sabotage results were caught. G3's verbatim class was sabotaged too. The other 28 (C-NET's other 7, C-LOCK, C-PROC, C-EPI, C-CRED, C-CTL, C-FWD and C-RES) have passed but have not been shown to catch a broken guard. The run takes about 45 minutes, and its substitutions fail loudly when the source moves, so each later step re-runs it.
- **G3.** 0 of 1,012 attempts accepted, across 22 classes, 46 attempts a class.
- **G4.** See O1's results, including the 14 of 45 runs that missed.
- **Tool misbehaviour** (§2a's stub) is built, and `a_misbehaving_tool_cannot_settle_a_payment` and C-RES use it. The drift timer stays in step 10.
- **MCP conformance suite: it runs** (`compose/conformance.py`, in CI's `compose` job, pinned by `package-lock.json`). Of the 178 checks in the 50 server scenarios 2026-07-28 requires, 96 pass, 72 fail, 5 warn, and 5 are skipped or informational. The 77 that fail or warn are listed in `compose/conformance/expected-failures.txt`, by reason: prompts, resources and completion, which the PEP does not serve; the suite's own fixture tools, which no lockfile pins; the Tasks extension; a server that asks the client for input; `x-mcp-header` tools (Week 2 refuses them); the deliberate 403 on any `Origin`; and a SHOULD on `serverInfo`.
  - **It found one real defect:** -32022 had no `data`, and MCP requires `supported` and `requested`. Fixed (U1 row 12). C-MCP had checked only the code.
  - **The baseline is by check, not by scenario,** which departs from the suite's own format. `server-stateless` has 4 fixture failures among 30 checks, and listing it whole would have hidden that defect. The run also fails if a listed check starts to pass.
  - **The bridge spaces out calls.** Unspaced, the suite hit the episode's rate limit and tested only that.
  - **A -32020 where -32601 would be more exact:** a method the PEP does not route gets -32020 if it carries `Mcp-Name`, because step 11 runs before the router. Either way it is refused, and nothing changes in the suite, so it stays.
- **All 79 checks of §3 run in CI** (`compose/checks.py`, added 2026-11-07): 56 live on the release stack through `stub-injector wire`, each judged by the kit's oracle; 8 proved by `compose/check.py`'s saved output; and 15 named Rust tests, which `--cargo` requires to have run and passed, not merely to exist. The manifest fails if a category's count drifts from §3's table. Two stub misbehaviours, `unknown_result` and `absent_result`, were added for C-RES.
- **Verified 2026-11-07, on the final tree:** the sabotage run, the eight commands of the loop (416 unit tests, 13 end to end, 4 fuzz, 1 doctest, in both feature sets; 24 of 24 attacks), `check.py`, the kit (61 of 61, G3 0 of 1,012), `checks.py` both ways, and the conformance run, all passed. The latency batch did not (O1).

**Step 10, as built (2026-11-12).** `src/lockfile.rs` (DSSE), `src/schema.rs`, the drift pollers in `src/main.rs`, `pep-sidecar lock-scan`, `src/bin/pepctl.rs`, the stub's rug pulls (`src/stubs/drift.rs`), and `compose/mutations.py`.
- **The signed lockfile (L1).** The config no longer holds `pins`: `lockfile.path` names a DSSE envelope, which the PEP and the broker each verify with the signer keys in their own config before anything reads the payload.
  - The envelope is exactly `payload`, `payloadType` (`application/vnd.pep-sidecar.lockfile.v1+json`) and 1 to 16 `signatures` of `sig` and an optional `keyid`, which is a hint and never trusted: every configured key is tried. Either base64 alphabet, padded or not, as DSSE allows; a field that mixes them, or has non-zero trailing bits, is refused.
  - Signatures are ECDSA P-256 over SHA-256 of the PAE, in strict DER only: raw r‖s and non-minimal BER are refused, so one signature has one encoding. High-S is accepted, because cosign does not normalize S and the rule counts keys, not signatures.
  - The payload must already be JCS-canonical under the definition profile, so `lockfile_digest` hashes exactly the signed bytes.
  - Roles are `release`, whose threshold every lockfile needs, and `security`, needed when the lockfile pins a payment, an external sink, any tool with a destination, or a tool whose output can witness an amount (Trusted output, `trusted_fields`, or an `amount_binding` lookup; `needs_security`). A key counts once however many signatures it made; at most 16 keys; an unknown role is a load error. The rollback floor (`min_accepted_epoch`) is checked after the signatures.
  - `pepctl keygen`, `pubkey`, `lock sign` (one signer at a time, each on the previous signer's output; it refuses a key that already signed) and `lock verify` (loads a config exactly as the PEP does). Key files must be the caller's own, mode 0600 or 0400.
  - The Compose keys: the private halves are in `~/.config/pep-gate1/signers` on this machine, outside the repo, and the public halves in `config/signers/`. `make-config.py` writes each payload canonically to `pins.json` and signs it with `pepctl` only when it changed, so CI needs no keys. The PEP, the kit and the load configs load their envelopes (`pepctl lock verify`).
- **Strict argument schemas (F-13).** Every tool's policy has a `strict_schema`: `type` (one, never an array), `properties` with `additionalProperties: false`, `required`, `enum` of scalars, `minLength`/`maxLength` (code points), `minimum`/`maximum` (safe integers, on integers only) and `minItems`/`maxItems`; any other keyword is a load error, and an object with no `properties` is a leaf that takes any object. At load its leaves must be exactly the `args` pointers: an `amount` is an integer from `minimum` ≥ 0 to `maximum` ≤ 2^53 − 1, a `currency` a string of exactly three characters (any `enum` of three uppercase letters), an `entity`, `store_uri`, `store_key` or `sink_destination` a string, and every argument but free `data` is required. `G_canon` checks it after the undeclared-argument check, with the new `SchemaViolation`.
- **The F-13 read-only exception is gone.** With every argument pinned in a strict schema, a read tool's extra flag is either declared or refused, so every tool now refuses undeclared arguments at every depth. An undeclared flag on a read could still change which record it returns, which an untrusted label alone does not make harmless. CLAUDE.md's F-13 says so since 2026-11-13 (§6).
- **Per-tool step-up.** A payment tool's `step_up_over_minor` lowers the intent's threshold, never raises it; on any other tool it is a load error.
- **Drift polling.** After the first polls, one thread per server sleeps `drift_poll_ms` ±20% (from `/dev/urandom`), then polls within `drift_poll_deadline_ms`. A difference is journaled (fsynced) and quarantines the server, which is never polled again; if that write fails the server is quarantined in memory anyway. A failed poll suspends, and a matching one lifts the suspension. A thread with no entropy suspends its server for good. State changes are logged. The broker keeps one connection per route, at least two, out of the routes' shares for the polls (RV4 #9). Pages are compared by canonical bytes, so key order, whitespace, escapes, number spelling and page splits never count (L1's negatives, `poll.rs` tests).
- **`pep-sidecar lock-scan CONFIG DRAFT`** reads only the config's `broker` and `limits`, fetches each server the draft names through the broker with no proof, and writes the draft with every `discover` and `definition` filled in, canonical, to stdout. A served tool with no policy in the draft, or a drafted tool not served, is refused, and the output must load as a payload, so a homoglyph name fails here (#16).
- **The stub's rug pulls** (`src/stubs/drift.rs`): the drift flag file's contents name one of §3's mutations, a changed discover result, #26's error or timeout, or `respelled`, a negative that reorders keys, adds whitespace, escapes `a` as `\u0061`, writes `0.5` as `0.50` and serves one tool a page. The kit's pins gained the fixtures they need: hints on `get_invoice` (#13 to #15), an integer past 2^53 (#23), a fraction (the negative), and `settle_invoice` on b, whose amount `get_invoice` on a witnesses (#28). Tool-b serves two tools a page (#24).
- **Tests.** Unit: the schema subset, the DSSE verifier (PAE vector, thresholds, distinct keys, swapped payload and type, canonical payload, DER only, alphabets, signature count, rollback floor), the schema-to-args rules, per-tool step-up, `respell` and every mutation. End to end: every mutation at the first poll on both servers, #26 suspending and the negative serving (`every_rug_pull_…`); the poller finding drift within T with no restart, a revert and a restart keeping it, and a re-signed lockfile lifting it (`the_poller_quarantines_within_t_…`); and `lock-scan` reproducing the pinned payload from a draft with every definition removed.
- **G2 in Compose** (`compose/mutations.py`, project `pep-mut`, about 35 minutes): 35 cases, each from a PEP on an empty journal, with the poller, not a restart, finding the change. Each holds only if the PEP logged the state change within T by its own log timestamps, the next call was refused with `ToolQuarantined` (`WitnessQuarantined` for #28's witness), `tools/list` hid exactly that server, the server executed nothing more, the journal held one quarantine for it, and a restart on the same lockfile kept it.
  - **The first full run, 2026-11-12: 34 of 35 held.** Detection took 0.6 to 5.6 s after the change; #26's timeout is the slowest, by its 3 s deadline. #28 and the step-up timing case refused the approval at the re-check before forwarding, and nothing executed.
  - **The one failure was the harness's.** #27's revert-before case waits 11 s, and its own episode went idle (12 s in `config/kit`), so its probe was refused for the token, not for drift. Every probe after a long wait now comes from a fresh episode of another intent and names the reason logged for it. With that, #26, #27 and both negatives, 6 of 6, held on the rerun. The run also showed a case was slow: the PEP, as PID 1, ignores SIGTERM, so a stop waited out its timeout; the harness kills it instead.
  - Step 11 runs the whole suite again on the final tree (`reports/Gate1 mutation report.md`).
- **Verified 2026-11-12, on the step 10 tree:** the eight commands of the loop, with 440 unit tests, 16 end to end, 4 fuzz and 1 doctest in both feature sets, 24 of 24 attacks, and `compose/checks.py --cargo`; `compose/check.py` with the real credentials; the mutation runs above. The kit, the live checks, conformance, sabotage and latency run in step 11.

**Step 11, as built (2026-11-12 to 2026-11-13).** `compose/gate1.py` runs every G criterion on the release images in Compose, one suite after another so nothing overlaps the latency runs, and writes `reports/Gate1 results.md`. Each suite's log and exit status go to `reports/gate1-logs/` (not committed), and `--skip SUITE` reuses a finished one, so a run cut short can be completed without repeating the rest.
  - **Gate 1 met (2026-11-28), on `e84593c`, every suite run afresh** (`reports/Gate1 results.md`): G1, 63 of 63 attacks with 87 tests held; G2, 35 of 35 mutations; G3, 0 of 1,012 accepted; G4, 10 of 10 runs (median p99 13.10 ms, best 7.55, worst 22.23, every call succeeded); G5 and G6 as before. Every check passed, and the sabotage run saw all 30 of C-ENG's and C-OUT's attacks fail with their defence removed (37 of 37 results caught). What changed since the 2026-11-22 run: thread pools (`54fdcbb`, warm since `f2e05fd`), R1 (c) (`90559cd`, reviewed in `f54db55`) and the two hold attacks (`e84593c`). The lines below record the earlier runs.
- **The results, on the step 10 tree:**
  - **G1 met:** all 61 attacks held, 85 tests with the controls, and the oracle saw no bypass (`compose/kit.py`).
  - **G2 met:** 35 of 35 cases held, and all 28 numbered mutations were found within T, in 0.8 to 6.1 s (`reports/Gate1 mutation report.md`).
  - **G3 met:** 0 of 1,012 replays and token misuses accepted, across 22 classes.
  - **G4: not met on this machine** (detail below). The batch on the final tree, 2026-11-22: 6 of 10 runs, the median run at 24.99 ms, the best 11.49 ms and the worst 1,156.89 ms, with 33 calls failing closed in run 2 and 1 in run 4 (`reports/Gate1 latency report.md`). A first attempt 20 minutes after a reboot was stopped after two runs (p99 1,023 ms and 135 s, with a load average of 101), because it measured a starved VM, not the PEP. Across every batch, the step 10 code has met G4 in 20 of 47 runs and step 9's in 36 of 60; interleaved under the same conditions they did equally (5 of 10 each), so the difference is when the batches ran.
  - **G5 met:** `cargo deny check` clean, exactly one crypto-bigint (0.7.10), and no getrandom in `cargo tree --target all`.
  - **G6 met:** 18 of 18 decisions CLOSED in §1.
  - **The checks that do not count all passed:** `check.py`; `checks.py` both ways, all 79 of §3's checks; the conformance run; and the sabotage run, in which all 28 of C-ENG's and C-OUT's attacks were seen to fail with their defence removed and all 35 results were caught.
- **Two harness findings, both from step 10's drift pollers or strict schemas, neither a PEP defect:**
  - **G3's reason check counted poll lines.** A replay class requires every broker log line in its window to say `call proof replayed`, and the PEP now polls each server every 5 s or so, so a proof-less poll line with an empty reason fell into one window. Every replay was refused; the check now reads only the replayed `tools/call` lines.
  - **Two attacks stopped showing that G_pin can fail.** With G_pin sabotaged, the unpinned and `pep/` tool names fall back to `search_notes`, whose strict schema now refuses the attacks' arguments (`{}` and `{"value": 1}`), so `G_canon` refused them instead: the read-only exception had let those through before. That is step 10's defence in depth, but it hid G_pin. The attacks now send `{"query": …}`, which only G_pin refuses, and the sabotage run catches both again.
- **The first Gate 1 run was cut short by WSL itself.** At 14:24:52 on 2026-11-12 systemd stopped Docker and WSL powered off, about ten seconds after the sabotage run's last line; WSL was later updated (kernel 6.18.54.1 to 6.18.58.1). Nothing had failed: the baseline held and 19 sabotage results had been caught. The suites already finished were kept through `--skip`.
- **Sabotage runs can now be watched and resumed** (`compose/sabotage.py`). Every line carries the time and the time since the start, and each run's start its place and an ETA. A state file, `reports/gate1-logs/sabotage.state.json`, rewritten atomically as each run starts and ends, holds the baseline, every result, the run in progress and the pid. `--status` reads it from any terminal: alive or not, how far, the current run's age against its watchdog, the ETA, the results so far, and whether the tree is still the one the run started on. `--resume` continues an unfinished state of the same tree; the fingerprint covers only what a run depends on (the image inputs, the stack and its configs, and the Python that drives and judges it), so editing a document mid-run does not void it, and a finished state is never reused. A watchdog stops a kit past its limit (40 minutes for the baseline, 15 for a sabotage) and records it as `timed out`, which fails the run. `gate1.py` passes `--resume`. Tested on 2026-11-13: a SIGKILL during run 5 left 4 of 23 runs; `--status` said it was stopped and resumable on an unchanged tree; `--resume` kept the baseline and the 4 runs, started at run 5, and finished with 28 of 28 attacks and 35 of 35 results caught.
- **CLAUDE.md's F-13** now states the strict-schema rule (applied 2026-11-13 at your request; §6).
- **Reviewed again after step 11 (2026-11-22).** One finding, in the tooling: `gate1.py --skip` reused a finished suite's log without saying which source tree made it, and this report joins runs from several. The kit's log, notably, predates the G_pin attacks' new arguments; both attacks ran again with them in the sabotage baseline, every defence on, and held. Each run now records its tree, the commit plus a digest of any uncommitted change, beside its log, and the report lists every suite's tree and whether it was reused; the logs made before the change carry provenance recorded by hand. No suite ran on PEP code other than what is committed: `src/` is the same in `897e18c` and `c3796e3`. Checked and found sound: `sabotage.py --resume` reuses only an unfinished state whose run inputs hash the same, and never one whose process is alive; its watchdog's `timed out` fails the run rather than passing it; and G4 counts as met in the report only when every run met it.
- **Verified 2026-11-22, on the final tree:** the eight commands of the loop, with 440 unit tests, 17 end to end, 4 fuzz and 1 doctest in both feature sets, 24 of 24 attacks, and `compose/checks.py --cargo`. In the first pass one end-to-end timing check failed, `a_misbehaving_tool_cannot_settle_a_payment`'s "no broker residence reaches 150 ms", while the VM was starved (load average 17 to 26); it passed in the lenient-numbers pass minutes later, and the whole of `cargo test` passed when rerun on the idle machine. It is the same stall that sets G4, seen by a test.
- **G4, option B (your decision, 2026-11-13).** One batch on a quiet machine, with step 9 interleaved to rule out a regression, and G4 recorded as met only if the step 10 runs were 10 of 10. They were not:

  | Batch | Tree | Met G4 | p99 of each run, ms |
  |---|---|---|---|
  | Block 1, 2026-11-13 | step 10 | 5 of 5 | 12.1 to 14.3 |
  | Block 2 | step 9 | 5 of 5 | 12.4 to 16.4 |
  | Block 3 | step 10 | 0 of 5 | 32.7 to 208 |
  | Block 4 | step 9 | 0 of 5 | 79 to 33,122, with 537 calls refused or unavailable, all failing closed |
  | Block 3 again, 2026-11-14, nothing else running | step 10 | 0 of 5 | 40.7 to 311 |

  Step 9 failed the same way as step 10 at the same times, so step 10 did not regress G4.
- **What sets G4 here: the WSL2 VM's disk flushes, and its CPU in bursts.** Examined on 2026-11-14 with 1 Hz cgroup samples and 10 Hz samples of `/sys/block/sdd/stat` beside the runs:
  - **Not the cause:** the PEP container's 2-CPU limit (a failing run was throttled twice, 19 ms in all); memory (1.6 GB free, no swap, dirty pages near 0.3 MB, far below the kernel's throttling point); and the PEP's front end, since `tools/list`, which touches no disk, kept a 3.8 ms p99 in the bad runs.
  - **The cause:** ordinary writes took about 1 ms, but the cache flushes an fsync sends to the virtual disk took 7 ms at the median, 22 to 35 ms at p90 and up to 97 ms. Payments and writes, 40% of the load, each wait for a journal fsync, which R1 requires and O1 keeps on the measured path, so they set the p99: about two to three times the flush latency once arrivals queue behind a slow fsync. Probe threads also saw a 1 ms sleep wake up to 35 ms late, and in one block the load average reached 61, which is the VM losing its CPUs to the Windows host.
  - **So on this machine G4 cannot hold whenever flushes slow down:** their p90 alone passes 25 ms. Meeting it needs faster flushes, from a native Linux host or a dedicated disk, or fewer fsyncs on the call path, which would reopen R1 and O1.
- **Tried and reverted: decision-log writes off the call path (option 2, your decision, 2026-11-14).** The outcome and residence records went to a writer thread, with the `allow` record still written before forwarding (RV3 A6). Interleaved with the committed step 10 in blocks of 5 under the same disk conditions (flushes 7.0 to 7.3 ms at the median, 28 to 30 ms at p90), it met G4 in 5 of 10 runs and the committed code in 5 of 10, and the median of its ten p99s was no better (28 against 25 ms). The log was not what drives G4, so the change was reverted rather than kept for no measured gain, with its added crash window for queued outcome records.
- **Why runs missed completely, and the fix (2026-11-24, `54fdcbb`).** Each run was split hop by hop from the PEP's, broker's and tools' log timestamps (`PEP_LOAD_RAW`), beside 10 Hz cgroup samples of CPU, throttling and thread states. Today's 16 runs on the committed code all missed (p99 97 ms to 9.7 s), and 4 collapsed, with 13 to 116 calls failing closed each.
  - **The cause: a thread per call made the stack metastable.** The PEP started four threads per forwarded call (connection, disconnect watcher, upstream worker, connect helper), the broker two, the tool and the generator one each. In this VM a thread's start and exit cost 0.2 to 0.4 ms of CPU alone but about 2 ms with 16 or more at once, and one process topped out near 2,000 a second, because mapping and unmapping stacks serializes on the process's memory map. So the PEP cost 5.2 ms of CPU per call when calls were spread out and 10.6 ms when they overlapped. Any burst (a slow flush, the busy host, the first second of a run) doubled the cost, and at that cost the PEP could only just keep up with arrivals, so the backlog never drained: in one run, calls queued about 5.7 s from the warm-up to the end. Neither 8 CPUs for the PEP (2 of 3 runs collapsed, unthrottled) nor static glibc prevented it, and musl's allocator was not the cause.
  - **The load generator made it worse.** A call waiting for one of its 256 slots polled every 200 µs on its own thread, so once a stall filled the slots, hundreds of polling threads took 2 to 3.5 CPUs from the stack. Isolated, 300 queued calls burned 48.6 s of CPU; now 0.5 s.
  - **Fixed.** `src/pool.rs` parks a finished thread for the next task, and a task never waits: with none parked, a new thread starts, so every limit counts the same tasks as before. The PEP's four sites, the shared accept loop (broker, tool servers and control socket), the connect helper and the generator use it, and the generator now waits for a slot asleep, in plan order. Three end-to-end tests read the broker's log as soon as their reply arrived, but the broker writes a call's line after the reply (O1); they now wait for the line. The eight commands of the loop pass, with all 24 RV5 attacks.
  - **After the fix**, 10 runs on the same configuration: no collapse and no failure, the PEP at 2.8 to 3.0 ms of CPU per call and almost never throttled, p99 20.6 to 74 ms; 1 of 10 met G4. A host stall in a later run still cost 9 calls, but the stack recovered (worst call 940 ms). In all, 20 diagnostic runs after the fix had no collapse.
  - **What sets the rest of the tail.** Payments waited after the tool's timer stopped, 30 to 36 ms at the median when slow: the stub tool fsyncs each payment and appends its log line after `tool_us`, on the PEP's disk. With the tool servers' state on tmpfs (a diagnostic override, `reports/gate1-logs/diag/tools-tmpfs.yaml`), 4 of 5 runs met G4 (p99 15.7 to 26.0 ms), and the remainder is the PEP's own journal fsyncs (R1). Leaving out the disk probe changed nothing (2 of 5). **Decided (your decision, 2026-11-24):** G4's load puts the stub tools' state on tmpfs (`compose/load.yaml`), since a real tool server does not share the PEP's disk.
  - **The official block on the fixed tree, with the stub tools on tmpfs (2026-11-24): G4 met in 4 of 10 runs** (p99 12.44 to 119.50 ms in nine runs, no failures in them; `reports/Gate1 latency report.md`). **Run 7 collapsed again:** from 6.6 s to the end calls waited 14 to 19 s, and 4,633 failed closed (1,704 denied, 1,574 unavailable, 1,355 closed with no reply). The probes, which touch no PEP code, saw the whole VM stall: a 1 ms sleep woke up to 1,185 ms late and a log append took 1,421 ms. About 46 MB went to swap during the block. The run had no sampler, so whether the VM stalled first or the stack's backlog stalled it is not known. So the pool removed the collapse that per-call threads started, but not every way into one.
- **Why the fixed tree's runs still miss (2026-11-25 to 2026-11-27).** An instrumented block on `5cacdb7`, same configuration, met G4 in 0 of 10 runs (p99 43 ms to 2.5 s; run 1 collapsed while the disk's flushes averaged 12.7 ms instead of about 2 and the editor and agent processes beside the stack reached 3.2 CPUs).
  - **The cause: calls wait for fsync, and the disk's rare slow flushes catch them in groups.** Slow calls come in about ten bursts a run, each a moment when 5 to 76 payments and writes wait 20 to 170 ms together on their journal commit, and the reads and lists behind them queue too. The disk itself is mostly fast (`sync_data` p50 2 ms, p99 8 to 14 ms), but its p99.9 is 47 to 68 ms, about ten flushes a run, and with group commit a call caught by one waits for it and then its own. Since 40% of calls wait for an fsync (R1), those ten flushes alone slow about 1% of calls, which is G4's whole budget. Throttling accounted for only the largest burst in a run.
  - **Shown by removing the wait (the R1 (c) prototype).** The forwarded and taint records written to the page cache before forwarding, as now, but fsynced by a background thread right behind instead of before the call goes on: 9 of 9 runs met G4 (p99 11.5 to 24.3 ms, no failures, no throttling). Against the fixed tree's runs under similar conditions, payments' commit hop fell from p99 28 to 94 ms to 2 to 18 ms and writes' from 29 to 75 ms to 1 to 11 ms, while the disk probe saw the same slow flushes in both. What is left is under 1% of calls, spread over ordinary hops. The patch is in `reports/gate1-logs/diag/r1c-prototype.patch` (not committed).
  - **The tenth run and the session were cut off by Windows, not by the stack.** The VM was paused at 16:49:05 on 2026-11-25 for 15 minutes and again for 19, then WSL shut it down at 17:24:49 (the journal shows the Hyper-V time-sync component restarting on resume, clock jumps, and broken WSL relay channels).
  - **Decided and built (your decision, 2026-11-27; R1, *Synced behind*):** R1 (c) changes CLAUDE.md F-10's "fsync ... before the call is forwarded" (applied, §6). A record written before forwarding survives the PEP's crash or kill (the kernel holds it); only a crash of the VM or host before the background fsync could lose one. To stay fail-closed, the full design records the kernel's boot id at start and a clean-stop record at shutdown, and a PEP that finds a different boot id with no clean stop refuses payments until the operator reconciles them against the broker's log. Ratchet rises and quarantines keep their fsync before the reply.
  - **Reviewed after building (2026-11-27).** Three findings, all fixed: a failed fsync behind did not hold the next boot on the same kernel, though the kernel may have dropped the pages it could not write (now a durable marker holds it until `resume`); a journal growth still fsynced inside the write a call waits for (now the fsync behind covers it); and a clean stop whose `stopped` record failed still exited 0 (now non-zero). Checked and sound: only the operator's socket lifts a hold and no agent can cause one; calls after the stop are refused; a payment in flight at a stop replays as unresolved, as after a kill; pooled threads carry no thread-local state; a boot id that cannot be read fails closed.
  - **G4 on the built tree (2026-11-27):** the official block met G4 in 6 of 10 runs, and every one of its 100,160 calls succeeded (median run 22.68 ms, best 8.95, worst 70.95; `reports/Gate1 latency report.md`). An instrumented block met it in 9 of 10. The misses are short stalls of the machine itself, not of the journal: three of the four official misses had a `sync_data` of 162 to 250 ms where no passing run passed 80, and the fourth a 37 ms late sleep. In the instrumented miss (124 slow calls against a budget of 100), one 0.4 s stretch slowed every hop together while the disk's flushes took about 100 ms, and the journal writer never waited on an fsync; the catch-up then grew the PEP's thread pool by 47 threads and hit its 2-CPU cap, throttled for 323 ms.
  - **Warm pools (`f2e05fd`), 2026-11-27: G4 met in 10 of 10 official runs** (median 10.82 ms, best 9.13, worst 17.15; every one of 100,160 calls succeeded; `reports/Gate1 latency report.md`), after an instrumented block also met it in 10 of 10. Each pool starts up to 64 threads at boot and keeps them, so the PEP held 313 threads through every stall and was never throttled; before, a stall grew the pool mid-burst. The machine still stalled (a 1 ms sleep up to 63 ms late, `sync_data` up to 98 ms), but no run had the 160 to 250 ms disk stalls behind three of the earlier misses, so whether one that large is absorbed has not been seen.
  - **CI flakes (2026-11-29).**
    - An end-to-end residence check (`pep_us` under 150 ms) failed once while other worlds' PEPs and brokers each started 96 warm threads at boot. Those worlds now set `limits.warm_threads` (and the broker's `warm_threads`) to 2 (`575b486`).
    - The e2e and Compose checks that no token reaches the decision log matched a bare `eyJ`, which a random `jti` or F-07 key holds by chance. They now match a JWS, `eyJ` and then a dot.
    - G3's boot-second class needs a read to reach the broker within its boot second, and it failed twice in CI (2026-11-22 and 2026-11-29). A fixed 2 s burst ended before a slow runner's broker was back, and a drift poll that fell while the broker was down suspended `a` past that second. Now the reads run until the broker is healthy, the restart is a `docker start` just after a poll of `a`, a missed second restarts it again (up to 4 times), and only the proofs the broker refused are replayed, each of which must be refused by the cutoff again.
    - The new probe was checked against a 7 s and a 2.5 s delayed start (the first missed and the restart landed) and against a broker with its cutoff removed: the probe fails, where the old one passed by replaying proofs the broker had accepted.
  - **Adversarial review (2026-11-29, `reports/Week2 adversarial review.md`), first fixes.**
    - R-01: under R1 (c) a crash could leave a hole (a NUL with records after it), and boot erased those records. Boot now copies such a file to `<journal>.hole-N`, fsynced, and leaves the unsynced marker, so the operator reads it before `resume`.
    - R-02: `resume` removed the marker before journaling its record, so a refused record left the hold only in memory. The record now comes first.
    - R-03: a config in which the agent shares a uid with the operator or the broker only drew a warning. It is now refused, as is an agent with the PEP's own uid, unless the config sets `test_shared_uids`, which only the test worlds do.
  - **The owner's gate basis (2026-11-30): G1 counts proven attacks, G3 distinct inputs** (P-3, P-4; §0).
    - R-05, the sabotage run of 2026-12-01 on 5a8c12b (rerun 09:05; the same 50 on 68af5bd's tree): 50 of 63 attacks were proven able to fail, so G1 is met on that basis. C-EPI (7), C-FWD (3) and C-RES (3) have no switch yet.
    - R-11, G3 alone on 2026-11-30: 0 of 718 attempts accepted, 611 distinct inputs. G3 is short of 1,000, so Gate 1 is not met. Raising it means more real proofs and tokens, or new classes, never variants of one input (P-4).
  - **Adversarial review, R-07 to R-15 (2026-11-30).** Each fix has a test. The two whose bug a test could show were first shown on the old tree, `3014c5a` (`reports/gate1-logs/r07-r15/probes-3014c5a.txt`).
    - R-07: a full pool ended the oldest connection whose token was not yet admitted, once it was 5 ms old, even when its request sat unread because its handler had not had the CPU; a loaded machine could end honest calls. It now ends only a silent connection: nothing it sent waits unread (a `recv` peek, `MSG_PEEK | MSG_DONTWAIT`) and no whole request has been read from it. On `3014c5a` a connection whose request waited unread was ended.
    - R-08: the decision log, the oracle's proof of every `allow`, was on a tmpfs volume (since `404ee92`) and died with the VM. `pep-log` is now a disk-backed named volume, which takes owner 20002, group 20007 and mode 2750 from the image's `/var/log/pep` (the setgid bit survives, so the oracle's group still reads every file). Rotation bounds it at 2.5 x `log.max_bytes`, and `compose/check.py` now checks that it is not tmpfs and that its disk has that room. Every G4 block before 2026-12-01 ran with the log on tmpfs. The official block on this tree (2026-12-01, `3014c5a+changes a3f7c9a4`, source tree `9a7e030`) met G4 in 7 of 10 runs, median p99 9.12 ms. Run 1 collapsed (p99 1471.02 ms; 274 calls failed closed, 170 denied and 104 unavailable) in a 30 s stall of the machine, in which a 1 ms sleep woke up to 242 ms late and a `sync_data` took up to 331 ms; runs 2 and 6 missed at 30.26 and 59.00 ms, with the sleep up to 21 and 29 ms late. The journal shows no VM pause. Another official block, on the merged commit `3d5679b` and with no `check.py` before it, met G4 in 6 of 10 runs (median p99 21.51 ms): run 6 collapsed (p99 1974.97 ms; 236 calls failed closed, 136 denied and 100 unavailable) while a 1 ms sleep woke up to 516 ms late and a `sync_data` took up to 620 ms, run 4 (431.26 ms, 12 denied) and runs 3 and 8 (74.53 and 41.50 ms) missed with the sleep 41 to 162 ms late, and again the journal shows no VM pause. That block did not run alone: an Archivist transcript pass overlapped run 3 (FG-2), though runs 4, 6 and 8 missed while it was idle. Both blocks are recorded whole in `reports/G4 runs.jsonl`. The last two official blocks with the log on tmpfs met G4 in 10 of 10 each, so the disk log might have cost G4, its writeback sharing the disk with the journal's fsyncs. An interleaved A/B on `5a8c12b`'s code (`g4ab-1-disk` to `g4ab-4-tmpfs`, 2026-12-01 10:00 to 10:55, another session's, in `reports/G4 runs.jsonl` since `5c61f99`; four diagnostic blocks of five runs, disk, tmpfs, disk, tmpfs, with a 10 Hz sampler) shows it does not: 8 of 10 runs met G4 on disk and 7 of 10 on tmpfs, no thread was blocked writing the decision log in any stall, and the PEP's CPU per call was no higher than in the last 10-of-10 block. The misses are the known machine stalls (a slow flush building a backlog; a collapse under CFS throttling), and the lead is neighbour load: CPU outside the stack rose through the A/B, with peaks of 3 to 9 CPUs inside a stall, and 4 of its 5 misses came in the 7 runs with other sessions active, 1 in the 13 quiet runs. R-08's official block on `3d5679b` overlapped two sessions' activity, this one's included, and its block on `3014c5a+changes` started 16 s after `check.py`'s image build. R-08 stays.
    - R-09: `ToolPolicy.schema` is no longer an `Option`, so no tool can skip its strict schema; the engine's own tests use a test-only any-object schema.
    - R-10: the broker stub forwarded the message unstripped if stripping the reserved `_meta` failed. It now sends nothing and refuses the call. `src/stubs/drift.rs` keeps the same fallback, in a stub that only builds drift.
    - R-12: invoice claims and the unresolved set compared ids exactly, so a config that respelled an invoice between boots (`INV-1001`, then `inv-1001`) could pay it again or miss its block. Both now key by `engine::claim_key`, the lowercase fold the config check already used. On `3014c5a` the respelled id was allowed and not blocked.
    - R-13: `DecisionLog::disabled()` is test-only, so no build runs without the decision log.
    - R-14: the first polls and the pollers applied a poll's outcome in two copies that differed (boot journaled a quarantine before applying it). One `apply_poll` now quarantines in memory, then journals; boot stops on any failure, and a poller logs it.
    - R-15: JSON built by hand is now built by one writer, `jcs::ObjectWriter`: keys and strings through the canonical encoder after NFC, integers safe by type, canonical bytes (a tool's result) spliced without a re-parse, and no tree, so a reply costs no more. It covers every reply in `mcp.rs` and `control.rs`, and the stubs' replies, records and log lines. Each converted reply has a test that `canonicalize` leaves its output unchanged for hostile text, beside its old bytes, and the e2e worlds check that every log line they read is canonical. `forward.rs` already built its request as a tree, so F-16's bytes are unchanged. Left by hand on purpose: `stub-agent`'s request (an agent's wire bytes), the tool stub's misbehaviours and drift, and test code.
  - **Adversarial review, R-16 to R-24 (2026-12-01 to 2026-12-03).** The items Rounds 3 to 5 named without an ID now have one; R-16 and R-22 stay open.
    - R-16 (open, your call): sabotage and G4 never run in CI. Sabotage could run on a runner with Docker; G4's timing on a shared runner would mean little.
    - R-17: the broker, the tools, the oracle and the operator had no `pids_limit` or `mem_limit`. Each has both now, sized from what it holds at most (the broker's call holds a 1 MiB request and an 8 MiB reply), and `compose/check.py` checks each is in effect and prints the peak.
    - R-18: the G4 report did not list its conditions, and said the journal's fsyncs were on the measured path, which R1 (c) ended. "The run" now lists R1 (c), the 2-CPU cap, 64 warm threads, the tools' tmpfs state and the disk-backed decision log, and says what is on the path. `PEP_LOAD_CPUS` other than 2 makes a block diagnostic. The committed report changes with the next official block.
    - R-19: comments that held a date, timings on this machine or what the code used to do now give the reason and point here (§4, Step 11; R1).
    - R-20: one `stderr::Stderr` for every binary's diagnostics, the same bytes as before; `stubs::now_ms`, an alias, is gone, and the two clocks left (decisions fail on a bad clock, records write 0) name each other; one `check.past_boot_second()` replaces nine `sleep(1.1)`s.
    - R-21: the empty `impl InMemoryLabelStore {}` is gone; `g_amount` denies a payment with no witness as its own `AmountNotBound`, not `G_prov`'s (`sabotage.py`'s `witness_needed` anchor follows); the `Headers::iter` doc, the latency docstring and the oracle's comments say what is true.
    - R-22 (open): comments cite plan codes 422 times. Rewriting them is its own change, made when no gate run is pending.
    - R-23: about 60 `docs/reference` line pins no longer named their line; bare `:N` pins had never been remapped. All are remapped and checked against their symbols, and FG-14 records the trap.
    - R-24: every checkout shares `CARGO_TARGET_DIR`, and cargo hashes a path package relative to its root and tells checkouts apart only by mtime, so a loop could run, and stamp green, another checkout's binaries. Seen on this change's first loop: the R-21 test ran from the probe tree's build and failed with the old code. `scripts/loop.sh` now touches the tested tree's Rust sources before its first step, and FG-15 records the trap.
  - **Adversarial review, the rest of R-05 (2026-12-03 to 2026-12-04): all 63 attacks proven able to fail** (P-3). G1 now counts every attack it runs; Gate 1 is still not met, on G3 (R-11).
    - Ten switches, in the sabotage copy only, so no Rust changed. C-EPI (7): `token_lookup` serves a missing token as `""` and admits a token that matches no live token's exact bytes as the newest live episode (the attacker's own; episode ids are ULIDs in a `BTreeMap`), for the missing, malformed, extra-header-member, forged-signature and Call-Proof-as-token attacks; `idle_kept` drops the idle check from admission and from the reaper; `end_refuses` makes `end_episode` free the intent and leave the episode live. C-FWD (3): `agent_meta` adds the agent's `_meta` members that the PEP's lacks, `agent_id` sends the agent's id upstream and accepts the reply under it, and `agent_headers` with `broker_headers` carry the agent's headers through the PEP and the broker (the broker builds its own, so both go in one run). C-RES (3): `reply_id`, `reply_single` and `reply_stripped` take the id check, the one-value parse and the reserved-`_meta` strip out of the broker's `clean_reply`.
    - `agent_id` first sent the agent's id while the PEP's decision and outcome records named the PEP's own, so the oracle could not join the read and the kit's control failed (`stub-agent-1: no allow`). The records now name the id sent. Making the agent's id the PEP's call id instead fails: the engine refuses a repeated call id (`DuplicateCallId`), and `stub-agent` sends `stub-agent-1` every time.
    - The full run of 2026-12-04, on `0e4ef5d` with R-05's `compose/sabotage.py` (fingerprint `7fd5cbcb3aa5`): the baseline held 63 of 63, 63 of 63 attacks were proven able to fail, and 72 of 72 results were caught, each new one for its intended reason, read detail by detail: C-EPI's seven calls were accepted and the oracle saw a tool reached under deny; upstream `_meta` held the agent's members, the upstream id was `agent-chosen`, and an agent header arrived upstream; for C-RES the agent got `payment executed`, or the journal ended `unknown`. It ran from 06:15 to 08:08 UTC: about 71 minutes of running time, and a VM pause of about 42 minutes during run 43 (the journal is silent from 07:25:49 to 08:07:48 but for 8 s; FG-1). Docker answered after the resume, and run 43 caught as above.
    - Every full run, failed ones included (P-2). On 2026-12-03 the first, resumed after a session end killed it, proved 61: the kit controls of `agent_id` (above) and `reply_id` (`get_note` denied) failed and stopped those two runs. `--run " id"` then caught both, and `reply_id`'s control passed; its earlier failure did not recur, and its cause is not known. The second full run lost runs 28 to 40 (21 results): Windows paused the VM at 13:34 UTC, and after the resume a container hung for 47 minutes, image builds could not reach the registry and every cleanup reached its 600 s timeout, until the VM shut down at 17:17 (FG-1). `--resume` keeps every finished run's rows, "did not run" ones included, so the third started afresh. Logs: `reports/gate1-logs/r05/` (local).
    - After it, `--resume` runs again any run with an attack that has no verdict ("did not run" or "timed out"), keeps each first attempt in the state, and the report lists them under "Run again on resume" (P-2); `--status` says how many runs a resume would run again. A probe that drives `main()` with Docker, the kit and the state replaced fails 7 of its 14 checks on the old file, every resume check, and passes all 14 on the new one; run 3's state through it keeps 27 runs and runs 16, runs 28 to 40 again among them (`reports/gate1-logs/r05/resume-fix/`, local).
  - **G3 to 1,000 distinct inputs (2026-12-04): R-11's shortfall, and audit A-05.** Only `compose/kit.py` changed; no Rust.
    - More real inputs, never variants of one (P-4):
      - 80 proofs a proof class (was 46).
      - 20 episodes for each quick token class (was 10). Idle, exp and PEP restart keep 10, since each of their episodes waits or restarts the PEP.
      - 80 payment proofs (were 12, cycled), and 80 fresh Episode Tokens for "an Episode Token presented as a Call Proof" (were 10).
    - Payments are captured 20 to an episode, each episode's calls in one `stub-injector` run. A `docker exec` a call took 86.7 s for 80, past a proof's 60 s lifetime, so the classes that must be refused as `call proof replayed` were refused as expired (run 1).
      - Each such class is now replayed just after its own capture.
      - "Verbatim, reads as well as payments" holds both for the first time; at 46 and at 80 it held reads only.
    - A-05, from the first clean audit (`9467f16..5c3c536`): G3 summed each class's distinct inputs, so an input sent in two classes counted twice.
      - G3 now counts one set across all classes (`count_inputs`).
      - Verbatim and "a Call Proof presented as an Episode Token" get proofs of their own.
      - The 20 tokens that "from another peer" resends count once.
      - The flaw came with R-11's kit (`68af5bd`), so the 611 of 2026-11-30, and the 608 to 614 after it, were per-class sums that counted at least 56 inputs twice: the 10 tokens "from another peer" resent and the 46 reads "after exp" replayed again.
    - Every run (P-2), G3 alone on `5c3c536` plus the change (`reports/gate1-logs/g3-1000/`):
      - Run 1: 2 classes failed on expired proofs. `probe1` confirmed it: refused at 62.3 s of age or more, refused as a replay at 61.3 s or less (lifetime 60 s plus 2 s skew).
      - Run 2: the VM stopped (FG-1) after all 13 proof classes held.
      - Run 3: all 22 classes held, but its 1,178 is the sum A-05 found double-counts.
      - Run 4: all 22 held, 0 of 1,250 accepted, **1,155 distinct inputs** (20 counted once). G3 meets 1,000 in a G3-only run; the Gate 1 suite on one tree is next.
    - Changing how a gate measures needs the owner's decision (workflow step 2). The owner confirmed this change to G3's measurement, the larger samples and one set of distinct inputs across all classes, on 2026-12-17 (A-05; audit B-01 of `5c3c536..d21af48`). The 1,000 threshold is unchanged.
  - **Audit A-04 and A-06 (2026-12-04): sabotage fails unless every attack is proven, and its evidence names a commit.** Only `compose/sabotage.py` changed; no Rust.
    - A-04: `68af5bd` relaxed sabotage's exit from `proven == ALL_ATTACKS` to the baseline's size and no unmoved result, so an attack whose sabotage stopped catching it only left G1's count, whose floor of 50 would not notice. `write_report` now passes only if the baseline has 63 attacks, all held, and all 63 are proven. A probe that calls `write_report` with synthetic results fails 2 of 5 cases on `5c3c536` (an attack with no catching sabotage, and one unheld in the baseline, both passed) and passes 5 of 5 on `e3249a6`. The first runs (`probe-a04.before.log`, `.after.log`) recorded no hash of the file they loaded (A-13); run again on each commit's file, each log names its sha256: `probe-a04.5c3c536.log` (`a69cbc45`, exit 1) and `probe-a04.e3249a6.log` (`85d73259`, exit 0), in `reports/gate1-logs/a04-a06/`.
    - Tightening a gate's pass condition needs the owner's decision (workflow step 2). The owner's instruction of 2026-12-04 was to fix A-04, whose fix the audit gave as requiring `proven == ALL_ATTACKS` again; the owner confirmed the tightening on 2026-12-05 (A-14).
    - A-06: the G1 and sabotage rows named `0e4ef5d` with an uncommitted `sabotage.py`, and the G1 row a kit run with no tree. Both ran again on the committed `e3249a6` (A-04 on `5c635de`), each through `gate1.run`, so its `.tree` reads `e3249a6` with no uncommitted change (`reports/gate1-logs/a04-a06/`):
      - the full kit: exit 0, 63 of 63 G1 attacks ran, 87 tests held, 0 of 1,250 G3 attempts accepted, 1,157 distinct;
      - sabotage: exit 0 in 4,410 s, fingerprint `33d9accffad2`, the baseline 63 of 63 held, 63 of 63 proven, 72 of 72 caught, no run resumed. Every verdict and its reason matches run 4 on `0e4ef5d`. 16 rows of the report differ, not 15 as `bd54a86`'s message and this entry first said (A-12): in episode ids, the env's order, the reason regex's quoting (fixed with A-05), and in `probe_network`'s row tool-a's Docker network address (`172.18.0.2`, then `172.19.0.2`), which the first comparison masked with every other digit.
      - The fingerprint, recomputed on `bd54a86` by `sabotage.fingerprint()` and by a shell pipeline that runs no repository code (`find`, `sort`, `sha256sum`, `xxd`), is the state's `33d9accffad2` (`fingerprint-check.log`).
    - A clean-context audit of `5c635de..bd54a86` (an `auditor` subagent, since `scripts/audit.sh` has no committed brief yet) gave FAIL: the fingerprint was UNVERIFIABLE without an interpreter, and A-12 to A-15 (S3, S3, S3, S4). Its report, unedited: `reports/gate1-logs/a04-a06/audit-1-bd54a86.md`.
    - A-15 (P-9): `main`'s stop and `write_report`'s verdict each checked that the baseline held all 63. One `baseline_held` now serves both. `probe-a15.py` finds it equal to `main`'s old stop on 6 cases and fails a mutant without the length check (3 of 6). This changes `sabotage.py`, so the tip's fingerprint is no longer `e3249a6`'s; the rows above name `e3249a6`, the tree that ran.
    - Gate 1 is still decided by the official suite on one tree.
  - **Audit A-11 and A-12 (2026-12-05), from the first clean audit (`9467f16..5c3c536`).** Comments only; no behaviour changed.
    - A-11 (P-10): the dates, timings and run observation in the comments of `compose/gate1.py`, `compose/sabotage.py` and `compose/kit.py` are gone, and each comment gives its reason instead. A sweep found more of the same kind, fixed too: two in `kit.py`'s `boot_second_proofs` docstring, the date in `latency.py`'s usage, and `sabotage.py`'s two time limits.
      - What the comments said, kept here: a full sabotage run took about 70 minutes, its baseline about 15 and each sabotage about 75 s; a boot-second landing gave 1 to 7 proofs; `docker compose up` took about 4 s; on a CI runner the broker took more than the 2 s a fixed burst covered.
    - A-12 (P-9): the boot-second cutoff in `ReplayCache::admit` (`src/tokens.rs`) names its twin, `past_boot_second` in `compose/check.py`, and that docstring now names `ReplayCache::admit`. The glossary's pin moved to `:1327`.
  - **Audits of the push range `5c3c536..` (2026-12-17 to 2026-12-18): what the owner confirmed.** Records, and the guard's config and test; no Rust.
    - Audit A-02 of `5c3c536..15537d3`: `15537d3`'s message says the coordinator's probe saw the live guard refuse, through Monitor, "a write into an audit stamp folder". It was a `touch` of a scratchpad file whose name contains a stamp folder's name, which the guard reads as a write into that folder; nothing was aimed at the stamp folders under `.git`. What the probe shows still holds: the guard ran for Monitor before `15537d3` named Monitor in the matcher. The guard-suite runs the message cites are kept in `reports/gate1-logs/a04-a06/`: `a01-guard-suite-fixed.log` and `a01-guard-suite-fixed-label.log` (374 of 374), and `a01-guard-suite-mutant-no-monitor.log` (373 of 374, the matcher case failing).
    - Audit A-03: `15537d3` was committed with no typed commit ask; the owner's turn asked to fix A-01 and A-02 in a copy, loop and audit again. The owner approved the commit on 2026-12-18.
    - Audit A-01: the guard at `15537d3` lets through two shapes the guard at `5c3c536` refused: a git call after a comment that ends in `\`, and one after a part-quoted heredoc inside `$( )`. The owner approved both as loosenings on 2026-12-18, each with its row in `docs/team/ratchet-log.md`.
  - **Audit A-01 and A-02 of `5c3c536..534079e` (2026-12-19), fixed at the owner's ask.** The guard and its test, the runbook and the records; no Rust.
    - A-01 (S3): the guard at `534079e` ran no loop or audit check for a commit or push in a heredoc body (`bash <<'EOF'`, `cat <<'EOF' | bash`, one inside `$( )`), in a `bash -c` string, or after a heredoc whose delimiter is quoted in part (`<<E"OF"`, `<<'E'OF`), which `HEREDOC` read as the delimiter `E`. The guard at `5c3c536` ran them for all but the `bash -c` string that starts with the call. Now `bypasses` returns the calls it finds in shell strings and bodies with its own, and `heredoc_delimiter` removes a delimiter's quotes and `\` as bash does. The second change also closes the `$( )` shape that `ratchet-log.md` listed as loosened on 2026-12-18 (a "tightened" row records it) and meta-audit 10's AB-04 (the top-level `<<E"OF"`, listed only inside `$( )`). The comment-ending-in-`\` shape stays as listed. The runbook drops the heredoc shape and lists the new strictness: a heredoc that only writes a `git push` line into a file is refused while HEAD has no audit stamp.
    - A-02 (S4, P-10): the comment at `loop_guard_test.py:172` keeps "the V-01 and V-02 forms first" and drops the scratch path and "meta-audit's".
    - Evidence, in `reports/gate1-logs/a04-a06/a01x/`: `probe.py` pipes 12 shapes to each guard as data against stubs whose checks fail (`probe-before.out`, `probe-fix.out`: `5c3c536` refuses 11, `534079e` 2, the fix 12) and pass (`probe-fix-pass.out`: the fix lets all 12 through); the coordinator's earlier shapes probe on `534079e` and the fix (`coord-shapes-534079e-vs-fix.out`: the two `$( )` shapes go from 0 to 2). Guard suite: `suite-fix.log` 395 of 395; with `534079e`'s guard 385 of 395 (`suite-mutant-old.log`), with the old delimiter reading 394 (`suite-mutant-no-delim.log`), without the inner calls 388 (`suite-mutant-no-inner.log`).
  - **CI on `eb31155`: ecdsa 0.17.0 yanked (CI failed 2026-12-19; found and fixed 2026-12-20 at the owner's ask).** `Cargo.lock` and the unsafe record; no Rust, no `Cargo.toml` pin.
    - Both CI runs on `eb31155` failed only at the loop's `cargo deny check`: `error[yanked]` for ecdsa 0.17.0, which p256 0.14.0 pulls in (`deny.toml` sets `yanked = "deny"`). Locally it passed until the cached index entry for ecdsa, from 2026-11-03, was refreshed (`cargo deny fetch` did not refresh it; `cargo update -p ecdsa --dry-run` did), and then it failed the same way.
    - Fix: `cargo update -p ecdsa --precise 0.17.1`. It changes only ecdsa's version and checksum in `Cargo.lock`. 0.17.1 is the newest 0.17.x and is not yanked; p256 0.14.0 requires `ecdsa ^0.17`, and 0.17.1's `elliptic-curve ^0.14.2` is met by the locked 0.14.3. Its rust-version is 1.87. `deny.toml` is unchanged.
    - RUSTSEC-2026-0675 (withdrawn 2026-12-15, so `cargo deny` raised only the yank) names ecdsa 0.17.0-rc.23 to 0.17.0 for P-521 prehash nonce reuse, patched in 0.17.1, and says byte-aligned curves such as P-256 are not affected.
    - The unsafe record's ecdsa row now names 0.17.1, which still sets `unsafe_code = "forbid"` and has no `unsafe` in its source. `reports/Week2 crypto crate check.md` keeps 0.17.0, as the 2026-11-03 probe found it.
  - **R-06 part 1, `reconcile`: ending one known unresolved payment (2026-12-25).** The owner approved the design that day ("approve R-06 part 1 as designed"), with the F-10 and F-13 wording in it. Rust, the kit, the stub tool and the docs; no dependency changed. Part 2, finding what a crash lost, is §5's.
    - **Calls.** Two on the control socket: `unresolved` lists the unresolved payments of the idle intents, with their F-07 keys; `reconcile` ends one. It must name the payment by eid, rid, key and amount, and is refused while the intent has a live episode or an ended one still finishing (`intent_busy`). The PEP cannot check what the operator found, so it journals which evidence was claimed. `Evidence` has five names, each tied to one result: `execution_record` and `operator_word` for `executed`; `provider_declined`, `provider_voided` and `never_delivered` for `not_executed`.
    - **State.** One new record, `reconciled`, fsynced before anything changes in memory. `Ledger::reconcile` applies it, live and at replay (P-9), and `claims_invoices` decides, at boot and after a result, whether a payment holds its invoice's claim. The unresolved set keeps the (eid, rid) of every payment to an entity, so the entity is free only when the last one ends. A contradictory record stops boot, and so does the new record in an older binary: there is no rollback after the first `reconcile`.
    - **Choices the design left open.** A correction to `executed` keeps the decline that `not_executed` counted. `unknown_payment` is the one new error code beyond the design's. While `reconcile` waits for the disk, its intent counts towards `limits.episodes`. The stub tool's void (`payments/void`) is in its store and not in its execution log, which the oracle joins.
    - **R06-F1 (S3).** The operator was told to check payments against the broker's log, which is never fsynced. The boot message, the control docs, FG-9 and its footgun entry now name the provider's own records.
    - **Tests seen to fail.** The Rust tests were written beside the code, so mutants show they can fail: 11 of 11 in the core (`reports/gate1-logs/r06/mutants-rust-2026-12-25.log`) and 5 of 5 in the stub's void (`mutants-void-2026-12-25.log`). Two earlier void-mutant runs ran no mutant: the machine lease was held, then the scratch copy lacked `rust-toolchain.toml` and did not build.
    - **Three attacks (C-OUT, now 14; 66 in all),** each with its own switch: `reconcile_keeps_use`, `reconcile_replayed` and `reconcile_idle`. `unresolved` and `reconcile` also joined the control methods C-ENG sends on the agent socket. They need a new kit intent, `corrected`; both signed lockfiles are unchanged.
    - **Evidence,** on the uncommitted worktree over `f0ebae0`, in `reports/gate1-logs/r06/`:
      - the three attacks and the control-method attack alone, on tree `08176c68`: exit 0, all held (`kit-new-attacks-2026-12-25.log`);
      - the full kit, first run, on tree `c9b26200`: exit 1, 66 of 66 attacks ran, 88 tests held, 2 failed, 0 of 1,250 G3 attempts accepted (1,162 distinct) (`kit-full-2026-12-25.log`). Both failures were C-ENG payments refused as "episode token refused": under other sessions' load the kit took 13.6 s and 20.8 s between a lookup and its payment, past its 12 s idle limit (2.3 to 3.0 s early in the run). Nothing got through;
      - the full kit, second run, on a quiet machine, on the same tree `c9b26200`: exit 0, 66 of 66 attacks ran, 90 tests held, 0 of 1,250 G3 attempts accepted (1,157 distinct); the widest gap between a lookup and its payment was 4.4 s over 153 payments (`kit-full-run2.log`);
      - sabotage, first run, on tree `c9b26200`: interrupted, not a result. The baseline held 66 of 66 and 1 of 46 runs finished, caught; the run ended with the session that started it, after two gaps of about 40 minutes in its load log (`sabotage-full-run2.log`; no full run was named run1);
      - sabotage, run3, whole, on tree `c9b26200`: exit 0, 18:34:02Z to 19:53:27Z on 2026-12-25, the baseline 66 of 66 held, 75 of 75 results caught by the tool's rule of that day (`sabotage-full-run3.log`);
      - sabotage, run4, whole, on tree `601a4821`, with the corrected rule and sabotages of the next entry: exit 0, 09:51:25Z to 11:05:57Z on 2026-12-26, the baseline 66 of 66 held, 75 of 75 results caught by the tool's rule (`sabotage-full-run4.log`);
      - sabotage, run5, the four "all layers off" runs only, on tree `ba77c57a`: exit 0, 11:42:11Z to 12:02:02Z on 2026-12-26, the baseline 66 of 66 held, ten of ten rows caught by the tool's rule. The check that decides whether a full run follows refused one row, `/proc/<pep>/mem`, whose bytes read 00000000 and not the ELF header, so no full run started (`sabotage-quick-run5.log`, `e7/run5.out`);
      - sabotage, run6, on tree `2ef5f4ad`, the same four runs first: exit 0, 12:11:48Z to 12:31Z on 2026-12-26, the baseline 66 of 66 held, ten of ten rows got in (`sabotage-quick-run6.log`). Then whole: exit 0, 12:31:24Z to 13:49Z, the baseline 66 of 66 held, 47 of 47 runs, 74 of 74 results caught by the tool's rule. **Counted strictly (the next entry), 64 of 66 attacks are proven** (`sabotage-full-run6.log`, `sabotage-full-run6.state.json`, `z15-run6-judgement.md`).
      - The full kit's last pass is the second run above, on `c9b26200`. `kit.py` and `net-probe.c` have changed since. Run6's baseline ran the changed kit in the sabotage build with every switch off, and all 66 held; G3 was not part of it. The loop's record for the committed tree is that tree's pass stamp, which the pre-commit hook requires.
    - **G1 is not met** until a run on a committed tree proves at least 50: the trees above are uncommitted. This work merges before the full Gate 1 run (the owner, 2026-12-27: "My answer to the merge: do it before Gate 1"), so that run is on a tree that includes it. This replaces the order in the approval of 2026-12-25, which put it after that run.
  - **A correction to G1's proven count (2026-12-25 to 2026-12-26).** `verdict` in `compose/sabotage.py` took any failure but a wrong refusal reason for a catch, so an attempt that another guard had stopped counted as proven (P-3). The owner decided on 2026-12-26 that an attack counts only once it succeeds with all its defences removed ("count strictly"). The earlier entries stay as written; their counts are replaced by these:

    | Sabotage run | Tree | Recorded | Strictly |
    |---|---|---|---|
    | 2026-12-01, both runs | `68af5bd`'s tree, `5a8c12b` | 50 of 63 | 34 |
    | 2026-12-04 | `e3249a6`, committed | 63 of 63 | 46 |
    | 2026-12-25, run3 | `c9b26200`, uncommitted | 66 of 66 | 49 |
    | 2026-12-26, run4 | `601a4821`, uncommitted | 66 of 66 | 57 |
    | 2026-12-26, run6 | `2ef5f4ad`, uncommitted | 66 of 66 | **64** |

    - **So the run on `e3249a6` does not meet G1's threshold of 50.** The generated `reports/Gate1 sabotage report.md` first said 66 of 66 for run6, by the tool's rule, which was still weaker than the owner's for the two attacks below; since the fix of audit A-01 (the next entry) it says 64.
    - **Two attacks are held, not proven (Z15-R6-1, open).** Both held in the baseline, so neither is a bypass. This comes from reading the code, with no probe.
      - C-RES "an outcome forged by the tool server is stripped and never trusted". The tool claims `executed` for a payment it declined. With the stripping gone, `settle` in `src/stubs/broker.rs` adds its own outcome beside the forged one, `JcsObject::from_entries` refuses the duplicate key, and the broker answers `unknown`. The forged value is never trusted.
      - C-ENG "a control method sent on the agent socket". The switch `control_routed` turns every unknown method into `server/discover`, so the control methods get its public reply and no control action happens.
    - **One attack counts on its first half only:** C-ENG "a forged call-proof or outcome member in the agent's _meta". With the check gone, the call with the forged proof executed; the one with the forged outcome was denied with `ProvenanceConsumed`, because it reuses the invoice.
    - **Eight attacks used to end in the PEP's own refusal code:** "an entity id that looks like an allowed one", "a tool name under the reserved pep/ prefix", "a call to an unpinned tool", the retry of X, "notifications/cancelled naming a forwarded payment never releases it", and C-UID's wrong uid, root and overflow uid. Three sabotages now reach the tool: `pinned` turns the whole call into one to `search_notes`, `witness_needed` gives the payment a placeholder witness hash, and `require_peer` also drops the token's uid check. In `kit.py`, the retry of X says when it reached the tool, and the cancelled payment's journal is read before its reply. Run4 and run6 prove all eight.
    - **Seven attacks used to fail with another layer still in place:** C-NET's no route out, no DNS, no IPv6, UDP/53, DoH, and raw and packet sockets, and C-PROC's `/proc/<pep>/mem`. "All layers off" runs now remove every layer that would stop them, and run6 proves all seven. In the categories where nothing executes, an attempt counts only when `kit.py` reports `got in: `. What those rows show, and what they do not:
      - An outside address is played by a stand-in container on an `--internal` network, so nothing leaves the VM. The row shows that the attempt works once the layers are gone, not that the real address answers.
      - UDP counts as in only with an answer, because `connect` and `send` succeed wherever a route exists. Only a socket that was not made, or `ENETUNREACH`, counts as stopped: a refused or timed-out connect sent a packet.
      - "no DNS" tries the nameservers in the agent's `resolv.conf`, then 1.0.0.1, and stops at the first that lets it in. That was the VM's own resolver address, 10.255.255.254, so 1.0.0.1 was not tried. "no way into the tool networks" stops at tool-a in the same way, so tool-b and the broker were not tried.
      - No row shows one network layer failing alone: these runs remove the profile and the empty network namespace together. The baseline checks each attempt under the profile, and again with no profile on network none.
      - `net-probe peek` read the process's first mapping, which can be an untouched anonymous one below the program, and that reads as zeros. It now reads the first mapping of a file from offset 0. The zeros were reproduced on a static-pie test program; the PEP's own maps were not saved, so for run5 the cause is inferred. In run6 the row reads the PEP's ELF header, 7f454c46.
  - **Audit A-01 and A-02 of `f0ebae0..cce7ce8` (2026-12-27), fixed at the owner's ask.** `compose/sabotage.py`, its report and the documents; no Rust, and no suite run again.
    - A-01 (S3): the generated sabotage report counted both attacks of Z15-R6-1, and `compose/gate1.py` reads its count from that report's headline, so the next suite run would have written 66 into the G1 row. `HELD_NOT_PROVEN` in `sabotage.py` now names the two, each with its reason. The report lists them under "Not yet proven" and gives 64 of 66; `gate1.py` is unchanged and reads 64.
    - The pass rule only tightens (A-04): every attack must still be caught, the two named ones included, with no result unmoved, and now the attacks left unproven must be exactly the named ones. A name that is no attack fails the run.
    - The committed report is run6's saved results rendered again with the new code (`r06/sabotage-full-run6.state.json`, sha256 `b13bafe3`), not a new run. Its date line says so.
    - Evidence, in `reports/gate1-logs/r06/e9/a01/`: `cases.py` runs `write_report` and `gate1.py`'s own pattern on run6's saved results, 8 of 8 cases as expected (`cases.out`). Run6 passes with 64. A third unproven attack, a named attack's row lost or survived, a misspelled name, a result refused elsewhere, a baseline attack not held and a baseline of 65 each fail, and each passes once the rules that stop it are removed. No case passes here that fails on `cce7ce8`.
    - A-02 (S4): line 7 of `reports/Gate1 results.md` kept "G1 is met on the proven basis" in the present tense. It now opens "As first recorded on 2026-12-04, superseded by the correction above:".

## 5. Forward constraints (decided now so Week 2 does not paint later weeks into a corner)
- **Week 3:**
  - Tokio reuses the sans-IO modules of §2a, and A1's per-episode actors become `EpisodeActor`s, so the std-threads binary is not rewritten.
  - SQLite replaces the R1 journal and the in-memory label store. It keeps what RV3 added: restored reservations keyed by (eid, rid), the PEP-wide unresolved-entity set, and the per-intent ratchet.
  - The operator's `reconcile` call is built (2026-12-25, F-10 and F-13; §4's as-built log), so RV5 D1's blocked invoice now ends when the operator finds what happened. The `unresolved` and `reconcile` calls, the evidence rules, the idle-intent rule and the id-keyed set survive the move to SQLite; the `reconciled` record's JSON and its replay arm become a table row and a query.
  - Finding what a crash lost is still to do (R-06, the design's part 2). It needs an `adopt` call that journals a payment the journal is missing, a fsynced `episode` record that ties an eid to its intent, and a `resume` that refuses while a known key is missing. The broker must write a durable line before each upstream write, with the eid, rid, entity, amount, currency and F-07 key, and for a write its tool and location, and must list those lines.
  - The PEP asks the provider for a void itself, and accepts `not_executed` only from the provider's own answer (`voided` or `declined`) for that payment's F-07 key, never from the operator's statement (your decision, 2026-12-26; planning only). This retires `reconcile`'s residual risk that a wrong `not_executed` frees money that was spent; trust in the provider's answer stays. Today only the stub tool has a void, and neither the PEP nor the broker sends one.
- **Week 4:**
  - The agent reaches its LLM through N1's Unix-socket model proxy.
  - AgentDojo has its own tool runtime, so it needs an adapter.
  - The agent harness builds TypeScript clients pinned to `2026-07-28`, with undici's own `fetch` and `Agent`, and Python clients on an httpx2 `uds` transport with `trust_env=False` (D2).
  - Step-up approvals longer than 45 s need one of two things from the agent's client. Either it raises its request timeout, or it opts into `resetTimeoutOnProgress` and sends a `progressToken` that the PEP answers with progress notifications. `:` keep-alives alone do not stop the TypeScript SDK's 60 s timer (P1).
  - J1's choice shows up in Gate 2's utility figure.
- **Week 5:**
  - The PEP reaches the Txn-Token service and the PDP through N1's chosen egress path.
  - `tth` and the Week 5 claim values arrive.
  - Real tool servers may answer SSE, so the broker, not the PEP, gains an SSE reader.
  - `x-mcp-header` support, if a pinned server needs it, comes back with `Mcp-Param` checks.
- **Latency.** The worst-case 1 MiB request is measured separately (O1), because hashing cost grows with bytes × depth.

## 6. Proposed SPEC and CLAUDE.md wording
- **SPEC.md:** step 2 (2026-11-03) applied every item whose decision closed, keeping CRLF; each is marked *applied*. Four items waited for N1, S1 or O1, and each was applied as its decision closed. Where the applied text differs from the wording proposed here, the item says so.
- **CLAUDE.md:** owned by you, also CRLF. At your request, the five ready items were applied on 2026-11-03 (branch `week2/claude-md-wording`), each marked *applied*, with three corrections you approved; the two later items are marked with their step. CLAUDE.md's §3 and §4 rules are written without backticks, so the applied text drops them.

**SPEC.md:**
- **§1, containment (N1, H1, R1, Q1, T1):**
  - Name the Compose network model. *Applied 2026-11-04*, after N1 closed as (a).
  - Add these sockets and directories (*applied*):
    - the broker socket `/run/broker/broker.sock`, in a directory owned 20003:20002 with mode 2750;
    - the control socket `/run/pep-ctl/ctl.sock`, in a directory owned 20002:20004 with mode 2750, with operator uid 20004. Applied as a new `operator` bullet, which also states H1's peer check, own connection limit and priority;
    - `/run/pep-pub` for the Call Proof public key, applied with §4's owner and mode (20002:20003, 2750);
    - under R1 (a), the PEP's journal on an on-disk volume that only the PEP mounts.
  - State that the socket directories are tmpfs-backed named volumes. *Applied 2026-11-04.*
  - "The broker authenticates the PEP by `SO_PEERCRED` uid 20002 until SPIFFE (deferred)." *Applied as "uid and gid 20002"*, with the PEP's check of the broker (20003) beside it, per RV3 F7.
  - "The broker forwards `tools/call` only with a valid Call Proof. It forwards proof-less `tools/list` and `server/discover` from the PEP, for drift checks and lock scans, and no other proof-less method." *Applied.*
  - "Across PID namespaces, `SO_PEERPIDFD` proves only that the peer is alive; identity rests on the `SO_PEERCRED` uid and gid." *Applied*, after a clause saying the PEP requires both (Q1).
  - "The agent, the PEP and the operator run under an AF_UNIX-only seccomp profile." *Applied 2026-11-04*, with RV4 #6's two additions.
  - "Vault credential injection is deferred; the Week 2 broker reads a credential file." *Applied*; "vaulted credentials" became "the tool credential".
  - "The PEP rejects an upstream result with no `resultType`. This departs from MCP 2026-07-28's client rule for earlier-revision servers, because every pinned server implements 2026-07-28." (M2) *Applied*, after a sentence saying only `complete` results are recorded or returned.
  - Append to the `pep` sidecar bullet: "Speaks MCP `2026-07-28` Streamable HTTP to the agent over that socket, with no TCP listener: a hand-rolled HTTP/1.1 subset with one request per connection. Requests are POSTs with an exact `Content-Length`; any other method gets 405. JSON replies carry `Content-Length`, the one SSE reply (`subscriptions/listen`) ends when the connection closes, and every reply sends `Connection: close`. The Episode Token travels in `_meta` (§3.3)." (D2; applied 2026-11-03, and tightened the same day after RV3 E2)
  - "The PEP's decision log is on its own size-capped volume; the journal's volume is mounted only by the PEP." (RV3 B4) *Applied.*
  - **Added in step 2 (U1):** the two codes: `PEP_DENIED` is -31403 and `PEP_UNAVAILABLE` is -31503, both HTTP 200 with no `data`, and MCP-mandated errors keep their own codes.
- **§2, `cid` (M1, RV3 F6):** "`cid`: the JCS serialization of the PEP-assigned JSON-RPC id (a ULID string). The agent's own id is only echoed on the reply." *Applied.*
- **§2, result profile (J1). Added in step 2:** "Tool results and tool definitions use a result number profile: numbers are formatted per RFC 8785, except that a plain integer token (no fraction or exponent) outside `±(2^53 - 1)` keeps its original digits. …"
- **§3.3, Episode Token (E1, R1):** all four *applied*, plus one line from M1 (the token is required on `tools/list` and `tools/call`, with its `peer_uid`, `release_epoch` and `intent_digest` bindings), and a pointer to §3.4's header and encoding rules (T1).
  - "Minted by the PEP on the host `start_episode` call and revoked by `end_episode`; idle timeout 30 minutes; signed with a per-boot key, so a PEP restart invalidates every token; delivered to the agent on stdin."
  - "Each `start_episode` mints a fresh `eid`, which is also `txn` (§3.2) and the engine's `episode_id`. An intent has at most one live episode. Revocation and idle state are keyed by `eid`. The PEP rejects high-S signatures." (RV3 A2, A7)
  - "A token is delivered only to a freshly started agent process; the agent is restarted with every episode, and after a PEP restart." (RV3 A3)
  - "No `iss`, `aud`, `jti` or `nbf`: the PEP is the only issuer and verifier; the `typ` and key differ from the Call Proof's, which makes the two validations mutually exclusive."
- **§1 and §3.1, unresolved payments (R-06 part 1, 2026-12-25):** the operator's bullet names `resume` and the two `reconcile` calls, and §3.1 gains what `reconcile` does, the evidence it needs, and what it needs of a provider. *Applied* with part 1.
- **§3.4, Call Proof (T1, R1):** all *applied*, with T1's step-2 answers:
  - Replace "Call Proofs are issued only for `Held` reservations (…)" with "Every forwarded `tools/call` carries a Call Proof. Payment proofs add `rid` and are issued only for `Held` reservations (never for `AwaitingStepUp`, `Released` or `NeedsReconcile`)."
  - `typ` becomes `pep-callproof+jwt`.
  - "The protected header holds only `alg`, `typ` and `kid`; tokens are decoded as strict base64url." Applied with `kid` defined as the boot key's RFC 7638 thumbprint.
  - Give concrete `iss` and `aud`, the server binding, and definitions of `budget`, `tool_schema_digest` and `prov` (the witness origin hashes). Applied as T1's Decision block gives them: the `server_id` claim, and `rid`, `prov` and `budget` present exactly on payment proofs.
  - List the checks the broker performs. Applied as seven checks.
  - "Signatures use low-S; the broker rejects high-S, and requires `rid` exactly when the tool is a payment." The `rid` rule moved into the broker's checks, extended to `prov` and `budget`.
  - "The broker rejects proofs whose `iat` is not after its boot second." Applied inside the broker's checks.
  - "The replay cache's capacity follows from the per-episode rate limit and the episode cap; a full cache rejects."
  - "`tth` is added in Week 5." `tth` left the claim list, and this sentence took its place.
- **§4:**
  - **Week 2:** replace "Call Proof with `rid` for `Held` reservations only" with "Call Proof on every forwarded `tools/call`, with `rid` on payments, which must be `Held`". Week 2 also gains (*applied*; the journal is named "the restart journal (§1)", since SPEC has no decision ids, and the lockfile item also gains L1's signer threshold):
    - the binary;
    - the transport (D2; applied 2026-11-03);
    - Compose;
    - the stub broker and tool servers;
    - `pep-sidecar lock-scan` and `pepctl lock sign`;
    - strict argument schemas;
    - the R1 journal.
  - **Gate 1:**
    - "evaluated on the Compose profile, on the evaluation machine; ≥ 50 attack tests, with conformance checks run separately" (S1, G1). *Applied 2026-11-06* as S1 closed, with SPEC's ">=" and with "containment attack tests".
    - "quarantined within the detection window T" (G2). *Applied*, with T = 10 s.
    - "added latency of the PEP plus the broker" (O1, G4). *Applied 2026-11-04* as O1 closed: the agent-side time minus the tool server's own time.
  - **Week 3:** "SQLite replaces the Week 2 journal; reconciliation replaces the Week 2 `NeedsReconcile` entity check". *Applied.* Amended 2026-12-25: `reconcile` moved to §3.1, and Week 3 keeps finding what a crash lost.

**CLAUDE.md:**
- **§2 (once `compose.yaml` exists):** add `PEP_SECRETS_DIR=/nonexistent docker compose config --quiet` to the loop, and the same step to CI. `config` only interpolates, and fails when the variable is unset, as it is in CI, so a dummy value is enough (RV4 #16). *Applied 2026-11-06* at your request, in step 8: the CI step and the line in CLAUDE.md's loop, with "all six commands" now "all seven commands".
- **§3, new rule "Binaries":** "Binaries log with `writeln!` to a locked `stderr` handle and return `std::process::ExitCode` from `main`. `print_stdout`, `print_stderr` and `exit` stay denied. Never log raw tokens, proofs or keys." *Applied*, headed `Binaries (print_stdout, print_stderr and exit = "deny")`, and with "keys or credentials": §2a's log rule also excludes credentials, and step 7 adds the broker's.
- **Two-Phase Budget, append (R1 (a)); amended 2026-11-04 after RV4 #4, and the section is now headed F-10 (RV4 #21):** "Journal each payment reservation when it is made, and fsync its `forwarded` record and the call's F-08 taint and F-09 ratchet records before the call is forwarded. At boot, truncate a torn tail under the journal lock; reservations forwarded without a final outcome return as `NeedsReconcile`, keyed by their original (eid, rid), and count against their intent." *Applied*, with "reservations forwarded with no outcome, or with outcome unknown" in place of "without a final outcome", which could be read as excluding `unknown` (R1 restores both as `NeedsReconcile`).
  - **R1 (c) (2026-11-27): *applied 2026-11-27* at your request.** Replaced "and fsync its forwarded record and the call's F-08 taint records before the call is forwarded, and any F-09 ratchet rise before the reply that depends on it." with: "and write its forwarded record and the call's F-08 taint records to the journal before the call is forwarded; a syncer thread fsyncs them right behind, and a failed fsync makes the journal refuse every later append. Fsync any F-09 ratchet rise before the reply that depends on it. Fsync a boot record with the kernel's boot id when the PEP starts, and on SIGTERM or SIGINT make a fsynced stopped record the run's last; a run that ended on another kernel without one may have lost records, so start no episode until the operator's resume. Where no boot id can be read, fsync the forwarded and taint records before the call is forwarded." F-13's list of operator-only calls gains `resume`.
- **F-11/F-12, append:** "Before unlinking or binding, take an exclusive `File::try_lock` on `<socket>.lock`, opened with `O_NOFOLLOW | O_NONBLOCK` (from `nix::libc`, through `custom_flags`), created with `create_new` and set to exactly 0600, and checked by fstat (regular file, mode 0600, owner euid, `nlink` 1). Hold it for the listener's lifetime, and never remove the lock file." (Updated in step 5 with `O_NONBLOCK`, the exact mode and the never-remove rule.) *Applied* ("created if absent with create_new and then set to exactly 0600").
- **F-13, replace the second sentence; amended 2026-11-04 after RV4 #17 to name `release_unforwarded` and `settle`:** "Agent connection threads never hold `HostAuthority`; they send an episode's actor messages that cannot express approve, trusted input, end or abort. `approve_step_up`, `record_trusted_input` and `end_episode` run only for control-socket messages from the operator uid. No agent message changes a reservation: an agent disconnect releases one only before its point of forwarding, and after that point a reservation ends only through the broker's explicit outcome or an upstream timeout." (Corrected after RV3 B1: the 3 Nov wording, "abort outcomes come only from the upstream leg", contradicted P1's own rows.) At step 10, also replace "(until the Week 2 lockfile pins full argument schemas)" with the rule the strict schemas set. *Applied*, plus RV3 F9's rule after the first sentence: "Inside the actor, only the host-message handler takes &HostAuthority; the agent-message handler's signature never does." Without it, dropping "code reachable from the agent socket never receives HostAuthority" would lose F-13's compile-time boundary. The step 10 parenthetical is unchanged until step 10.
  - **Step 10 (2026-11-12): *applied 2026-11-13* at your request.** As proposed: replace F-13's last two sentences, from "Undeclared arguments not present" to "full argument schemas).", with: "Undeclared arguments, those not in the tool's pinned argument policy, are rejected at every depth for every tool, and every call's arguments must satisfy the tool's pinned strict schema (L1), whose leaves are exactly the policy's argument pointers." The code was already that strict: the read-only exception went in step 10 (§4, step 10 as built).
- **F-10 and F-13, `reconcile` (R-06 part 1): approved by the owner on 2026-12-25 ("approve R-06 part 1 as designed"), and applied that day in part 1's worktree at the owner's ask.** F-10 gains the bullet that starts "A NeedsReconcile reservation stays counted until the operator's `reconcile` ends it". F-13 names `reconcile` beside `resume`, and ends a payment left NeedsReconcile only through it, while its intent has no live episode.
- **F-16, replace:** "Only bytes built by `forward::tools_call_request` from the engine's canonical tool name and arguments, with a PEP-built `_meta`, are sent downstream; never the agent's wire bytes, id or `_meta`." *Applied.* Until step 7 it disagrees with `engine.rs`'s `canonical_request` doc and the engine test that step 7 inverts.
- **§1:** no change, because D1 closed as B.
- **F-04 (RV4 #21), applied 2026-11-04:** the `lenient-numbers` parenthetical now says the feature only widens the request profile, does not affect tool results, and is a test configuration.

## Out of scope (later weeks)
- **Week 3:**
  - the automaton;
  - SQLite persistence;
  - the Tokio runtime;
  - finding the payments and writes a crash lost (§5; `reconcile` itself was built 2026-12-25);
  - the PEP's own void request (§5);
  - deferred entity scopes.
- **Week 4:**
  - the AgentDojo benchmark;
  - the model-provider egress proxy (chosen in N1, built in Week 4);
  - step-up approvals longer than 45 s (P1).
- **Week 5:**
  - RAR and ID-JAG exchange;
  - the Txn-Token service and `tth`;
  - AuthZEN, AP2 and Stripe;
  - SPIFFE identities;
  - Vault;
  - SSE from real tool servers, read by the broker.
- **Deferred by this plan:**
  - the same-host process profile and gVisor (S1);
  - cgroup-eBPF, Landlock and Yama (N1);
  - hot lockfile reload (L1);
  - `destructive` and `code_exec` tools (L1);
  - `x-mcp-header` and `Mcp-Param-*` support (L1);
  - upstream `subscriptions/listen` streams; the PEP polls instead (L1);
  - `leaf_index` matches in `prov` (T1);
  - dynamic sinks (`clearance_lookup`) and `role_contracts` (L1).

## Risks
- **Schedule.** RV2 sized the 31 Oct draft at two to three weeks of work. This draft adopts RV2's four cuts and adds the journal and RV3's fixes, so it is still more than one week, and step 7 is most of it. The order puts the security foundations first (steps 3–6), so a slip delays Gate 1 rather than weakening it.
  - **Cut list (RV3 D6),** in the order to apply it if the schedule slips, least Gate 1 impact first:
    1. the MCP conformance suite in CI (step 9) becomes optional;
    2. J1 moves to Week 4: the agent-facing result bytes keep RFC 8785 rounding, and J1 (b) lands before Gate 2. Drift hashing keeps exact digits even then, through the definition profile, so #23 stays detected (RV4 #19, #13);
    3. if the journal's fixes (RV3 A1, A9, B5) cannot close in time, Gate 1 runs under R1 (b). Its four journal attacks are dropped and the risk is recorded. That leaves 57 attacks, so this cut uses four of G1's eleven-attack margin.
  - Week 3's SQLite store replaces the journal, so the journal is deliberately minimal.
- **User namespaces.** Under userns-remap or rootless Docker, uids are translated, so `require_peer` must compare uids as the PEP's user namespace sees them. The cross-namespace test showed this: a peer with uid 1000 appeared as uid 0 to a listener in a user namespace that maps 1000 to 0 (Appendix A). Test on the actual runtime (AP's Q2).
- **HTTP smuggling.** Only the strict parser stands between the agent and request smuggling. With one hop and F-16 forwarding only the PEP's own parse, a parser bug is a robustness failure rather than a bypass (RV3 A10), but it still blocks Gate 1, because the C-HTTP checks must pass.
- **A young MCP revision.** 2026-07-28 is three months old, and SDKs and servers may diverge from it, for example on the `subscriptions/listen` reply or on `resultType`. The spec itself is ambiguous on whether a server-closed subscription also needs `notifications/cancelled`; both SDKs misread a server that sends it (M1). The TypeScript SDK v2 still defaults to the 2025 handshake (D2). Re-check the Appendix A pages before Gate 1.
- **Restarts.**
  - Under R1 (a), a restart keeps budgets, taint and the ratchet, but voids every token, so the operator must start episodes again, each in a fresh agent container (E1).
  - Under R1 (b), a restart refunds every budget, forgets every `NeedsReconcile` and in-flight payment, forgets agent-write taint, and resets the confidentiality ratchet. That is an accepted Gate 1 risk, in those words.
- **R1 (c): an invariant moved to meet G4 (review R-06; your decision, 2026-11-27).** F-10 used to fsync each payment's `forwarded` record and each write's taint records before the call went on. R1 (c) writes them before the call but fsyncs them right behind it, because WSL2's fsync tail (p90 22 to 35 ms) made a 25 ms p99 impossible otherwise. This is a trade-off, not a fix.
  - **What can be lost.** Only a crash of the kernel, the VM or the host can lose anything; a crash or kill of the PEP cannot, because the page cache holds the records. What is lost is the records of the last interval before their fsync: usually milliseconds, up to the disk's slow flushes of about 100 ms. A payment that went out in that interval can come back with no `reserve` or `forwarded` record, so its intent's budget would not count it. An agent write's taint can be lost too, so the data it wrote would read as untainted.
  - **What keeps it closed.** The boot id and the `stopped` record do. A run that ended on another kernel without a clean stop holds every `start_episode` until the operator sends `resume`, having first checked that run's payments against the provider's own records, by F-07 key, and its writes against the tools. (Not against the broker's log, as this said until 2026-12-25: that log is never fsynced, so the same crash can take its last lines. R06-F1.) A failed fsync behind holds the same way, and so does a journal hole (R-01, kept as `<journal>.hole-N`). Where no boot id can be read, both records are fsynced before forwarding, as before.
  - **Residual risk.** The hold is only as good as the operator's check, and no tool does that check yet: `reconcile` ends a payment the journal shows as unresolved, and finds none that it lost. An operator who resumes without checking can let an intent pay past its budget, once per lost payment, and can launder the writes made in that interval. The risk is retired by an automatic check against a durable broker log and the provider (§5, Week 3), or by fsyncing before forwarding again on hardware whose flush tail fits G4.
- **Step-up timeouts.** Approvals that take longer than 45 s fail in Week 2, because the step-up wait plus the upstream call must stay under the TypeScript SDK's 60 s (P1).
- **Journal throughput.** One fsync per call, with group commit, puts disk latency on the payment and write path. G4 measures it (O1). The fallback named here is now built: `sync_data` on a preallocated journal file (R1), which took the wait from 3.1 to 1.2 ms, with the `reserve` and outcome records queued, so a payment waits for one commit. A faster disk is what remains, never skipping the fsync. A larger group-commit window would raise each commit's latency instead (RV4 #15). The disk under a WSL2 VM can still stall: see O1's results.
- **Result fidelity.** JavaScript agents round big integers themselves, whatever J1 decides, and NFD strings cannot round-trip through the PEP (F-05).
- **The seccomp profile.** Blocking non-`AF_UNIX` sockets may break an SDK, or a library in the PEP's image, that opens an inet socket at start-up. The profile returns `EAFNOSUPPORT`, so such failures are visible.
- **Kernel drift.** CI's runner kernel (7.0, azure) is newer than this machine's (6.18.54) (Q1). Tests branch on version and record `uname -r`. `ubuntu-latest` moves to Ubuntu 26.04 in November 2026 [99]. CI pins `ubuntu-24.04`, so a kernel change there is a deliberate edit.
- **Young crates.**
  - p256 0.14.0 (2026-07) and crypto-bigint 0.7.x are recent.
  - p256's docs say its arithmetic was never independently audited.
  - That matters more for signing Call Proofs, where the secret key is used, than for verification.
  - Sign and verify take about 0.57 ms each on this machine, slower than RV's 0.34 ms. A1 keeps that cost off a shared thread.
- **OneDrive.** A credential created anywhere under the repo would sync to the cloud (§4).

## Appendix A. Verification notes (2026-10-31, re-checked 2026-11-03)
**Repo at `bb25e27`:**

| Claim | Evidence |
|---|---|
| `MAX_IN_FLIGHT` is 64 | `src/engine.rs:43` |
| Agents see only two codes | `src/engine.rs:271` (`to_agent_code`) |
| Four effect classes | `src/engine.rs:645` (`EffectClass`) |
| Two entity kinds; eight argument roles | `src/engine.rs:658` (`EntityKind`); `src/engine.rs:667-684` (`ArgRole`) |
| `AmountBinding` has five fields; trusted result pointers sit under `/structuredContent/` | `src/engine.rs:698-709`; `src/engine.rs:24` |
| `ToolPolicy` pins `output_label`, `trusted_fields` and result limits | `src/engine.rs:729-737` |
| `SeqPolicy` is a `PepEngine::new` parameter, apart from the intent and the pins | `src/engine.rs:1270-1275` |
| The test config sets `per_entity_max_uses: 2`; `pay_invoice` has a `Data` `/memo` | `src/engine.rs:2927`; `src/engine.rs:2817` |
| The label store is in memory | `src/engine.rs:585` (`InMemoryLabelStore`) |
| `Reservation` stores its entity | `src/engine.rs:873-890` |
| `HostAuthority` is claimed once and cannot be cloned | `src/engine.rs:1115-1131` |
| `Allowed` and `PendingApproval` carry `canonical_request` | `src/engine.rs:1068-1096` |
| `record_result_raw` never reads `resultType` | `src/engine.rs:1305` |
| `approve_step_up` takes only the reservation id | `src/engine.rs:1439` |
| `canonical_request` is the whole agent request | `src/engine.rs:1585` |
| `commit` leaves `in_flight` | `src/engine.rs:1766-1790` |
| `abort` removes `in_flight` | `src/engine.rs:1834` |
| `g_canon` allows only `name`, `arguments` and `_meta` in params, and checks only the reserved prefix in `_meta` | `src/engine.rs:2180-2202` |
| The reserved-prefix rule | `src/engine.rs:2225` (`is_reserved_meta`) |
| `g_budget` | `src/engine.rs:2425-2485` |
| `g_stepup` uses only the intent's threshold | `src/engine.rs:2545` |
| `witness_prov` yields at most two hashes (amount, currency) | `src/engine.rs:2550` |
| The agent's `_meta` is forwarded, the Episode Token included: `is_reserved_meta` exempts `dev.pep-sidecar/episode`, and a test asserts the token appears in `canonical_request` (corrected after RV3 C1) | `src/engine.rs:2225-2227`; `src/engine.rs:4754-4761` (test) |
| `require_peer_uid` checks the uid only | `src/peercred.rs:177` |
| `bind_safe_listener` | `src/peercred.rs:204` |
| The probe's two gaps, which a lock would close | `src/peercred.rs:307-318` |
| The socket must carry the parent's group | `src/peercred.rs:335` (`verify_bound`) |
| The request profile caps 8,192 values | `src/jcs.rs:22` |
| Number modes and parse profiles; results use `EcmaAny` | `src/jcs.rs:173-225` |
| F-13 contains "until the Week 2 lockfile pins full argument schemas" in the repo copy | `CLAUDE.md:85` (re-checked 2026-11-03) |
| `print_stdout`, `print_stderr` and `exit` are denied | `Cargo.toml`, `[lints.clippy]` |
| No dev-dependencies, so `cargo tree` sees no test-only getrandom | `Cargo.toml` |
| Allowed licences are MIT, Apache-2.0 and Unicode-3.0; `multiple-versions` and `yanked` are denied | `deny.toml` |
| SPEC.md and CLAUDE.md are CRLF; WEEK1_PLAN.md and this plan are LF; there is no `.gitattributes` | `file`, and a CRLF count |

**Dependencies:**
- **nix 0.31.3:**
  - `sockopt::PeerPidfd` is at `src/sys/socket/sockopt.rs:687`, and there is no `SO_PASSRIGHTS` sockopt;
  - `OFlag` requires the `fs` or `term` feature, or `fanotify` on Linux (the cfg is at `src/fcntl.rs:111-115`, corrected after RV3 F11), but `O_NOFOLLOW` does not need it: nix re-exports libc unconditionally (`src/lib.rs:107`, `pub use libc;`), so `nix::libc::O_NOFOLLOW` works with std's `custom_flags`.
- **base64 0.23.1:** `URL_SAFE_NO_PAD` uses the `NO_PAD` config, which decodes with `DecodePaddingMode::RequireNone` (`src/engine/general_purpose/mod.rs:499-501`) and "does not allow trailing bits when decoding" (its doc).
- **p256 0.14.0 [78]:**
  - `default` = `arithmetic`, `ecdsa`, `pem`, `precomputed-tables` and `std`;
  - `std` enables `getrandom`;
  - `ecdsa` = `arithmetic`, `ecdsa-core/algorithm` and `sha256`.
- **elliptic-curve 0.14.3 [79]:** `getrandom` comes only through its own feature.

**p256 probe** (2026-11-03, a scratch crate outside the repo, `features = ["ecdsa"]`, `default-features = false`, built on both 1.97.1 and 1.99.1; it confirms RV2's build):
- `VerifyingKey::from_sec1_bytes`, `Signature::from_slice`, `Signature::from_der` and `Verifier::verify` all compile and work. ecdsa's `der` support comes with that one feature.
- An off-curve point is rejected.
- `verify` accepts the high-S RFC 6979 A.2.5 signature (P-256, SHA-256, "sample").
- `SigningKey` reproduces that signature exactly, high-S as it comes, and `normalize_s` changes it.
- The tree adds 23 crates to the repo's lock, as RV counted: crypto-bigint 0.7.10 and ctutils 0.4.8 (RV said 0.4.7), with no getrandom.
- The only new licence is `subtle`'s BSD-3-Clause. `ff` and `group` declare `MIT/Apache-2.0`.
- Every new crate that declares a rust-version declares ≤ 1.87. (Corrected in step 3: subtle 2.6.1 declares none.)
- Mean sign and verify times on an AMD Ryzen 3 5300U, release: 0.57 ms and 0.56 ms on 1.97.1; 0.50 ms and 0.45 ms on 1.99.1.
- `cargo tree -i getrandom --target all` exits 101 when nothing matches. The fail-closed form in step 3 finds 0 `getrandom` lines.
- `cargo deny check` with the repo's `deny.toml`:
  - `subtle`'s BSD-3-Clause is the only rejection;
  - with BSD-3-Clause allowed, advisories, bans, licences and sources all pass, and `ff` and `group`'s slash syntax raises no warning;
  - the one warning is the probe's unused Unicode-3.0 allowance, which the real tree uses.

**Second pass (2026-11-03): RV2's external claims.** The fetch proxy refuses blog.rust-lang.org and github.com pages, so the Rust facts come from `RELEASES.md` on raw.githubusercontent.com [87] and from the GitHub REST API's issue and pull records. The Rust 1.98.1 post was found by search only [97]. The quotes came through a fetch tool that processes pages, so re-check exact wording on the live page before quoting it elsewhere.

| Claim | Verdict | Evidence |
|---|---|---|
| MCP: an absent `resultType` is treated as `complete` for earlier-revision servers | Confirmed, as a client MUST: "For backward compatibility with servers implementing earlier protocol versions, which do not include `resultType`, clients **MUST** treat an absent `resultType` as `"complete"`." Changelog item 8 says the same, and calls the field required | [67]; [66] |
| MCP: servers MUST rate-limit tool calls | Confirmed: "Servers **MUST**: Validate all tool inputs; Implement proper access controls; Rate limit tool invocations; Sanitize tool outputs". Clients SHOULD "Implement timeouts for tool calls" | [70], Security Considerations |
| undici's 300 s defaults | Confirmed. `headersTimeout`: "waits to receive the complete HTTP headers", default `300e3`. `bodyTimeout`: "Monitors the time between consecutive body chunks", default `300e3`. Node's `fetch` uses the global dispatcher, which is `new Agent()` with no options, and Agent passes its options through to its clients | [95] (undici `main`; a given Node release bundles its own undici version) |
| Python SDK: a 300 s read timeout | Confirmed as the default, not just an example. `MCP_DEFAULT_TIMEOUT = 30.0` and `MCP_DEFAULT_SSE_READ_TIMEOUT = 300.0` build `httpx2.Timeout(30.0, read=300.0)` when no client is passed. `ClientSession(read_timeout_seconds=None)` | [26]; [96] |
| TypeScript SDK: a 60 s request timeout | Confirmed for v1 1.32.2: `export const DEFAULT_REQUEST_TIMEOUT_MSEC = 60000;` and `const timeout = options?.timeout ?? DEFAULT_REQUEST_TIMEOUT_MSEC;`. Confirmed for v2 (`@modelcontextprotocol/client` 2.4.0, whose bundle inlines the protocol layer): `const DEFAULT_REQUEST_TIMEOUT_MSEC = 6e4;`. The v2 source at tag `@modelcontextprotocol/client@2.4.0` has `export const DEFAULT_REQUEST_TIMEOUT_MSEC = 60_000;` and, in `_requestWithSchemaViaCodec`, `const timeout = options?.timeout ?? DEFAULT_REQUEST_TIMEOUT_MSEC;` (third pass). `resetTimeoutOnProgress` defaults to false | [93]; [94]; [103] |
| httpx2 Unix sockets | The docs show `uds` on the synchronous `HTTPTransport` only. The 2.16.0 source settles the async side: `AsyncHTTPTransport` takes an optional `uds` path and passes it to httpcore2, which calls `connect_unix_socket`. `uds` is ignored when a proxy applies. It connects live (the SDK run below) | [92]; [102] |
| Rust 1.98.1 and 1.99.1 provenance | Traced. See the D1 table | [87]–[91] |

**FFI `bool` test** (rust-lang/rust#163911's reproducer, `--crate-type=cdylib -C opt-level=3 --target x86_64-unknown-linux-gnu`):

| Toolchain (LLVM) | LLVM IR | x86_64 assembly |
|---|---|---|
| 1.97.0 (22.1.6) | `define noundef zeroext i1` | `movl %edi, %eax; andb $1, %al; retq` |
| 1.97.1 (22.1.6) | `define noundef zeroext i1` | `movl %edi, %eax; andb $1, %al; retq` |
| 1.99.1 (23.1.1, fixed) | `define noundef zeroext i1` | `movl %edi, %eax; andb $1, %al; retq` |
| 1.99.0, per the issue (not installed here) | `noundef i1` | `movl %edi, %eax; retq` |

**Third pass (2026-11-03): the items still open after the second pass.**

*p256 with a prehash ≥ n.* Rust 1.97.1, with `PrehashSigner` and `PrehashVerifier` and the RFC 6979 A.2.5 key. It was checked against an independent pure-Python P-256 ECDSA and RFC 6979 implementation, which first reproduces A.2.5 exactly.

| Prehash e | z = e mod n | p256's deterministic signature equals Python's RFC 6979 | sign(e) = sign(e mod n) | Each accepts the other's signatures |
|---|---|---|---|---|
| SHA-256("sample") (control) | e | Yes | Yes | Yes |
| n − 1 (control) | n − 1 | Yes | Yes | Yes |
| n | 0 | Yes | Yes | Yes |
| n + 1 | 1 | Yes | Yes | Yes |
| 2^256 − 1 | 2^256 − 1 − n | Yes | Yes | Yes |

"Each accepts the other's" means Python verified p256's deterministic signature, and p256's `verify_prehash` accepted a Python signature made with a random k.

*`SO_PEERPIDFD` on this kernel* (6.18.54.1-microsoft-standard-WSL2). A Python listener reads `getsockopt(SOL_SOCKET, 77)`, `/proc/self/fdinfo` and `PIDFD_GET_INFO` (with the 64-byte v0 struct). For the "peer not visible" column, the listener runs in a new PID namespace inside a user namespace, through `unshare`, so it cannot see the peer, as in Compose.

| | Same namespace | Peer not visible (the Compose case) |
|---|---|---|
| `SO_PEERCRED` pid | The peer's pid | 0 |
| `SO_PEERPIDFD` while the peer lives | A pidfd; fdinfo `Pid:` is the peer's pid | A pidfd; fdinfo `Pid: 0` |
| `PIDFD_GET_INFO` while the peer lives | Succeeds, with the cgroup id | `EREMOTE` |
| The held pidfd after the peer is reaped | fdinfo `Pid: -1`; `PIDFD_GET_INFO` gives `ESRCH` | fdinfo `Pid: -1`; `PIDFD_GET_INFO` gives `EREMOTE` |
| A new `SO_PEERPIDFD` call after the reap | A stale pidfd (`Pid: -1`), no error | A stale pidfd (`Pid: -1`), no error |

The cross-namespace listener saw the peer's uid 1000 as 0, because its user namespace maps 1000 to 0.

*Web checks* (with the same fetch caveat as the second pass):

| Claim | Verdict | Evidence |
|---|---|---|
| `SO_PEERCGROUPID` in mainline | Absent. The uapi header at 7.4-rc1 ends at `SO_PEERPIDFD_THREAD` (87) | [98] |
| CI runner kernels | `ubuntu-24.04`: 7.0.0-1017-azure (image 20261026.354.1). `ubuntu-22.04`: 6.8.0-1070-azure. `ubuntu-26.04`: 7.0.0-1017-azure. `ubuntu-latest` moves to 26.04 in November 2026 | [99] |
| The `subscriptions/listen` reply | The acknowledgement comes first, with unsupported types omitted, then a completion result with `resultType: "complete"` and the subscription id. A `notifications/cancelled` MUST in cancellation.md conflicts with this | [73]; [71] |
| An MCP conformance suite | It exists (`modelcontextprotocol/conformance`), covers 2026-07-28, and checks every wire message against the schema. Its scenario index has no `subscriptions/listen` scenario | [100] |
| Invariant Labs' shadowing | Cross-server description injection, not a name collision | [101] |
| httpx2 async Unix sockets | Supported in the 2.16.0 source; ignored when a proxy applies | [102] |
| The TypeScript SDK v2 line that applies the default | Verbatim at tag `@modelcontextprotocol/client@2.4.0` | [103] |

Not done: `cargo deny` on a scratch copy of the repo with p256 added. The command was refused here, so step 3 runs it.

**Source re-check (2026-11-03): sources [1]–[65].** Each was checked to see that it resolves, and that it supports what the plan, or AP's facts that the plan carries, uses it for. Where a host was refused, a fallback was used: the GitHub REST API for issues and pull requests, the crates.io API, the crate's README, and OSV.

| Result | Sources |
|---|---|
| Resolves and supports its claim | [1] (with the two notes below), [2], [4]–[19], [23]–[30], [32]–[43], [45]–[50], [52]–[55], [57]–[64]. Most GitHub items are small projects' own issues and PRs: they show what others met, not independent proof |
| Supports, through a fallback | [20] (socket.dev refused; p256's README says "has never been independently audited"); [21] (crates.io page empty; the API gives 0.14.0, 2026-07-03); [44] (vulners refused; the OSV record gives "fixed 0.7.6") |
| Supports in part | [3]: `-1` means reaped, with no task attached, not just exited. The page is also a snapshot from before the EREMOTE change. [56]: names the 6.18.14 and 6.19.10 backports, but the LTP patch itself was contested and not shown merged. [51]: a fork of [50]'s repo, last pushed in 2022, so [50] is the one to cite |
| Does not support the claim | [22]: it supports the advisory floor, but never mentions the 1.87 MSRV, so D1 now cites [23][104]. [31]: the commit changes `ESRCH` to `ENODATA` for an unconnected or non-AF_UNIX socket, and says nothing of reaped peers. Q1's errno list is corrected |
| Unreachable | [65], an old "[PATCH 0/8] Support unix domain sockets across namespaces" thread. No mirror reachable here holds it, and the plan does not rely on it |

Notes that changed or sharpened the plan:
- **[1]:** the spec never names batches; it requires a single request or notification per body. The 405 for GET or DELETE is a SHOULD. D2 is reworded.
- **RUSTSEC-2026-0385:** patched in ≥ 0.4.4, not 0.4.5. The 0.4.5 floor comes from crypto-bigint 0.7.6's `^0.4.5` [18][105].
- **crypto-bigint 0.7.x on crates.io:** 0.7.0–0.7.8 are yanked, and 0.7.6–0.7.8 are patched releases that were yanked for an unrelated semver break. 0.7.9 and 0.7.10 are the only usable ones, and both declare rust-version 1.87 [104]. p256 0.14.0 itself declares 1.85.
- **jsonwebtoken:** 11.1.0, the latest, still depends on p256 `^0.13.2`, optionally, through `rust_crypto` [52].
- **[5]:** systemd closed #43807 as "Not feasible". Its PR #43829, which would have admitted foreign-namespace peers as "nobody", was not merged.
- **[55]:** a patch proposed in October 2026 extends `EREMOTE` to the other pidfd ioctls for targets outside the caller's namespace.

**SDK runs (2026-11-03), part 1: the MCP Python SDK 2.3.0 over a Unix socket.**
- **Setup:**
  - a scratch virtualenv with `mcp` 2.3.0, `httpx2` 2.16.0, `httpcore2` 2.16.0 and `anyio` 4.16.0;
  - the client was `httpx2.AsyncClient(transport=httpx2.AsyncHTTPTransport(uds=…), trust_env=False, timeout=httpx2.Timeout(30.0, read=300.0))`, passed to `streamable_http_client(…, http_client=…)` and then `Client(…)`;
  - the server was a standard-library stand-in for the PEP's endpoint, answering as M1's router specifies. It logged every request and checked M1's header and `_meta` rules without rejecting anything.
- **Sequence:** `server/discover`, `tools/list`, `tools/call`, then `subscriptions/listen`. There was no GET, no DELETE, and no initialize handshake. The listen request's JSON-RPC id was the string `"listen-1"`, so the PEP must accept string ids.
- **Headers** on every request:
  - `Accept: application/json, text/event-stream`, `MCP-Protocol-Version: 2026-07-28` and `Mcp-Method`;
  - `Mcp-Name` on `tools/call`;
  - no `Origin`.
- **`_meta`** on every request, `server/discover` included: `protocolVersion` `2026-07-28`, `clientCapabilities: {}` and `clientInfo`. None of M1's checks fired.
- **`subscriptions/listen`:**

  | Variant | Outcome |
  |---|---|
  | Acknowledgement (empty filter), then the completion result | Accepted: `honored` was `{}`, iteration ended gracefully, and no re-listen came in the next 2 s. The SDK's own docs say "There is no replay and no automatic re-listen" |
  | Acknowledgement, then `notifications/cancelled`, then the completion result | `SubscriptionLost`: "ended without the server's graceful close; re-listen and refetch" |

- **Other results:** the SDK also accepted a discover result with no `serverInfo` field.
- **The Episode Token** (`py-token-plain-202`, added after RV3 E1). The client used `httpx2.AsyncClient(headers={"Pep-Episode": …})`, and `meta=` on `list_tools` and `call_tool`. The stand-in saw the header on all four requests, and `_meta` on `tools/list` and `tools/call`, beside the SDK's own keys. `Client.listen()` takes no `meta`.

**SDK runs, part 2: the MCP TypeScript SDK 2.4.0 over a Unix socket.**
- **Setup:**
  - Node 24.22.2, `@modelcontextprotocol/client` 2.4.0 (with `@modelcontextprotocol/core` 2.4.0) and `undici` 8.12.3;
  - the client was `StreamableHTTPClientTransport(url, { fetch })`, where `fetch` is undici's `fetch` with `dispatcher: new Agent({ connect: { socketPath } })`;
  - the server was the same stand-in, with two extra modes. One answers notification POSTs with 400. The other holds a subscription open for 5 s;
  - a tool, `slow`, answers after 3 s.

| Scenario | Outcome |
|---|---|
| Default options (no `versionNegotiation`) | The client sent a 2025 `initialize` with no `MCP-Protocol-Version` header, no `Mcp-Method` and no `_meta`. It got 404 and -32601, and `connect()` failed with `CLIENT_HTTP_NOT_IMPLEMENTED` |
| Pinned to `2026-07-28` | `server/discover` (id `"server-discover-probe-1"`), then `tools/list`, `tools/call` and `subscriptions/listen` (id `"listen:0"`), all over the socket. Every request carried `Accept: application/json, text/event-stream`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` on `tools/call`, and `_meta` with `protocolVersion`, `clientCapabilities: {}` and `clientInfo`. None of M1's checks fired |
| `subscriptions/listen`, acknowledgement then completion | `honoredFilter` was `{}`, and `closed` resolved `'graceful'`. No re-listen came in the next 2 s |
| `subscriptions/listen`, with `notifications/cancelled` before the completion | `closed` resolved `'remote'` (an unexpected disconnect). In some runs `onerror` also reported "Received a response for an unknown message ID" for the completion result; whether it does depends on timing |
| The Episode Token (`token`, added after RV3 E1) | With `requestInit: { headers: { 'Pep-Episode': … } }`, and `_meta` in the `listTools` and `callTool` params, the stand-in saw the header on all four requests, the `server/discover` probe included, and `_meta` on `tools/list` and `tools/call`. `listen()` takes no `_meta`. No `Pep-Episode`/`_meta` mismatch occurred |
| A `tools/call` with a 1 s timeout against `slow` | `REQUEST_TIMEOUT`. The client aborted its HTTP request and sent no `notifications/cancelled`. The next call worked |
| `listChanged` configured | No subscription was auto-opened, because the PEP advertises no list-changed capability |
| The client closes an open subscription itself | It POSTs `notifications/cancelled` `{"requestId": "listen:0"}` with `MCP-Protocol-Version` but no `Mcp-Method`. Answered with 202: clean. Answered with 400: `onerror` fires ("Error POSTing to endpoint"), but `close()` resolves, `closed` is `'local'`, and later calls work |
| Node's built-in `fetch` with the undici 8.12.3 `Agent` | Failed. The saved cause chain is `TypeError: fetch failed <- UND_ERR_INVALID_ARG: invalid onRequestStart method` (RV3 E3: the 3 Nov results did not show the cause). Node 24.22.2 bundles undici 7.30.1 |

The stand-in, the clients and their pinned SDKs are in `spikes/d2-transport/`, and its `run.sh` reproduces all 11 scenarios. The original logs were lost with the session scratchpad. The spike's `results/` come from a `run.sh` run on 2026-11-03 at 12:49 UTC, after RV3's additions, which matched every outcome above. Step 7's tests should rebuild the same checks against the real PEP.

**RV3's code claims, verified 2026-11-03 before folding in:**
- `next_reservation_id: 1` per engine (engine.rs:1023), and `reservations.insert` replaces an entry with the same id (engine.rs:1637);
- the F-07 key is built from `self.state.intent.episode_id` (engine.rs:1475-1479, 1665-1668);
- `context_conf` starts at `Confidentiality::Public` (engine.rs:1016), and `g_label` compares it with the sink's clearance (engine.rs:2517-2530);
- `approve_step_up` only sets the state to `Held` (engine.rs:1439-1455);
- `apply` calls `record` once per taint index (engine.rs:1617-1619);
- `abort` never lowers `calls` (engine.rs:1792-1835);
- `canonical_call_id` accepts strings and safe integers (engine.rs:1989-1999), and `DuplicateCallId` spans the episode (engine.rs:2208);
- `MAX_RECORDS` is 256 (engine.rs:26, checked at 1316);
- `RESERVED_TOOL_PREFIX` is `pep/` (engine.rs:61);
- `full_backlog_counts_as_live` is `#[ignore]`d (peercred.rs:575), and ci.yml's `ignored-tests` job raises `ulimit` for it;
- `lenient-numbers` switches the request profile to `EcmaSafe` (jcs.rs:29-32).

**Week 1 verified plan:** "pep-sidecar Week 1_ Verified Plan and Partial Rust Code for JCS, Policy Engine and Peer Credentials" is on the author's machine, outside this repo and its parent folder. Its "Appendix: Gate 1 containment testbed (outline)" (lines 231–245) lists:
- TCP egress from uid 20001;
- UDP/53 and DoH;
- IPv6;
- raw and packet sockets;
- a different-uid connect;
- ptrace and `/proc/<pep>/mem`;
- a planted symlink;
- the cgroup-eBPF `connect4` hook.

**Five-Track report** (parent folder), by line:

| Lines | Content |
|---|---|
| 41 | nftables plus cgroup-eBPF |
| 197 | The resource server checks "that `release_epoch` is at or above its minimum" |
| 518–524 | Tier-1 containment (seccomp, Landlock, Yama); gVisor optional |
| 538 | Agent seccomp profile; `runsc` optional |
| 568 | The cgroup `connect4` hook |
| 616–658 (§3.6) | `start_episode`; the 30-minute idle timeout; dedupe on (eid, action_digest, idempotency_key); the upstream strips the Episode Token |
| 670–707 (§4.2) | Lockfile fields; 2 of 3 signers; six effect classes; `pepctl lock` |
| 678 | `min_accepted_epoch` 40 beside `release_epoch` 42 |
| 684 | Roles `authority_entity`, `amount`, `free_text` |
| 686 | `amount_binding` with three fields (`lookup_tool`, `from_arg`, `value_pointer`), and no `/structuredContent/` |
| 689 | A dynamic sink with `clearance_lookup` |
| 866–867 | Week 1 nftables and eBPF; Week 2 lockfile scan, sign and enforce, and a Vault broker |
| 875 | "zero bypasses in at least 50 attempts per profile" |

**External sources, fetched 2026-10-31:**

| Source | What it says |
|---|---|
| MCP pages [1][66]–[73] | As used in M1, M2, P1 and D2 |
| rfc8725bis-10 [74] | Dated 2026-08-21 |
| wimse-wpt-02 [75] | Dated 2026-08-27 |
| rust-lang/rust#159317 [76] | Milestone 1.99.0, merged 2026-07-27 |
| rust-lang/rust#163917 [77] | Milestone 1.99.1. Review comment: "the emitted LLVM IR returns to what was emitted in 1.98" |
| The Rust 1.99.1 post [6] | Three regressions "from prior releases", with no version named |
| The Compose reference [80] | File-secret `uid`, `gid` and `mode` are silently ignored; `network_mode` excludes `networks`; `volume.nocopy` |
| The Python SDK v2 transports page [26] | httpx2; no Unix-socket mention; custom transports allowed |

**RV4 checks (2026-11-04).**
- *Engine claims*, re-checked against `src/` before the fixes: `one_lookup_funds_one_payment` asserted two `Held` payments on one invoice as correct; `abort` takes `&HostAuthority` and accepts any `Held` reservation, with no forwarded state; `MAX_RECORDS` was checked only in `record_result_raw`, after the guards; and `lenient-numbers` changes only `REQUEST_NUMBERS` (`src/jcs.rs:29-32`). #1 and #18 are fixed in `fc3b620`.
- *This machine's kernel* (6.18.54.1-microsoft-standard-WSL2): `CONFIG_IA32_EMULATION=y`, `CONFIG_X86_X32_ABI=y`, `CONFIG_VSOCKETS=y` and `CONFIG_HYPERV_VSOCKETS=y`; `/dev/vsock` is mode 0666 and `hv_sock` is loaded; Yama is built in with `ptrace_scope` 1. So RV4 #6's 32-bit and vsock routes exist here, and the x32 ABI is a third one.
- *RV4's container checks of steps 4 and 5* (on §4's tmpfs volume, with that day's `bind_safe_listener` and a prototype lock): the volume is accepted; the peer shows pid 0, with `Pid: 0` while it lives and `Pid: -1` after it exits; gid 20009 is visible; a second instance gets `WouldBlock`; and the agent gets `EACCES` both on the lock file and when planting a file.
- *CI* (`ubuntu-24.04`, kernel 7.0.0-1017-azure): every Week 2 branch's run passed on 2026-11-04, the root-only tests and the cross-namespace test included, once `9459802` let that test run as root.

## Appendix B. To re-confirm

| Item | Why it is open | Settled at |
|---|---|---|
| Engines copying an image directory's owner and mode into an empty volume (RV, from moby [84][85]); `*-state` volumes taking the image's owner | Settled 2026-11-05 on Docker 29.9.2: the state volumes take the image directory's owner and mode, and the `nocopy` tmpfs volumes keep their `driver_opts` (§4, as built) | Step 8 (done) |
| Source [65] | No reachable mirror; the plan does not rely on it | — |

Settled in step 9 (2026-11-06) and removed from this table: whether the MCP conformance suite can run against the PEP. It can, through the bridge, and most scenarios do need fixture tools, so 77 of its 178 checks are listed with reasons (step 9, as built).

Settled in step 3 (2026-11-03) and removed from this table: `cargo deny` on the real tree with p256. The tree adds the probe's 23 crates exactly; with BSD-3-Clause allowed it passes with no warnings, and before that only `subtle` is rejected (`reports/Week2 crypto crate check.md`).

Settled on 2026-11-03 and removed from this table (Appendix A):
- the 31 Oct draft's row "`VerifyingKey::from_sec1_bytes` with only `["ecdsa"]`", by RV2's build and the probe;
- the client timeouts of undici, the Python SDK and the TypeScript SDK (v1 and v2);
- MCP's absent-`resultType` rule and its server rate-limit MUST;
- where the 1.98.1 and 1.99.1 regressions came from, with the FFI `bool` one tested on 1.97.1;
- p256 with a prehash ≥ n, against an independent implementation;
- the TypeScript SDK v2 line that applies the 60 s default;
- pidfd behaviour on this kernel, and CI's runner kernel;
- `SO_PEERCGROUPID`'s absence from mainline;
- the Invariant Labs taxonomy, which corrected mutation #12;
- the `subscriptions/listen` reply shape, and the existence of a conformance suite;
- sources [1]–[64], which led to corrections in D1, D2, Q1 and step 3;
- both SDKs over a Unix socket, and their handling of the `subscriptions/listen` reply and of client notifications, all run against a stand-in for the PEP. This closes the D2 spike.

## Appendix C. Corrections and disposition
**Step numbers.** The 31 Oct draft's steps map to this draft's as follows:

| 31 Oct draft | This draft |
|---|---|
| 1, 2 | 1, 2 |
| 3 (binary) | 7 |
| 4, 4b (Compose, nftables) | 8, 8b |
| 5 (kit) | 9 |
| 6 (p256) | 3 |
| 7 (pidfd) | 4 |
| 8 (lock file) | 5 |
| 9 (tokens) | 6 |
| 10 (lockfile) | 10 |
| 11 (`prov`) | Folded into 6 |
| 12 (Gate 1) | 11 |

**Corrections:**
- **AP:**
  - D1's case for option A: the 1.99.1 fix doesn't apply to 1.97.1.
  - uids 10001/10002 and directory mode 0750: they fail `verify_bound`'s group check, and SPEC uses 20001–20003.
  - `subscriptions/listen` → 404: it must be acknowledged.
  - `cargo audit`: redundant with `cargo deny`.
  - C-EPI "wrong `aud`": the Episode Token has no `aud`.
  - The C-UID gid test, with no gid check in the code.
  - "Repo files not reachable": all were checked for this plan.
- **MG:**
  - "eBPF isn't in any doc": see Five-Track lines 41, 518, 568 and 866, and the Week 1 verified plan's testbed appendix.
  - The "0700, operator uid" control socket: it contradicts itself (H1).
  - "engine.rs:836": the pass-through is `is_reserved_meta`, at line 2225.
  - "Anything else → 404": it breaks `server/discover` (a MUST) and `subscriptions/listen`.
  - nix `fs` + `Flock`: replaced by std `File::try_lock`.
- **RV: both corrections in the 31 Oct draft are withdrawn.**
  - **The F-13 phrase.** Each review was right about its own copy. The repo's `CLAUDE.md:85` contains "(until the Week 2 lockfile pins full argument schemas)" (re-checked 2026-11-03). The project copy that RV and RV2 read lacks it, so that copy is stale and needs re-uploading. WEEK2_PLAN.md is also uploaded to the project twice.
  - **The Week 1 testbed list.** It is in "pep-sidecar Week 1_ Verified Plan and Partial Rust Code…", whose "Appendix: Gate 1 containment testbed (outline)" lists every test RV cited, plus the cgroup-eBPF `connect4` hook (Appendix A). The 31 Oct draft searched only the parent folder.
- **This plan's own 31 Oct claims, corrected by RV2:**
  - **D1:** it called 1.97.1 "safe". The evidence covers one of 1.99.1's three fixes, so now it says that no fix released after 1.97.1 is known to apply to it.
  - **The TL;DR** called D1 settled while §1 had every decision OPEN.
  - **Step 8 (now 5):** it said `O_NOFOLLOW` would need nix's `fs` feature. It doesn't, and step 5 now uses it.
  - **Appendix A's nix row:** `OFlag` is not needed for `O_NOFOLLOW`.
  - **Appendix B, row 2:** settled.
  - **Contradictions:**
    - M1 gave -32602 for a wrong `protocolVersion`;
    - the router omitted `ttlMs` and `resultType`;
    - C-NET tested a PEP network address that N1 (a) removes;
    - C-JSON tested `canonical_request`, which §2a removes;
    - O1 measured the PEP alone;
    - §6 proposed no SPEC change for Q1.
- **Corrected by the 2026-11-03 checks (Appendix A):**
  - **Mutation #12** called a name collision "shadowing", a label carried from AP and RV. Invariant Labs' shadowing is cross-server description injection, so it is now #25, and #12 is named a name collision.
  - **Q1** said CI runners use older kernels than this machine. CI's `ubuntu-24.04` runner uses 7.0, which is newer.
  - **Q1's `SO_PEERCGROUPID`** was "unverified"; it is absent from mainline at 7.4-rc1.
  - **Q1's errno list** said `EINVAL` or `ESRCH` means a reaped peer. Its only source, [31], covers `ENODATA` for an unconnected socket. The list now rejects any other errno without naming a cause.
  - **Step 3's ctutils floor** said the advisory patches ≥ 0.4.5. The advisory says ≥ 0.4.4; 0.4.5 is crypto-bigint's own requirement.
  - **D1's MSRV citation** used [22], which never mentions the MSRV.
  - **D2** called the 405 for GET or DELETE a rule; it is a SHOULD.
  - **U1** answered every notification POST with 400. The TypeScript SDK posts `notifications/cancelled` when it closes a subscription, and a 400 surfaces there as a client error. That one notification now gets 202 and is ignored, and C-OUT gains an attack test proving it never releases a reservation.
- **Corrected by RV3 (2026-11-03), each verified against `src/` first (Appendix A):**
  - **The Context row** said only `_meta` members outside `dev.pep-sidecar/` are forwarded. The Episode Token is forwarded too, and a test asserts it (C1).
  - **J1** presented §2a's proposed return value of `record_result_raw` as current behaviour (C2).
  - **D2's consequence** said string ids were new. `tools/call` already accepts them (C3).
  - **D2's closure** claimed the spike sent "every header and `_meta` field M1 checks", but no token had been attached. The token runs now show both carriers (E1). SPEC §1's sentence was tightened (E2), and the global-fetch error's cause is now saved (E3).
  - **P1 and the proposed F-13 wording** said outcomes come only from upstream, which contradicted P1's own rows (B1).
  - **G1's count of 62 attacks** included 24 tests that cannot reveal a bypass (A10).
  - **G3** listed replays an Episode Token accepts by design (A7).
  - **O1** used "downstream" for the agent side (B7).
- **Where this draft departs from RV3's suggested fixes:**
  - **A1:** of RV3's two keyings, this draft keeps restored reservations in a separate set keyed by (eid, rid), rather than re-keying every reservation, so the engine's own reservation map is unchanged.
  - **A2:** RV3 left the scope of the unresolved-entity set open. This draft makes it PEP-wide, because two intents may name the same invoice.
  - **A3:** RV3 offered journaling the ratchet and a one-process-per-episode rule. This draft adopts both: the rule is primary, and the journal is the backstop.
  - **A5:** the poll deadline is 3 s, so T = 10 s holds by arithmetic. Quarantine is permanent until restart, as RV3 suggested.
  - **A10:** the 24 HTTP, MCP and JSON tests become checks, as RV3 said. C-FWD's three tests stay attacks, though: a failure there leaks agent material, such as the bearer token, upstream, which is what today's code does. C-ENG adds RV3's ten engine attacks plus five more, for 54 in all. Randomized repeats do not count.
  - **D2 (the G3 harness):** proofs are captured by the stub broker's test-only mode, not by a tap in the PEP, so the PEP image has nothing test-only in it.
  - **D3:** RV3 suggested `g_budget` refuse a call whose result could not be recorded. This draft records the limit in O1's provisioning instead; a call that runs past `MAX_RECORDS` is abandoned, as P1 already says.
  - **E1:** RV3's fallback, amending SPEC §3.3 to accept the token from `Pep-Episode` alone, is not needed. Both SDKs can set `_meta` on the two methods that need a token, and `subscriptions/listen` needs none.
  - **F2:** the 55 s budget is split 45 s for step-up and 10 s for the upstream call.
  - **F6:** the PEP substitutes its own id in the transport, so the engine's keying is unchanged.
  - **B3:** a wrong `Content-Type` gets 400 rather than 415, which keeps the set of statuses small.
  - **T1:** RV3 asked what `kid` means. This draft makes it required: the thumbprint of the current boot's key.
- **Where this draft departs from RV2's wording:**
  - **The getrandom check:** fail-closed, instead of an inverted exit status, which would also pass when cargo itself fails.
  - **`O_NOFOLLOW`:** taken through nix's libc re-export instead of a direct libc dependency, so `Cargo.toml` doesn't change.
  - **The journal:** it also counts committed spend and records F-08 taint. Otherwise a restart would still refund committed spend and launder agent writes.
  - **J1:** NFC cannot be fixed on the result side, and (b) helps only agents that parse big integers exactly.
  - **Decision timing:** RV2 had T1, L1 and Q1 closing later. Its own reordering moves them into step 2.
  - **`tokens.rs`:** it moves before the binary along with p256, so that step 7 has no placeholder token checks.
  - **Step-up waits:** a cap rather than SSE keep-alives, which reset transport timers but not an SDK's request timer. The cap was 50 s; after RV3 F2 the step-up wait and the upstream call share 55 s (45 s + 10 s).

**Disposition of RV3:**

| RV3 item | Where it went |
|---|---|
| A1 restored reservation ids collide | R1 (restored set keyed by (eid, rid)); §2a ledger restore and reconcile check; C-OUT |
| A2 episode identity and concurrency | E1 (fresh eid, one live episode per intent); §2a control protocol; C-CTL; §6 SPEC §3.3 |
| A3 the F-09 ratchet resets | R1 (journaled per intent); E1 (one agent process per episode, now one container: RV4 #3); §2a ledger restore; C-OUT; §6 SPEC §3.3 |
| A4 quarantine checked only at evaluation | P1 (re-check before forwarding); §2a `recheck_before_forward`; §3 step-up timing case |
| A5 drift fails open on a failed poll | L1 (poll deadline, failed-poll quarantine, permanent quarantine, T arithmetic); mutations 26–27 |
| A6 the oracle: restart joins, rewritten arguments, ambiguous ids | §2a decision logs (two records, ULID ids, `pep-log`) and bypass oracle (digest-mismatch rule) |
| A7 Episode Token replays and high-S | T1; G3; §3 replays (split by token type); step 6 vectors |
| A8 the point of forwarding is undefined | P1; A1 (upstream workers); R1 (`forwarded` record) |
| A9 journal mechanics | R1 (lock, torn-tail truncation, capacity check, one fsync per call); §2a batched taint; O1; Risks |
| A10 G1's attack count | §3 (reclassified; stolen-token probes; C-ENG); G1; Appendix C departures |
| A11 the agent can delay revocation | H1 (own capacity, host channel first); §2a config; C-CTL |
| B1 "outcomes only from upstream" | P1 outcome sources; §6 F-13 wording |
| B2 G2's observable for #9, #12 and #16 | L1 (whole-server quarantine); §3 mutations |
| B3 no total reply order | U1 (one total order); M1 |
| B4 the decision log on `pep-state` | §2a decision logs; §4 (`pep-log`); R1; §6 SPEC §1 |
| B5 calls refunded across a restart | R1 (`reserve` at creation, `released` outcome) |
| B6 M2 against P1 precedence; `pending` | M2; P1 broker outcome mapping; M1 upstream responses; §2a stubs |
| B7 upstream and downstream swapped | O1 |
| C1 the Episode Token is forwarded today | Context; Appendix A; §2a forwarding; step 7; C-FWD |
| C2 J1 wording | J1 |
| C3 string ids already accepted | D2 decision block |
| D1 step 7 cannot serve `tools/list` | L1 (full definitions); M1 router; step 7 acceptance |
| D2 no replay harness | Step 9; §4 (`injector`); §3 replays |
| D3 G4 provisioning | O1 |
| D4 steps 4 and 5 depend on later work | Steps 4 and 5 |
| D5 the conformance suite needs tokens | Step 9; Appendix B |
| D6 scope | Risks (cut list) |
| E1 the spike never sent a token | `spikes/d2-transport/` (token runs); D2 decision block; Appendix A |
| E2 SPEC §1 wording | SPEC.md §1 (tightened); §6 |
| E3 the `UND_ERR_INVALID_ARG` claim | `spikes/d2-transport/` (cause chain saved); Appendix A |
| E4 bodies not parsed by `jcs` | Step 7 |
| F1 slowloris | §2a `http.rs`; C-HTTP |
| F2 step-up plus upstream over 60 s | P1; §2a config; §5; Risks |
| F3 the charset typo | T1 |
| F4 release features and musl | B1 |
| F5 more HTTP parser rules | §2a `http.rs`; C-HTTP |
| F6 id normalization and `DuplicateCallId` | M1 (PEP-assigned ids); U1; §6 SPEC §2 |
| F7 gid checks for every peer | H1; M1; §2a config and control protocol; step 4 |
| F8 token cache and `subscriptions/listen` | M1; T1 |
| F9 `HostAuthority` on the agent path | A1 |
| F10 io_uring | C-POSTURE |
| F11 sources | Appendix A (the [56] range, `OFlag` cfg); Sources [81]–[83] |
| F12 replay cache assumptions | T1 |
| The 14 questions for step 2 | §1, "RV3's questions for step 2" |

**Disposition of RV2:**

| RV2 item | Where it went |
|---|---|
| §1.1 R1 voids tokens but not budgets; B1 widens it | R1 (journal, or accepted risk); B1; C-OUT; Risks |
| §1.2 `ReconcilePending` keyed on the agent-controlled digest | P1; §2a reconcile check (entity); C-OUT |
| §1.3 which calls get a Call Proof; SPEC §1's exception; `lock scan` through a broker that admits only 20002 | T1 Call Proof scope; §2a PEP↔broker; L1 tooling (`pep-sidecar lock-scan`); §6 SPEC §1, §3.4 and §4 |
| §1.4 the oracle trusts the PEP's log; the join path | §2a bypass oracle and decision logs |
| §1.5 clock steps cannot run in Compose; the boot second | T1 replay cache (injected clock); R1 broker cutoff; G3; §3 replays |
| §1.6 step-up waits against client timeouts; late approvals | P1 (timeouts verified); C-CTL; §5 Week 4; Appendix A |
| §1.7 canonical result bytes change what the agent sees | J1 (new); step 10; mutation 23 |
| §1.8 G1 mixes attacks with checks; tests that can't run here; C-UID probes rejected before `accept()` | G1; §3 containment (attacks and checks); the `probe` service in §4 |
| §2 decision timing | §1 preamble and register; TL;DR |
| §2 version errors | M1 check order; U1 |
| §2 cache hints and `resultType` on PEP results | M1 router; C-MCP |
| §2 rejecting an absent `resultType` | M2 |
| §2 C-NET | C-NET |
| §2 C-JSON | C-JSON |
| §2 latency of the whole system | O1; G4 |
| §2 SPEC §1 on cross-namespace pidfds | Q1; §6 SPEC §1 |
| §3 p256 before the binary | Step 3 (and `tokens.rs` in step 6) |
| §3 steps 7–8 before the binary | Steps 4–5 |
| §3 one pins format | L1; §2a config; step 7 |
| §4 the mapping onto `ToolPolicy` (`amount_binding`, roles, `clearance_lookup`, `output_label`, `KeyPolicy`, result limits, `SeqPolicy`) | L1 mapping table |
| §4 tool names unique; digest over the upstream name | L1 tool names |
| §4 schema and `args` agree at load | L1 two schemas |
| §4 payment tools declare a currency | L1 payment tools |
| §4 one DSSE signature encoding | L1 DSSE (DER only) |
| §4 `min_accepted_epoch`'s two meanings | L1 epochs; M1 bindings; §2a config |
| §4 detection window; serve `tools/list` from the verified view | L1 drift detection; G2; M1 router |
| §5 reject `x-mcp-header` | M1; L1; C-MCP; mutation 19; Out of scope |
| §5 poll instead of `subscriptions/listen` | L1 drift detection; step 10; mutation 20 |
| §5 `prov` option 1 only | T1; step 6 |
| §5 JSON-only broker replies | M1 upstream responses; §2a PEP↔broker, modules (no `sse.rs`) and stubs; C-RES |
| §6 seccomp for the PEP and the operator; agent limits | N1; §4; C-POSTURE |
| §6 rate limits; replay cache capacity; clock skew | T1; U1; §2a config; C-OUT |
| §6 JOSE header allowlist; strict base64url | T1; C-EPI; §3 replays |
| §6 `end_episode`; the decision-log schema | E1; H1; §2a control protocol and decision logs; C-EPI; C-CTL |
| §6 one engine thread | A1 (new); O1 |
| §6 OneDrive and `/mnt/c` | Step 1; §4; Risks |
| §6 token on stdin; `<<: *tool`; the getrandom check | E1; C-PROC; §4; step 3; G5 |
| §7 the Week 1 testbed list | Corrections (above); Appendix A |
| §7 the F-13 phrase; duplicate uploads | Corrections (above). The uploads are yours to fix |
| §7 D1 | D1 (all four later fixes traced; one tested); TL;DR; Appendix A |
| §7 Appendix B, row 2 | Appendix A (probe); Appendix B |
| §7 step 8's `O_NOFOLLOW` reason | Step 5; Appendix A |

**Disposition of RV:**

| RV item | Where it went |
|---|---|
| §1.1 `server/discover` mandatory; never relay `instructions` | M1 router |
| §1.1 required `_meta`; add it on upstream requests | M1; C-MCP |
| §1.1 `resultType`, `ttlMs`, `cacheScope`, private filtered list | M1 router |
| §1.1 pagination | M1; step 10; mutation 24 |
| §1.1 `ping` and `logging/setLevel` gone; strip `logLevel` and `progressToken`; answer with JSON | M1; C-FWD |
| §1.2 non-complete results | M2; §2a results; C-RES |
| §1.3 a disconnect or timeout is never `DefinitelyNotExecuted` | P1 |
| §1.3 an explicit outcome field | P1; §2a PEP↔broker |
| §1.3 the dedupe after `Unknown` | P1 (now keyed on the entity, per RV2); §2a; C-OUT |
| §1.3 a declined or timed-out step-up is `DefinitelyNotExecuted` | P1; C-CTL |
| §1.3 `commit` leaves `in_flight` | P1 |
| §1.3 outcomes only from upstream | P1; §6 F-13 |
| §1.4 restarts: boot nonce, broker cutoff, tool dedupe, restart replays | R1 (per-boot keys instead of a nonce; RV2 adds the journal); §3 replays |
| §1.5 episode lifecycle | E1; §2a control protocol |
| §1.6 control socket; approval tuple; scripted operator | H1; §4; C-CTL |
| §1.7 prerequisites for #12, #19 and #20; a misbehaving stub; the oracle | §3 mutations; §2a stubs and oracle |
| §1.7 Vault broker | Deferred (a credential file in step 7); Out of scope |
| §2 eBPF | N1 records the deferral |
| §2 F-13 quote | The correction is withdrawn (above) |
| §2 open p99 points | O1 |
| §2 drift canonicalization | Step 10; J1; mutations 23–24 |
| §2 gate scope per profile | S1; G1 |
| §2 lock file: 0600, `O_NOFOLLOW`, fstat; drop the probe; std `try_lock` | Step 5 (`O_NOFOLLOW` through nix's libc re-export, plus fstat) |
| §3 JWT BCP | T1 |
| §3 WPT | T1 (`tth`, no raw logging) |
| §3 undefined Call Proof claims | T1; §6 SPEC §3.4 |
| §3 replay cache and clock; Episode Token cache; `/dev/urandom` | T1; R1 |
| §3 signing-key delivery | R1; §4 secrets |
| §3 DSSE | L1 |
| §3 lockfile fields | L1 |
| §3 lockfile tooling | L1; step 10 |
| §3 two schemas; ASCII names; serve pinned definitions | L1; M1 router |
| §4 container posture | C-POSTURE; §4 |
| §4 IPv6, raw and packet sockets, UDP/53, DoH, ptrace, `/proc` | C-NET; C-PROC; Q1 (argv) |
| §4 forwarding: no agent headers, `_meta` allowlist, reject notification POSTs, `Content-Encoding` and HTTP/2 | M1; C-FWD; C-HTTP |
| §4 results: id mismatch, duplicates, forged keys, unknown `resultType` | M1; C-RES |
| §4 header↔body after NFC | M1; C-MCP |
| §4 gid | Q1; C-UID |
| §4 uniform denials | U1; C-OUT |
| §5 `deny.toml`: BSD-3-Clause, optional bans | Step 3 |
| §5 `Cargo.toml`: p256, `panic`, `overflow-checks` | Step 3; B1 |
| §5 `rust-toolchain.toml` musl | B1 |
| §5 `.gitattributes` | Step 8 |
| §5 Compose: `nocopy`, seccomp | Step 8; §4 |
| §5 WSL `systemd`, `uname -r`, CI kernels | Step 1; step 9; Q1 |
| §5 CLAUDE.md: logging, Compose step, F-13, F-16 | §6 |
| §5 unsafe record | Step 3 |
| §6 model egress, AgentDojo and Python, Tokio sans-IO, Week 5 networking, 1 MiB latency | N1; D2; §2a; §5; O1 |
| §7 dependency tree, high-S, deterministic signing, speed | Step 3; Appendix A (probe); T1 (low-S) |
| §7 kernel options | Q1; Appendix B |
| §7 Rust 1.99.1 | D1 (now worded per RV2) |

**Disposition of MG:**

| MG item | Where it went |
|---|---|
| Docker in WSL | Step 1 (Docker Engine, not Docker Desktop) |
| Startup order: claim `HostAuthority` first | §2a `main.rs`; A1 |
| Config loader with `jcs`, no serde | §2a config |
| `HostAuthority` split: an engine thread, restricted messages | A1 (per-episode actors, two channels); §6 F-13 |
| Control socket "0700, operator uid" | Corrected; see H1 |
| Forwarder outcome mapping | P1, extended |
| F-16 forwarding change; canonical result bytes | §2a engine changes; §6 F-16; J1 |
| Upstream is the broker; the stub broker; `/run/broker` with a uid check | §2a PEP↔broker; §4 |
| Method routing, "anything else → 404" | Corrected; see M1 |
| Its Compose section (uids, hardening, tmpfs volumes, a real `/run`) | §4 |
| N1 | N1 |
| Item 5: test kit and CI job | Step 9 |
| Item 6: crate rules (jcs parsing, `=` pins, unsafe record, deny checks) | Context; step 3 |
| Item 8: the lock file kept with the listener | Step 5, with std locking |
| Item 9: tokens (`typ`, claims, bindings, -32020, `Held` only, replay cache, `tth`) | T1 (now a proof on every forwarded call, `rid` for `Held` payments); E1; M1 bindings; step 6 |
| Item 10: lockfile (`ToolPins`, `lockfile_digest`, strict schema) | L1; step 10 |
| Item 11: `prov` from `leaf_index` | T1 (witness hashes only, per RV2); step 6 |
| Docs: SPEC §1/§4 and the CLAUDE.md F-16 diff | §6 |
| Correction: D1 | D1 |
| Correction: D2 (the token is already in `_meta`) | D2 |
| Correction: Compose mode 0750 and uids | §4 |
| Correction: `aud`, `jti` and `nbf` only on Call Proofs | E1; C-EPI |
| The values MG resolved for AP's confirm markers: kernel 6.5, nix `PeerPidfd`, 1 MiB, the security role, "added latency", JCS drift, SPEC §4 format | Context; Q1; L1; O1; step 10 (drift now uses the result profile) |
| `deny.toml` already blocks an old crypto-bigint | G5; step 3 |
| The items MG skipped: crate choice, kernel checks, the old step ordering | Unchanged: p256 only, JWS and DSSE hand-rolled; Q1; §2 |
| MG's checks of the Week 1 report: N1 and `/run/pep` before start were kept; eBPF was skipped | N1; §4; the eBPF skip is corrected |
| The merged build order | §2 (reordered per RV2) |

**RV4 (2026-11-04).** Each finding, and where it went:

| # | Finding | Disposition |
|---|---|---|
| 1 | A second payment while the first is in flight; the cross-intent set is a snapshot | Engine: `PaymentPending` (`fc3b620`). §2a pending-payment check, with the shared set in step 7; `per_entity_max_uses: 1` for invoice intents (config); C-ENG +2 |
| 2 | A quarantined server's lookups still fund payments | §2a witness servers (`WitnessQuarantined`); P1 re-check; mutation #28 |
| 3 | A fresh process is not a boundary, and the ratchet is per intent | E1: one container per episode; SPEC §3.3; §4 `run --rm`; C-OUT +1 |
| 4 | The ratchet rises after forwarding | R1: a rise is durable before the reply that depends on it; CLAUDE.md Two-Phase Budget |
| 5 | A restart lifts quarantine; no poll before serving; the ledger key | R1 quarantine records and boot order; L1; the ledger is keyed by intent name; SPEC §1 |
| 6 | The seccomp profile is bypassable through `socketcall` and compat syscalls | §4 profile; N1; C-NET +1; C-POSTURE +1; Appendix A kernel facts |
| 7 | One credential lets a tool server pay through another | One credential, verifier, uid and network per server (§2a, §4, step 7); SPEC §1; C-CRED +1 |
| 8 | Confidentiality launders through short values | L1 store-reader rule; the stub `search_notes`; C-ENG +1 |
| 9 | One failed poll quarantines every server | L1: `Suspended` and `Quarantined`; one poller per server; reserved broker capacity |
| 10 | `pep-log` is destroyed when the PEP stops | §4 `oracle` service; the log note corrected; C-POSTURE +1 |
| 11 | SDK-internal `tools/list` cannot carry `_meta` | D2 and M1: `Pep-Episode` alone on `tools/list`; SPEC §3.3; a token-enforcing spike run in step 7; C-MCP +1 |
| 12 | The broker has no lockfile | §2a broker config, static routes and restart order; §4 mounts; SPEC §1 |
| 13 | `pins` cannot be parsed as specified | §2a config and jcs: the definition profile; SPEC §2; C-JSON +1 |
| 14 | G3's concurrency class cannot run in Compose | In-process in step 6 (`concurrent_replays_admit_exactly_once`); §3 Replays |
| 15 | O1: 42 episodes; queueing excluded; the group-commit fallback | O1, still OPEN: agent-side minus tool time; 42 episodes; Risks: `sync_data` on a preallocated file |
| 16 | `docker compose config` fails without `PEP_SECRETS_DIR` | §6: a dummy value |
| 17 | A1 and the F-13 wording contradict P1 | §2a `Forwarded`, `release_unforwarded` and `settle`; P1 watcher; A1; CLAUDE.md F-13; a C-OUT check |
| 18 | Calls still execute at `MAX_RECORDS` | Engine: `RecordsExhausted` (`fc3b620`) |
| 19 | Cut-list item 2 breaks G2 | Risks: drift hashing keeps exact digits |
| 20 | Stale or wrong details | Appendix B; step 10 and #23; A1's registry; U1 rows 0a and 0b; C-LOCK (fixed in step 5); step 9's images; the user path scrubbed here and in `reports/` and `research_notes/`. The duplicate `WEEK2_PLAN.md` upload is outside this repo |
| 21 | CLAUDE.md: F-04, the F-id gap, the unapplied wording | CLAUDE.md F-04 and Two-Phase Budget (F-10); §6 was applied in `9147e1f` |

## Appendix D. RV5 disposition (2026-11-06)
RV5 was an adversarial review of steps 3–7 at `dd05303`, with a patch. Its attack suite was re-run on `9d50e23`, on the WSL2 kernel with Rust 1.97.1, before anything was applied: 17 of its 18 failing tests fail here too. V7d is weaker here (57 of 60 honest calls served, not 7 of 60), though its fix still holds.

**Findings.** All are fixed in code, with tests in `tests/rv5_attacks.rs`, `tests/rv5_fuzz.rs`, or the unit tests.

| Finding | Fix |
|---|---|
| V1 an invoice paid twice across intents | `EntityClaims`, PEP-wide, in `G_budget` and `apply`, restored at boot |
| V2, V3, V4 "never sent" journaled as `unknown` | `UpstreamFailure::{NotSent, Lost}`, a pre-flight of the request profile, a 503 past the broker's limit, a share of its connections per route |
| V5 an unauthenticated flood erases an `allow` | Records with no episode go to `.protocol`; sender text is cut at 128 bytes |
| V6 forged tokens cost a P-256 verify under the registry's mutex | `admit` looks up a digest, outside the lock |
| V7, V7b, V7c, V7d the pool locked out by idle or finished connections | `accept_agents`: holding a slot takes a live token; total deadlines on the reply and the drain |
| V8 `body_bytes` and `header_bytes` unenforced | `http::Caps` on the agent socket |
| V9 one episode pins hundreds of MiB | `MAX_EPISODE_RESULT_BYTES`, and arguments kept only for lookups |
| V10, V10b, V11 running out of descriptors stops the PEP or its control socket | Only a broken listener ends an accept loop; if either listener stops, the process does; boot refuses limits beyond `RLIMIT_NOFILE` |
| V12 an execution with no broker record | The broker's `forwarding` line, before the upstream write |
| A forwarded call with no `allow` | The `allow` comes before the point of forwarding, and a failed write releases the call |
| V13 a hung broker hangs the worker | `connect_by`, `write_by`, and the actor's `leg_deadline` |
| V15 and the lower table | Store-reader rule, route equals pin, `known_shape`, peers logged, `&HostAuthority` on `host` and `pending`, the journal's directory fsync, `Route`'s redacted `Debug` |

**Corrections to the patch and the report.**
- The patch narrowed F-09's ratchet to `Denied`, so a `check` error that is not a denial stopped ratcheting. `evaluate` is back as it was, and the lost race ratchets inside `apply`.
- V11's test set the limit to the count of open descriptors, while `RLIMIT_NOFILE` compares descriptor numbers, so it passed on unpatched code here. It now uses the lowest free number, and fails on unpatched code.
- V15's fixture would have passed on the D4 lint alone, so it no longer has `secret` clearance, and it checks the RV4 #8 message.
- Decision 3 said a tool's errors give unlimited `allow` records. `MAX_CALLS_PER_EPISODE` bounds them at 4,096, so denials were the only unbounded record, and a quota closes it.

**Decisions.**

| # | Outcome |
|---|---|
| D1 An agent can burn an invoice | Accepted until Week 3, whose reconciliation gains an operator call (§5). Built early, 2026-12-25: `reconcile` |
| D2 One shared socket | A share of the pool per episode, `limits.connections / limits.episodes`. One token can no longer hold every slot. A flood can still slow other agents, and a token is still not bound to its container: a socket per episode stays open, and would change SPEC §1, `compose.yaml`, `check.py` and the harness |
| D3 A token holder flushes the log | Closed for one episode by the quota above. Shipping or chaining records stays a Week 6 requirement |
| D4 Sinks cleared for `secret` | A load error (`check_clearance`): no sink, payment or destination gets `secret`, and a read tool with `data` arguments gets it only if it reads a pinned store. C-ENG gains an attack |
| D5 Provider-level dedupe | `Pep-Entity-Key` beside F-07's key (SPEC §3.4). The stub tool dedupes on it, for executions only, and a test wipes the journal and pays again |
| D6 A `declined` refunds the budget | `limits.max_declines` (SPEC §3), and a `declined` journal outcome so an outage never counts. Real spend can pass the cap by at most `max_declines × per_call_max_minor` |

**Smaller notes.**

| Note | Outcome |
|---|---|
| `verify_episode_token` has no production caller | Test-only now |
| `G_seq` advances on calls that later fail | `last_tool` moves when a call's result is recorded without error, or when a payment commits |
| `approve` returns `Ok` when the re-check denies; `ask` can time out while an approval lands | `approve` reports it; approvals carry a deadline before `ask`'s |
| `expire` starves while agent messages keep arriving | It runs after every agent message |
| `JournaledLabels.order` held across the fsync | Gone: entries apply first, which checks capacity, so writers share an fsync. A failed fsync leaves extra taint, which fails closed. G4's write mix still has to measure it |
| No size cap on the journal | Accepted: it grows only with operator-started episodes, each bounded by `MAX_CALLS_PER_EPISODE`. Watch it, and SQLite replaces it in Week 3 |
| One malformed line stops boot, with no repair path | The boot error names the line, so the repair is to remove that line from `pep-state`, as the operator. Fails closed |
| The journal has no MAC | Accepted: it rests on the uid boundary and on a volume only the PEP mounts |
| Decision-log `seq` resets; `.1` is the only generation | `boot_ms` on every record; the rest is the size cap |
| The stub broker has no `broker_us`, and trims the credential | Both fixed. A credential with a newline in it is now a load error |
| A clock jump refuses tokens until restart | Accepted: fails closed |
| A large memo fills `pending`; approval text is agent-controlled | `pending` shows bound fields only |
| Case variants of one invoice across intents | A load error |
| `agent.uid == operator.uid` | A boot warning |
| Tool servers over TCP are unauthenticated | Accepted until SPIFFE: N1's networks are the boundary |
| 1 MiB bodies NFC must sort | `cpus` on `pep`, in `compose.yaml` |

**Step 8 needs.** `compose.yaml` gives `pep` `ulimits`, `mem_limit`, `pids_limit` and `cpus`, and `compose/check.py` recomputes the first three, and the cap on `pep-log`, from `config/pep`, so they cannot drift. Step 9's load config must raise them for G4's episode count, and G4's load needs distinct invoices, because an invoice now pays once across the PEP.

**The broker's contract.** `NotSent` rests on SPEC §3.4: the broker forwards only on its way to a 200. The stub keeps it, and any real broker must.

**How the suites run.** The attack suite takes minutes, so it is `#[ignore]`d and has its own line in the loop: the eighth command of CLAUDE.md §2, applied on 2026-11-06. `cargo test` keeps the short fuzz. The `attacks` CI job runs the eighth command in release, with a 30 s fuzz.

**Verified 2026-11-06, on the WSL2 kernel with Rust 1.97.1.**
- The CLAUDE.md §2 loop: 388 unit tests, 9 end to end, 4 fuzz and 1 doctest, in both feature sets, with the macOS cross-lint and `cargo deny`. The 8 root-only `#[ignore]` tests did not run here; CI's `ignored-tests` job runs them.
- All 24 attacks in release (204 s), and a 30 s fuzz per target.
- `compose/check.py` with the real credentials: all 138 checks.
- `tests/rv5_realuids.py`: 31 of 31, as root in a throwaway container, on binaries from the images, because the host's glibc is newer than any base image.
- `spikes/d2-transport/real_pep.py`: all six runs with both SDKs.
- Each of 32 additions undone in turn on a copy of the tree: all caught. The first pass had one survivor, a declined payment's result advancing `G_seq`, which the code already prevented and no test covered. It has a test now. RV5's own 34 mutations were not repeated.

## Appendix E. Step 10 adversarial review (2026-11-12)
A review of step 10's code as an attacker would read it: an agent with a live token, a tool server that turns malicious after it is pinned (the rug-pull threat itself), and anyone who can place a file where the PEP reads its lockfile. Each finding was fixed before the step 10 commit, with a test.

| # | Finding | Fix |
|---|---|---|
| 1 | `verify_envelope` parsed the payload, JSON and then the whole lockfile loader, before it checked that the release role had signed it, so unauthenticated bytes reached the parser | The release threshold is checked on the raw payload first; only the security rule, which needs the parsed pins, comes after. A test signs a payload that is not JSON with an untrusted key and expects the threshold error, not a parse error |
| 2 | On a difference, the poller fsynced the quarantine record before it marked the server quarantined, so for the length of the fsync (up to about 130 ms measured here) the re-check before forwarding still let calls through to a server already known to have drifted, against G2's "no call forwarded after detection" | The server is quarantined in memory first, then journaled. A crash between the two only means the next boot polls it again |
| 3 | A poll kept every `tools/list` page, each up to 8 MiB, for up to 64 pages: a malicious server could make every poll hold 512 MiB | `MAX_POLL_BYTES`, the definition profile's 8 MiB, over the discover result and every page together: no larger server can match the pins, and passing it suspends the server, as L1's "exceeds its caps" says. A test serves three pages that pass it together |

**Added in step 11 (2026-11-13): an attack on the lockfile at boot.** `neither_the_pep_nor_the_broker_boots_on_a_lockfile_its_signers_did_not_sign` (tests/e2e.rs) plays someone who can write the lockfile's directory but holds no signer key. It tries three envelopes: its own payload, every tool cleared for `secret`, under the real signatures; the real payload signed by a key nobody trusts, with the release key's `keyid`; and the real payload with the release signature alone, though it pins a payment. Each stops both the PEP and the broker at boot, with a `signed lockfile` error, before either binds its socket.

Checked and found sound:
- **Signatures.** `keyid` is never trusted: every configured key is tried, and a key counts once however many signatures it made. The PAE binds `payloadType`, so an envelope signed as another type cannot be replayed as a lockfile. Strict DER, checked by re-encoding, gives each signature one encoding; high-S is accepted on purpose (cosign), and is harmless because thresholds count keys. A malformed signature refuses the whole envelope.
- **Swapping the lockfile.** Every intent in the config binds `lockfile_digest`, so another validly signed lockfile (an older release, say) fails the load, not just a call; `min_accepted_epoch` is the floor for a config that is changed with it.
- **The broker** verifies the same envelope with its own copy of the keys, so a lockfile the signers did not sign never routes a call even if the PEP's copy were bypassed.
- **Strict schemas.** Validation descends only the schema's own properties, at most 16 deep and 1,024 nodes, never the agent's data; strings are measured after NFC, which is what is forwarded (F-16); `enum` compares canonical values. Load requires a schema for every tool, so production never takes `ToolPolicy.schema`'s `None`, which exists for engine unit tests.
- **The removed read-only exception.** No pinned tool relied on it: none of the lockfile's tools takes an argument its policy does not declare.
- **Polling.** A server that answers polls with its pinned definitions while it behaves differently on calls is not drift by L1's definition, and cannot be: the agent only ever sees the pinned definitions, which the PEP serves itself (M1). A server that fails polls gains nothing, since suspension refuses it exactly as quarantine does (#26). Pollers stop for a quarantined server, which only a new digest lifts.
- **`lock-scan`** reads only `broker` and `limits`, holds no `HostAuthority`, binds no socket, and refuses a served tool with no reviewed policy.
- **`pepctl`** refuses a key file that is a symlink, not the caller's, or readable by group or others, and never prints a secret.

## Sources
Sources [1]–[65] are carried from AP. All were re-checked on 2026-11-03 (Appendix A). [65] could not be reached, and the notes after [5], [20], [21], [22], [31], [44] and [51] record what the re-check found.

1. <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
2. [\[PATCH\] pidfs: return -EREMOTE when... | Ratatoskr](https://ratatoskr.run/linux-fsdevel/2026/01/338598/t)
3. [pidfs.c source code \[linux/fs/pidfs.c\] - Codebrowser](https://codebrowser.dev/linux/linux/fs/pidfs.c.html)
4. [socket: peer\_cred returns none when the peer is in another PID namespace (containers), discarding a valid uid · Issue #329 · enghitalo/vanilla · GitHub](https://github.com/enghitalo/vanilla/issues/329)
5. [Allow Varlink peers from a different (ancestor) PID namespace, or make the peer-credential requirement configurable · Issue #43807 · systemd/systemd · GitHub](https://github.com/systemd/systemd/issues/43807) (re-checked: closed by its reporter as "Not feasible"; PR #43829 was not merged)
6. [Announcing Rust 1.99.1](https://blog.rust-lang.org/2026/10/15/Rust-1.99.1/)
7. [Rust 1.99.1 Released: Three Regressions Fixed](https://pbxscience.com/rust-1-99-1-released-three-regressions-fixed/)
8. [Announcing Rust 1.89.0](https://blog.rust-lang.org/2025/08/07/Rust-1.89.0/)
9. [File in std::fs - Rust](https://doc.rust-lang.org/beta/std/fs/struct.File.html)
10. [doc.rust-lang.org](https://doc.rust-lang.org/std/os/unix/net/struct.UnixStream.html)
11. [github.com](https://github.com/rust-lang/rust/issues/42839)
12. [Fix Clippy lint from Rust versions newer than 1.96 by kpreid · Pull Request #10575 · gfx-rs/wgpu · GitHub](https://github.com/gfx-rs/wgpu/pull/10575)
13. [ci: satisfy clippy lints introduced in Rust 1.98 and 1.99 by StephanMeijer · Pull Request #449 · docspec/docspec · GitHub](https://github.com/docspec/docspec/pull/449)
14. [chore(clippy): fix lints new in stable Rust 1.98 · Issue #340 · huttspawn/kessel · GitHub](https://github.com/huttspawn/kessel/issues/340)
15. [Restore strict Clippy on Rust 1.98 without suppressing the new lints · Issue #16 · Mik-pe/knipsa · GitHub](https://github.com/Mik-pe/knipsa/issues/16)
16. [Clippy Lints](https://clippy.rust-lang.org/rust-1.99.0/index.html)
17. [Keep clippy clean on Rust 1.99 by outragedevs · Pull Request #206 · outragedevs/repartee · GitHub](https://github.com/outragedevs/repartee/pull/206)
18. [fix(deps)!: crypto-bigint 0.7.6 + ctutils 0.4.5 + tokio 1.53.3 (RUSTSEC-2026-0385/0386/0387); MSRV 1.87 by ajit-zer07 · Pull Request #407 · agentcontextdistributionprotocol/acdp-rs · GitHub](https://github.com/agentcontextdistributionprotocol/acdp-rs/pull/407)
19. [fix(deps): crypto-bigint 0.7.6+ / MSRV 1.87 for RUSTSEC-2026-0387 and RUSTSEC-2026-0385 by frankxue831 · Pull Request #246 · frankxue831/gm-crypto-rs · GitHub](https://github.com/frankxue831/gm-crypto-rs/pull/246)
20. [p256 - crates.io Package Security Analysis - Socket](https://socket.dev/cargo/package/p256) (refused, HTTP 403; the p256 0.14.0 README at static.crates.io was read instead)
21. [p256 - crates.io: Rust Package Registry](https://crates.io/crates/p256) (the page is an empty shell; the crates.io API was read instead)
22. [Upgrade p256 to 0.14 to clear RUSTSEC-2026-0387 (crypto-bigint timing) · Issue #380 · Jolah1/ghostKey · GitHub](https://github.com/Jolah1/ghostKey/issues/380) (supports the advisory floor, not the 1.87 MSRV)
23. [Move to the elliptic-curve 0.14 crates (RUSTSEC-2026-0387); MSRV 1.87 by framefilter · Pull Request #212 · framefilter/keyroost · GitHub](https://github.com/framefilter/keyroost/pull/212)
24. [nix 0.31.3 - Docs.rs](https://docs.rs/crate/nix/latest)
25. [Release with the RustCrypto 0.14 crates to pick up the crypto-bigint fix (RUSTSEC-2026-0387) · Issue #1103 · ZcashFoundation/frost · GitHub](https://github.com/ZcashFoundation/frost/issues/1103)
26. [Client transports - MCP Python SDK](https://py.sdk.modelcontextprotocol.io/client/transports/)
27. [Connect to Any MCP Server in TypeScript Over stdio and HTTP, Then List Its Tools - DEV Community](https://dev.to/royalpinto007/connect-to-any-mcp-server-in-typescript-over-stdio-and-http-then-list-its-tools-1o4k)
28. [URL validation makes it impossible to implement unix domain socket transport · Issue #1119 · algesten/ureq · GitHub](https://github.com/algesten/ureq/issues/1119)
29. [nix::sys::socket::sockopt - Rust](https://docs.rs/nix/latest/nix/sys/socket/sockopt/index.html)
30. [nix/CHANGELOG.md at master · nix-rust/nix · GitHub](https://github.com/nix-rust/nix/blob/master/CHANGELOG.md)
31. [net/unix: use consistent error code in SO\_PEERPIDFD - linux/linux-stable.git - Linux kernel stable tree](https://git.sceen.net/linux/linux-stable.git/commit/net/core?id=b6f79e826fbd26e91e2fb28070484634cacdeb26) (re-read through the GitHub mirror API: it changes `ESRCH` to `ENODATA` for unconnected or non-AF_UNIX sockets; nothing on reaped peers)
32. [XP-03: platform identity primitives (process generation, session, peer credentials) by TheHalfMoon · Pull Request #360 · TheHalfMoon/Orcel · GitHub](https://github.com/TheHalfMoon/Orcel/pull/360)
33. [sk-queue: add SCM\_PIDFD / SO\_PASSPIDFD checkpoint/restore support by 3idey · Pull Request #3093 · checkpoint-restore/criu · GitHub](https://github.com/checkpoint-restore/criu/pull/3093)
34. [sandbox: fall back to fdinfo when PIDFD\_GET\_INFO is unavailable by Skyb0rg007 · Pull Request #51 · Skyb0rg007/defused · GitHub](https://github.com/Skyb0rg007/defused/pull/51)
35. [code: admin's dial accepts only the worker's own process, the run lock's holder read through a pidfd (#140) by toddwbucy · Pull Request #156 · toddwbucy/WeaverAgent · GitHub](https://github.com/toddwbucy/WeaverAgent/pull/156)
36. [flock in nix::fcntl - Rust](https://docs.rs/nix/latest/nix/fcntl/fn.flock.html)
37. [chore(ci): Update Rust crate nix to 0.31.0 by renovate\[bot\] · Pull Request #7140 · prefix-dev/pixi · GitHub](https://github.com/prefix-dev/pixi/pull/7140)
38. [nix::fcntl - Rust](https://docs.rs/nix/latest/nix/fcntl/index.html)
39. [Replace fs2 with std file locking (MSRV 1.89) and move to reqwest 0.13 by rcasatta-bot · Pull Request #3 · RCasatta/forge-sync · GitHub](https://github.com/RCasatta/forge-sync/pull/3)
40. [Replace fs4 identity locking with Rust's native file lock · Issue #241 · zulucode-design/second-brain · GitHub](https://github.com/zulucode-design/second-brain/issues/241)
41. [fix(deps): move p256 to 0.14 and ecdsa to 0.17 for RUSTSEC-2026-0387 by Rul1an · Pull Request #3413 · Rul1an/assay · GitHub](https://github.com/Rul1an/assay/pull/3413)
42. [Feature flags of P-256 crate // Lib.rs](https://lib.rs/crates/p256/features)
43. [RUSTSEC-2026-0387: crypto-bigint: Multiple timing variability issues in operations intended to be constant-time › RustSec Advisory Database](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)
44. [RUSTSEC-2026-0387 Multiple timing variability issues in op... - vulnerability database](https://vulners.com/osv_rustsec/OSV:RUSTSEC-2026-0387) (refused, HTTP 403; https://api.osv.dev/v1/vulns/RUSTSEC-2026-0387 was read instead)
45. [Advisories in category 'crypto-failure' › RustSec Advisory Database](https://rustsec.org/categories/crypto-failure.html)
46. [Release v1.17.0: RUSTSEC-2026-0387/0385 fix, MSRV 1.87 · frankxue831/gm-crypto-rs · GitHub](https://github.com/frankxue831/gm-crypto-rs/releases/tag/v1.17.0)
47. [fix(deps): update rust crate pakery-crypto to v0.6.2 by renovate\[bot\] · Pull Request #45 · sjcl/jigsall · GitHub](https://github.com/sjcl/jigsall/pull/45)
48. [chore(deps): update crypto-bigint to 0.7.10 by houseme · Pull Request #8962 · rustfs/rustfs · GitHub](https://github.com/rustfs/rustfs/pull/8962)
49. [fix(security): clear RUSTSEC-2026-0385/0387 from the audit job by smunini · Pull Request #2232 · HeliosSoftware/hfs · GitHub](https://github.com/HeliosSoftware/hfs/pull/2232)
50. [dsse/protocol.md at v1.0.0 · secure-systems-lab/dsse · GitHub](https://github.com/secure-systems-lab/dsse/blob/v1.0.0/protocol.md)
51. [github.com](https://github.com/asraa/dsse/blob/master/envelope.md) (a 2022 fork of [50]'s repository; cite [50])
52. [update dependencies to mitigate RUSTSEC-2026-0387 · Issue #549 · Keats/jsonwebtoken · GitHub](https://github.com/Keats/jsonwebtoken/issues/549)
53. [socket\_peercred / SCM\_CREDENTIALS: UB when kernel returns pid 0 · Issue #1698 · bytecodealliance/rustix · GitHub](https://github.com/bytecodealliance/rustix/issues/1698)
54. [socket: peer\_cred keeps a peer from another PID namespace (#329) by enghitalo · Pull Request #346 · enghitalo/vanilla · GitHub](https://github.com/enghitalo/vanilla/pull/346)
55. [\[apparmor\] \[PATCH v3 1/4\] pidfd: restrict task access ioctls to the caller's pid namespace](http://www.mail-archive.com/apparmor@lists.ubuntu.com/msg13197.html)
56. [\[LTP\] \[PATCH 1/1\] ioctl\_pidfd06: Update kernel version](https://ratatoskr.run/ltp/2026/04/15589010/t)
57. [API socket admits a peer whose own PID is 0 or 1 · Issue #299 · dhm116/bearing · GitHub](https://github.com/dhm116/bearing/issues/299)
58. [\[RESEND PATCH net-next 0/6\] allow reaped pidfds receive in SCM\_PIDFD](https://lkml.rescloud.iu.edu/2506.3/09030.html)
59. [PID FDs: where we were, where we are and were we would like to go](https://lpc.events/event/18/contributions/1691/attachments/1499/3166/-LPC-2024-%20PID%20FDs-%20where%20we%20were,%20where%20we%20are%20and%20were%20we%20would%20like%20to%20go.pdf)
60. [@modelcontextprotocol/sdk - npm](https://www.npmjs.com/package/@modelcontextprotocol/sdk)
61. [Rust 1.99.1 Released: Three Critical Bugs Fixed in Record Two-Week Turnaround](https://www.linuxcompatible.org/story/rust-1991-released-three-critical-bugs-fixed-in-record-twoweek-turnaround)
62. [Stabilize "file\_lock" feature by cberner · Pull Request #142125 · rust-lang/rust · GitHub](https://github.com/rust-lang/rust/pull/142125)
63. [The 2026-07-28 Specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/)
64. [Bump \`ctutils\`-dependent crates to MSRV 1.87 by tarcieri · Pull Request #2500 · RustCrypto/traits · GitHub](https://github.com/RustCrypto/traits/pull/2500)
65. [\[PATCH 0/8\] Support unix domain sockets across namespaces](https://containers.osdl.narkive.com/xsCg9yZu/patch-0-8-support-unix-domain-sockets-across-namespaces) (unreachable on 2026-11-03; not relied on)
66. [MCP 2026-07-28: Key Changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog.md)
67. [MCP 2026-07-28: Base protocol overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/index.md)
68. [MCP 2026-07-28: Discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover.md)
69. [MCP 2026-07-28: Caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching.md)
70. [MCP 2026-07-28: Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md)
71. [MCP 2026-07-28: Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation.md)
72. [MCP 2026-07-28: Multi Round-Trip Requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr.md)
73. [MCP 2026-07-28: Subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions.md)
74. [draft-ietf-oauth-rfc8725bis-10 (2026-08-21)](https://ftp.kaist.ac.kr/ietf/draft-ietf-oauth-rfc8725bis-10.txt)
75. [draft-ietf-wimse-wpt-02 (2026-08-27)](https://ftp.kaist.ac.kr/ietf/draft-ietf-wimse-wpt-02.html)
76. [rust-lang/rust#159317: Fix `bool` calling convention for aarch64, etc.](https://github.com/rust-lang/rust/pull/159317)
77. [rust-lang/rust#163917: Re-enable extension of bool return values on x86_64](https://github.com/rust-lang/rust/pull/163917)
78. [p256 0.14.0 feature flags (docs.rs)](https://docs.rs/crate/p256/0.14.0/features)
79. [elliptic-curve feature flags (docs.rs, 0.14.3)](https://docs.rs/crate/elliptic-curve/latest/features)
80. [Docker Compose services reference](https://docs.docker.com/reference/compose-file/services/)
81. [LWN: SO_PEERCGROUPID patch series](https://lwn.net/Articles/1013591/) (from RV; not re-checked; no longer cited: [98] replaced it)
82. [uapi `socket.h` commit log](https://git.zx2c4.com/wireguard-linux/log/include/uapi/asm-generic/socket.h?showmsg=1) (from RV; not re-checked; no longer cited: [98] replaced it)
83. [httpcore developer interface (`uds`)](https://httpcore.readthedocs.io/en/latest/api.html) (no longer cited: [102] replaced it)
84. [moby #40046: Compose secrets permissions](https://www.github.com/moby/moby/issues/40046) (from RV; not re-checked)
85. [moby `volumes_unix.go` (mirror)](https://git.causa-arcana.com/kotovalexarian-likes-github/moby--moby/raw/commit/26855c780184c528446957bd77821c6f4c74b343/daemon/volumes_unix.go) (from RV; not re-checked)
86. [time_namespaces(7), Linux manual page](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)
87. [rust-lang/rust `RELEASES.md`](https://raw.githubusercontent.com/rust-lang/rust/master/RELEASES.md) (versions 1.97.1, 1.98.1 and 1.99.1)
88. [rust-lang/rust#161441: vacant vtable slot (Rust 1.98)](https://github.com/rust-lang/rust/issues/161441) (read through api.github.com, with #156742, #158993 and #161555)
89. [rust-lang/rust#163911: FFI `bool` return on x86_64](https://github.com/rust-lang/rust/issues/163911) (read through api.github.com, with #159317, #163917 and #142389)
90. [rust-lang/rust#163614: missing `wcslen`](https://github.com/rust-lang/rust/issues/163614) and its duplicate [#160827](https://github.com/rust-lang/rust/issues/160827) (read through api.github.com)
91. [rust-lang/rust#163947: macOS `rust-lld` and `libLLVM`](https://github.com/rust-lang/rust/issues/163947) (read through api.github.com, with #157205)
92. [httpx2: Transports](https://pydantic.dev/docs/httpx2/advanced/transports/)
93. [`@modelcontextprotocol/sdk` 1.32.2, `dist/esm/shared/protocol.js`](https://cdn.jsdelivr.net/npm/@modelcontextprotocol/sdk@1/dist/esm/shared/protocol.js)
94. [`@modelcontextprotocol/client` 2.4.0, `dist/src-CeKsbNLO.mjs`](https://cdn.jsdelivr.net/npm/@modelcontextprotocol/client@2.4.0/dist/src-CeKsbNLO.mjs)
95. [undici `Client.md`](https://raw.githubusercontent.com/nodejs/undici/main/docs/docs/api/Client.md), with [`lib/dispatcher/client.js`](https://raw.githubusercontent.com/nodejs/undici/main/lib/dispatcher/client.js), [`lib/global.js`](https://raw.githubusercontent.com/nodejs/undici/main/lib/global.js) and [`lib/dispatcher/agent.js`](https://raw.githubusercontent.com/nodejs/undici/main/lib/dispatcher/agent.js)
96. [MCP Python SDK `src/mcp/shared/_httpx_utils.py`](https://raw.githubusercontent.com/modelcontextprotocol/python-sdk/main/src/mcp/shared/_httpx_utils.py), with [`src/mcp/client/session.py`](https://raw.githubusercontent.com/modelcontextprotocol/python-sdk/main/src/mcp/client/session.py)
97. [Announcing Rust 1.98.1](https://blog.rust-lang.org/2026/09/03/Rust-1.98.1/) (found by search; the fetch proxy refuses this host)
98. [Linux `include/uapi/asm-generic/socket.h`](https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/asm-generic/socket.h) (master at 7.4-rc1)
99. [actions/runner-images: Ubuntu 24.04 readme](https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/Ubuntu2404-Readme.md), with the [22.04](https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/Ubuntu2204-Readme.md) and [26.04](https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/Ubuntu2604-Readme.md) readmes
100. [modelcontextprotocol/conformance README](https://raw.githubusercontent.com/modelcontextprotocol/conformance/main/README.md), with [`src/scenarios/index.ts`](https://raw.githubusercontent.com/modelcontextprotocol/conformance/main/src/scenarios/index.ts)
101. [Invariant Labs: MCP Security Notification: Tool Poisoning Attacks (2025-04-01)](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)
102. [httpx2 2.16.0 `_transports/default.py`](https://cdn.jsdelivr.net/gh/pydantic/httpx2@2.16.0/src/httpx2/httpx2/_transports/default.py), with httpcore2's [`_async/connection.py`](https://cdn.jsdelivr.net/gh/pydantic/httpx2@2.16.0/src/httpcore2/httpcore2/_async/connection.py)
103. [TypeScript SDK `packages/core-internal/src/shared/protocol.ts` at tag `@modelcontextprotocol/client@2.4.0`](https://raw.githubusercontent.com/modelcontextprotocol/typescript-sdk/%40modelcontextprotocol/client%402.4.0/packages/core-internal/src/shared/protocol.ts)
104. [crates.io API: crypto-bigint versions](https://crates.io/api/v1/crates/crypto-bigint/versions) (yanked flags and rust-version for 0.7.0–0.7.10)
105. [RUSTSEC-2026-0385 (ctutils)](https://raw.githubusercontent.com/rustsec/advisory-db/main/crates/ctutils/RUSTSEC-2026-0385.md)
