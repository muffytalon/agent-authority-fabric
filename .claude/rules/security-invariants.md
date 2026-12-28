# CLAUDE.md §4: Non-Negotiable Security Invariants (F-03 to F-16)

## Wire-Level JCS Parsing (F-03, F-04, F-05)

- serde_json silently drops duplicate keys, and while serde_json keeps 64-bit integers exact, I-JSON and JavaScript peers round integers outside [-(2^53 - 1), +(2^53 - 1)], causing peers to read different numbers. Always parse raw wire bytes via jcs::canonicalize / PepEngine::evaluate_raw(&[u8]) BEFORE any downstream processing.
- Canonicalize "-0" to "0" per RFC 8785 §3.2.2.3; reject leading zeros ("00", "-01"), lone UTF-16 surrogates, and integers outside [-(2^53 - 1), +(2^53 - 1)] on requests and on values that authorize decisions (the lenient-numbers cargo feature only widens the request profile to RFC 8785 fractions and exponents, still within that range; it does not affect tool results, which always use the result profile, and it is a test configuration).
- Normalize strings and keys to Unicode NFC before UTF-16 code-unit sorting and reject post-NFC duplicate keys.

## Guard Evaluation Order & Deferred Mutation (F-06)

- Inside Engine::evaluate, execute pure validation for G_pin (1) -> G_canon (2) -> G_prov (3) -> G_entity (4) -> G_amount (5) -> G_seq (6) -> G_budget (7) -> G_label (8) -> G_stepup (9).
- CRITICAL: Never mutate budget.reserved, budget.calls, budget.entity_uses, or insert a Held reservation in G_budget before G_label succeeds. Mutate state ONLY after all guards (1–8) pass. The only state change allowed on a denial is the F-09 ratchet.

## Collision-Resistant Idempotency Key (F-07)

- Compute downstream payment idempotency keys as "pep-" + b64url(SHA-256(episode_id.to_be_bytes() || reservation_id.to_be_bytes() || action_digest.as_bytes())).

## Two-Phase Budget & Ambiguous Aborts (F-10)

- AbortOutcome::DefinitelyNotExecuted releases the reservation and decrements reserved.
- AbortOutcome::Unknown (e.g., network timeout) transitions the reservation to ResState::NeedsReconcile and MUST keep the amount counted inside budget.reserved (fail closed).
- Journal each payment reservation when it is made, and write its forwarded record and the call's F-08 taint records to the journal before the call is forwarded; a syncer thread fsyncs them right behind, and a failed fsync makes the journal refuse every later append and leaves a marker that holds the next start, as below. Fsync any F-09 ratchet rise before the reply that depends on it. Fsync a boot record with the kernel's boot id when the PEP starts, and on SIGTERM or SIGINT make a fsynced stopped record the run's last; a run that ended on another kernel without one may have lost records, so start no episode until the operator's resume. Where no boot id can be read, fsync the forwarded and taint records before the call is forwarded. At boot, truncate a torn tail under the journal lock, but never a hole: a NUL with data after it is first copied, fsynced, to `<journal>.hole-N` and leaves the marker that holds the next start; `resume` journals its record before it removes the marker; reservations forwarded with no outcome, or with outcome unknown, return as NeedsReconcile, keyed by their original (eid, rid), and count against their intent.
- A NeedsReconcile reservation stays counted until the operator's `reconcile` ends it. `executed` commits its amount and keeps its entity use. `not_executed` needs a final negative for its F-07 key (the provider declined or voided it, or the broker recorded that it was never delivered), never the absence of a record; it releases the amount and the use, and counts as a decline. Fsync the `reconciled` record before either takes effect. The entity stays blocked while any other unresolved reservation names it. `executed` is final; `not_executed` may be corrected only to `executed`, which counts the amount and the use again.

## Cross-Episode Taint & Causality Laundering (F-08, F-09)

- F-08: Agent writes (MutatingInternal tools, StoreWrite arguments) record UntrustedAgentWrite at decision time under the normalized (uri, key) and under content digests of values accepted by is_taint_indexable. Location taint applies to leaves of every type (and trusted tools use location-only taint); bare numbers, booleans, null, and short strings are never content-indexed.
- F-09: Whenever a guard denies a call involving confidential inputs, ratchet episode.context_conf upward (state.context_conf = state.context_conf.max(call_max_conf)) and return only "PEP_DENIED" or "PEP_UNAVAILABLE" via PepError::to_agent_code().

## TOCTOU-Safe Socket Binding (F-11, F-12)

- Before unlinking an existing socket or calling UnixListener::bind(path), verify via symlink_metadata that the parent directory is a real directory owned by geteuid() with mode (mode & 0o027) == 0 (0750 or 2750 setgid, or tighter), and any existing file at path is a socket (is_socket()) owned by geteuid(). Set socket permissions to 0660, and verify after bind that the socket is owned by geteuid(), has mode 0660, and has a group (gid) equal to the parent directory's group.
- Before unlinking or binding, take an exclusive File::try_lock on <socket>.lock, opened with O_NOFOLLOW | O_NONBLOCK (from nix::libc, through custom_flags), created if absent with create_new and then set to exactly 0600, and checked by fstat (regular file, mode 0600, owner euid, nlink 1). Hold it for the listener's lifetime, and never remove the lock file.

## Trusted Values & Host Authority (F-13)

- Trusted values come only from record_trusted_input (which requires &HostAuthority) or from the signed trusted_fields of a tool pinned as Trusted, with no taint. Agent connection threads never hold HostAuthority; they send an episode's actor messages that cannot express approve, trusted input, end or abort. Inside the actor, only the host-message handler takes &HostAuthority; the agent-message handler's signature never does. approve_step_up, record_trusted_input, end_episode, resume and reconcile run only for control-socket messages from the operator uid, and the agent's uid is never the operator's, the broker's or the PEP's (only a test config may set `test_shared_uids`). No agent message changes a reservation: an agent disconnect releases one only before its point of forwarding, through release_unforwarded, which needs no HostAuthority and refuses a Forwarded reservation; after that point a reservation ends only through settle, behind HostAuthority, with the broker's explicit outcome or an upstream timeout; one left NeedsReconcile, by settle or at boot, ends only through reconcile, behind HostAuthority, while its intent has no live episode. Undeclared arguments, those not in the tool's pinned argument policy, are rejected at every depth for every tool, and every call's arguments must satisfy the tool's pinned strict schema (L1), whose leaves are exactly the policy's argument pointers.

## Payment Amount Witness & Binding (F-14)

- Each payment amount (and currency, when bound) needs a Trusted witness: either the latest bound lookup (amount_binding) of the same entity or a host trusted input. A matching value anywhere else never authorizes a payment.

## Step-Up Gate (F-15)

- A reservation in AwaitingStepUp stays counted in reserved, and gets no commit, Ticket, or Call Proof until it is approved via approve_step_up.

## Canonical Forwarding (F-16)

- Only bytes built by forward::tools_call_request from the engine's canonical tool name and arguments, with a PEP-built _meta, are sent downstream; never the agent's wire bytes, id or _meta.
