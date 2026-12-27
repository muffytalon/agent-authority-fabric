# Footguns, with evidence

Each footgun has an ID from [MEMORY.md](MEMORY.md), what happens, how it showed itself, and what to do about it. Add a new one when something bites twice, or once badly.

## FG-1: the WSL2 VM disappears
- **What happens.** Windows pauses or shuts the VM down without warning: the host sleeps, an update installs, memory runs short. `/tmp` is wiped on reboot, and the session scratchpad (`/tmp/claude-1000/...`) goes with it.
- **How it showed.** A latency block had gaps in its 10 Hz cgroup samples, and `journalctl -b -1` showed `hv_utils: TimeSync` and "Clock change detected" at the moment a run collapsed (2026-11-24).
- **What to do.** Anything worth keeping goes under `reports/gate1-logs/` (gitignored) or into the repo. When a long run dies, check `journalctl -b -1` before blaming the code.

## FG-2: watching a G4 block changes it
- **What happens.** Analysis scripts (sample.py, timeline.py) running in `/non-systemd` during a block take CPU and disk away from the PEP.
- **How it showed.** Instrumented and quiet blocks differed: 9 of 10 against 6 of 10 runs met G4 on 2026-11-27.
- **What to do.** Run the diagnostics in a separate block, which is never the official one.
- **It is not only scripts (2026-12-01).** Four interleaved diagnostic blocks on 5a8c12b, pep-log on disk and on tmpfs, met G4 in 15 of 20 runs. 4 of the 5 misses fell in the 7 runs during which another Claude session was active, by its transcript, and 1 in the 13 quiet runs (that one a 175 ms disk flush). The worst block, 2 of 5, ran while a session that was "holding cargo and Docker" edited Rust in its own worktree at about 30 transcript entries a minute; neighbour CPU in the stalls reached 3 to 9 CPUs. Official block 3d5679b (6 of 10) overlapped two sessions' work. Before an official block, every other session goes idle, not just off cargo and Docker, and nothing builds images in the minutes before it.

## FG-3: the broker's boot second
- **What happens.** The replay cache refuses every proof with `iat <= boot_second` (`src/tokens.rs:1324-1326`). That is deliberate: it stops a proof from just before a restart being replayed after it.
- **What to do.** Wait 1.1 s after the broker starts before sending real traffic. Nine call sites do this today (R-15 asks for one helper).

## FG-4: drift polls and broker downtime
- **What happens.** Each server is polled every `drift_poll_ms` (5,000 by default), ±20% (`src/main.rs:626-640`). A poll that fails suspends the server until the next poll that succeeds (`src/main.rs:608`). Calls to a suspended server are denied (`src/engine.rs:1857`).
- **How it showed.** The G3 boot-second probe failed in CI on 2026-11-22 and 2026-11-29: a poll fell inside the broker's restart window (`9467f16`).
- **What to do.** Restart the broker right after a poll of the server you need (`compose/kit.py` `next_poll`).

## FG-5: `docker compose up` is slow
- **What happens.** From the poll to the broker's boot took about 4 s with `compose up`. `docker start` on the existing container takes well under a second.
- **What to do.** Use `docker start` when the timing matters, and `compose up --wait` only to wait for health.

## FG-6: `pgrep -f` finds itself
- **What happens.** `until ... ! pgrep -f 'kit.py --only G3'` never exits, because the loop's own command line contains the pattern.
- **What to do.** Wait on an explicit PID, or on a marker file the job writes when it finishes.

## FG-7: substring checks for secrets
- **What happens.** `"eyJ" in log` matches random base64url about once per 262,144 characters. With about 700 random characters per e2e decision log, that is roughly 1 in 200 runs (seen once, 2026-11-29).
- **What to do.** Match the credential's structure: a JWS is `eyJ`, then base64url, then a dot. The check lives in two places, `tests/e2e.rs` `jws_at` and `compose/check.py` `JWS`; change them together (P-9).

## FG-8: the G4 report forgets
- **What happens.** `compose/latency.py` rewrites `reports/Gate1 latency report.md` on every block. Its history section is a string in the script (`EARLIER_RUNS`).
- **What to do.** Until the ledger in R-04's fix exists, add each official block to that string, failed blocks included, in the same commit.

## FG-9: journal holes
- **What happens.** Before the R-01 fix, boot truncated at the first NUL, erasing the records after a hole (proven by probe A). Now boot copies a journal with a hole to `journal.jsonl.hole-N`, fsynced, and leaves the unsynced marker, so no episode starts until `resume`. Only the records before the hole replay.
- **What to do.** Read the `.hole-N` copy and check its payments against the provider's own records, by F-07 key, and its writes against the tools, before you send `resume`. The broker's log is never fsynced, so the same crash can lose its last lines: a line missing there proves nothing. End each payment found unresolved with `reconcile` (`src/control.rs`). Never delete a copy, and never hand-edit the journal.

## FG-10: CLAUDE.md is CRLF
- **What to do.** Edit it with Python using `newline=""`, or another CRLF-aware tool. A plain `sed` or heredoc rewrite mixes line endings.

## FG-11: stale binaries from cargo's mtimes
- **What happens.** Docker's COPY keeps mtimes, and cargo's cached target trusts them, so a tree that is older than the cache ships the old binary.
- **How it showed.** A sabotaged build's PEP turned up in the next images built from the clean tree.
- **What to do.** The Dockerfile `touch`es the sources before building (`Dockerfile`, build stage). After any sabotage or probe build, confirm with `strings` on the binary.

## FG-12: one uid for everything
- **What happens.** `tests/e2e.rs` and `tests/rv5_attacks.rs` run every component as the test user, so the control socket's peer check passes for the agent. Since the R-03 fix, the PEP refuses that unless the config sets `"test_shared_uids": true`, and those worlds set it. So does the D2 spike's `spikes/d2-transport/real_pep.py`, which runs the real PEP the same way (the owner's approval, 2026-12-05, audit A-08).
- **What to do.** Never set the flag in Compose or production, and never copy a test config there.

## FG-13: a second worktree is outside the hooks, and the VM is small
- **What happens.** The PostToolUse and Stop hooks `cd "$CLAUDE_PROJECT_DIR"`, the main clone. An edit in another worktree triggers a `cargo check` of the main clone, which says nothing about the edit, and the Stop hook looks only at the main clone's diff. The WSL VM has about 3.5 GB of memory, and the sabotage run builds its own images with cargo inside Docker.
- **How it showed.** Two sessions on R-05/R-11 and R-07 to R-15 at once, 2026-11-30: one ran G3 and the full sabotage run while the other edited in `../agent-authority-fabric-r07`.
- **What to do.** In a second worktree, run `cargo check` and `scripts/loop.sh` there yourself. Agree with the other session before any cargo run while a gate or sabotage run is live, and wait for its word.

## FG-14: bare line pins rot unseen
- **What happens.** `docs/reference` pins code lines as `src/x.rs:N` and, under a heading or in a table row that names one file, as a bare `:N`. A script that remaps only the first form across a change leaves every bare pin where it was.
- **How it showed.** The R-07 to R-15 commit remapped 29 `path:N` pins and none of the bare ones; on `5a8c12b` about 60 pins no longer named their line, some stale since the reference was written (R-23).
- **What to do.** After moving code, remap both forms from the old tree, then check each pin against the symbol its row names: a pin is right when its line holds that symbol. Ranges and pins without a symbol need a person.

## FG-15: one target dir, many checkouts
- **What happens.** CLAUDE.md §2 puts every build in `$HOME/.cargo-target/pep-sidecar`. Cargo hashes a path package relative to its root, so the main clone, a worktree and a probe tree build the same artifact names, and it judges them fresh by comparing source mtimes with the last build. A tree whose files are older than another checkout's last build gets that checkout's binaries, and its clippy results from cache.
- **How it showed.** 2026-12-03: the probe tree (`5a8c12b` and a new test) built at 06:19; the loop in `../agent-authority-fabric-r07` at 06:26, on files last edited 2026-12-01, ran the probe's test binary, so a test of a fix failed with the old code (R-24).
- **What to do.** `scripts/loop.sh` touches every Rust source of the tree it tests before its first step. Before cargo by hand in a second checkout, run `find src tests -name '*.rs' -exec touch {} +`.

## FG-16: the main clone's gates are every session's gates
- **What happens.** Git runs `.githooks/` and Claude Code runs `.claude/hooks/` from the main clone's working tree. An edit to them takes effect at once, before review or commit, for every live session. Bash reads a hook script as it runs, so a hook edited while another session's git runs it can run a mix of old and new lines.
- **How it showed.** 2026-12-04: this session's first edit of `.githooks/pre-push` (the audit gate) landed at 08:49:38. Another session's `git push` updated the remote at 08:49:42. No audit report exists, so that push most likely ran the old hook. From then on, every session's push needed an audit stamp that no one had yet reviewed.
- **What to do.** Build and test gate changes in a copy or a scratch clone, as `scripts/audit_test.py` does. Tell the other live sessions before changing a hook in the main clone, and change it only when none is committing or pushing.
