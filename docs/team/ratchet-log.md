# Ratchet log

Append-only. One line for every rule added, tightened, loosened or removed in [MEMORY.md](MEMORY.md). Loosening or removing a rule needs the owner's approval, quoted here.

| Date | Change | Entry | Origin | Approved by |
|---|---|---|---|---|
| 2026-11-29 | added | P-1 to P-11 | The Week 2 adversarial review (`reports/Week2 adversarial review.md`) | — (adding needs no approval) |
| 2026-11-29 | added | FG-1 to FG-12 | The Week 2 sessions and the review | — |
| 2026-11-29 | tightened | FG-9, FG-12 | R-01 and R-03 fixed: holes are kept and hold; shared uids need the test flag | — |
| 2026-11-30 | tightened | P-3, P-4 now bind Gate 1's thresholds | G1 counts only attacks proven able to fail, G3 only distinct inputs; Gate 1 reads NOT met until R-05 and R-11 land | The owner, 2026-11-30: "Count proven/distinct" |
| 2026-11-30 | added | FG-13 | Two sessions at once: a worktree's edits are outside the hooks, and cargo beside an image build risks the VM's memory | — |
| 2026-12-04 | tightened | Workflow 3: every pushed range gets a clean-session audit (CLAUDE.md §5) | The owner, 2026-12-03: "Use a second, clean session to audit the work of the first. Never accept 'done' without proof" | — (tightening needs no approval) |
| 2026-12-04 | added | FG-16 | A pre-push edit took effect for a live session mid-push (footguns.md) | — |
| 2026-11-29 | added | Workflow 1 to 6 | The Week 2 adversarial review, with P-1 to P-11 (commit 0bfa22b). Logged late, with A-08's commit (sweep for audit A-09) | — |
| 2026-12-03 | added | P-12 | The owner, 2026-12-03: certainty over reasoning (commit 5c61f99). Logged late, with A-08's commit (audit A-09) | — |
| 2026-12-03 | tightened | FG-2: any other session's work perturbs a G4 block, not only analysis scripts | footguns.md FG-2, "It is not only scripts (2026-12-01)": 4 of 5 G4 misses fell while another session was active (commit 5c61f99). Logged late, with A-08's commit (audit A-09) | — |
| 2026-12-03 | added | FG-14, FG-15 | R-23 (bare line pins) and R-24 (one target dir, many checkouts) in the review (commit 5fe08cc). Logged late, with A-08's commit (audit A-09) | — |
| 2026-12-17 | loosened | FG-12: the D2 spike's real-PEP runner (`spikes/d2-transport/real_pep.py`) may set `test_shared_uids`, beside the e2e and RV5 worlds | Audit A-08 of `9467f16..5c3c536`: the spike set the flag outside tests. It runs every component as one user in a fresh temporary directory, as the test worlds do | The owner, 2026-12-05: "Approve spike" |
| 2026-12-17 | added | P-13 | The owner, 2026-12-05: retro practice 18, from the D7 review; probe R9 (core.fsmonitor ran on a plain `git status`) | — (adding needs no approval) |
| 2026-12-17 | loosened | The PreToolUse guard (`.claude/hooks/loop_guard.py`, CLAUDE.md §2 and §5) no longer refuses a git call hidden behind a `$$'` prefix (`A=$$'\' git push --no-verify #'`): round 6's guard refused that shape, round 7's lexer does not. It is listed as a deliberate evasion in `docs/reference/runbooks/audit.md`, "What it cannot stop" | Meta-audit 8, Z-01 (S2); audit E-01 of `5c3c536..d21af48`. Trade-off (P-5): a session setting out to skip pre-push can push an unaudited commit with this prefix; meta-audit 8 counted 0 such shapes in 7,148 project commands. The fix it checked on a copy stays in its report | The owner, 2026-12-06 05:55Z: "List Z-01 as deliberate, fix Z-02 in round 8" |
