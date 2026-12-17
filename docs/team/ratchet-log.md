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
