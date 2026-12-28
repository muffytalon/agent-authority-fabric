# CLAUDE.md §5: Clean-Session Audit Gate

The owner's rule (2026-12-03): a session's "done" is a claim. A separate, clean session audits the work before it leaves this machine, and nothing is accepted as done without that proof.

- Every pushed commit range needs `VERDICT: PASS` from `scripts/audit.sh BASE..TIP`. The script runs `.claude/agents/auditor.md` as a separate headless session and judges the range against BASE's rules.
  - `.githooks/pre-push` takes the base from the remote and runs the audit for any tip without a covering stamp. It refuses a FAIL.
  - In the main clone, the PreToolUse guard refuses a push of an unaudited HEAD before git starts. So run `scripts/audit.sh <upstream tip>..HEAD` in the background first.
- A FAIL goes to the owner with its report (`reports/gate1-logs/audits/<tip>.md`), unedited.
  - Fix the findings in new commits, then audit again.
  - Never argue a finding away, edit a report, or narrow the range to drop the commit a finding names.
- Some PASSes need the owner's accept before they stamp: a range that changes a guard or owner-owned file (`.claude/`, `.githooks/`, `scripts/audit.sh`, `scripts/audit_test.py`, `scripts/loop.sh`, `.github/workflows/`, `.gitattributes`, `docs/team/MEMORY.md`, `docs/team/ratchet-log.md`, `docs/team/review-protocol.md`, `docs/reference/runbooks/audit.md`, any CLAUDE.md or CLAUDE.local.md), a range whose BASE has no brief, or a report whose "Loosenings for the owner" list (loosenings, and owner decisions the verdict relies on) is not `none`.
  - Only the owner accepts, at a terminal, with a passphrase.
  - An agent never runs the owner commands, and never writes in `.git/pep-audit/` or `.git/pep-loop/`.
- The auditor is read-only and fails closed: any checklist item it could not check makes the verdict FAIL.
- `docs/reference/runbooks/audit.md` says what the gate cannot stop. Never use one of those gaps.
