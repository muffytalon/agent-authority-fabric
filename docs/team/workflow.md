# Workflow

How a session works on this repo. The rules in CLAUDE.md and the `.claude/rules/` files it lists come first; this file adds the order of work, the gates on each step, and what to record.

## A change, start to finish
1. **Read first.**
   - [MEMORY.md](MEMORY.md), then the reference page for the area you'll touch ([docs/reference/README.md](../reference/README.md)).
   - Then the open findings for that area in `reports/Week2 adversarial review.md`.
2. **Decide what needs the owner.** A change to a security invariant (CLAUDE.md §4), a gate's definition or measurement, a lint, or a pinned dependency needs the owner's decision first (P-5). Ask one question, with a recommendation.
3. **Write the test that fails first**: for a fix, the probe that shows the flaw; for a feature, the property (P-1, P-11).
4. **Make the change.**
   - Keep library code within CLAUDE.md §3 (no `unsafe`, no indexing, checked arithmetic, documented items).
   - Write comments to P-10.
5. **Verify.** Run CLAUDE.md §2's eight commands, in WSL, with `CARGO_TARGET_DIR=$HOME/.cargo-target/pep-sidecar` and `RUSTFLAGS='-D warnings'`. Every one must pass with zero warnings. Run them with `scripts/loop.sh`: git's pre-commit and pre-push hooks refuse any tree without a stamped pass.
6. **Review.** Run [review-protocol.md](review-protocol.md) at the depth the blast radius calls for.
7. **Record.**
   - The plan's as-built log gets the change and what it was checked against.
   - A fixed finding is marked fixed in the review report, with the commit.
   - Anything that generalizes becomes a principle or a footgun (the ratchet).
8. **Commit and push only when the owner asks.**
   - Before a push, run `scripts/audit.sh <upstream tip>..HEAD` in the background. A separate, clean session audits the range, and the push needs its PASS (CLAUDE.md §5). A FAIL, or a range that changes guard or owner-owned files, goes to the owner with the report.
   - End the commit message with the attribution line in force.
   - Never commit secrets or `.claude/settings.local.json`.

## Gate runs
- **An official block runs alone on the machine** (FG-2).
  - Note the tree (`git rev-parse HEAD`), the date and every change to the environment since the last block, such as tmpfs, warm threads or CPU caps.
- **Every official block is recorded, whether it passed or not** (P-2).
  - Re-running only the runs that missed and merging the results is forbidden.
  - A new attempt is a new, complete block.
- **A gate report says which tree each suite ran on,** and lists the conditions the result depends on.
- **Sabotage results and G4 exist only on this machine** (they are not in CI). Keep their logs under `reports/gate1-logs/` and summarize them in the committed report.

## Long-running jobs
- Run them in the background, and have them write a marker or exit code you can wait on (FG-6).
- When the owner asks for progress, report what has finished and what hasn't, without polling in a tight loop.

## Docker hygiene
- Scope cleanup to one project (`docker compose -p <project> down -v`). Never remove every container or image.
- Images built from a sabotaged or probe tree must be rebuilt from the real tree before any official run (FG-11).

## Where work goes
| Kind | Location |
|---|---|
| Temporary files, probe trees, captures | The session scratchpad |
| Gate logs and diagnostics | `reports/gate1-logs/` (gitignored) |
| Audit reports | `reports/gate1-logs/audits/<tip>.md` (gitignored) |
| Results others will read | `reports/*.md` |
| Team rules | `docs/team/` |
| Code reference | `docs/reference/` |
