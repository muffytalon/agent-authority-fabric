# Runbook: CI (L3)

The workflow is `.github/workflows/ci.yml`. It runs on push, on pull requests, weekly (Mondays 06:17 UTC) and by hand.

| Job | Runs | Typical failures |
|---|---|---|
| `verify` | CLAUDE.md §2's first seven commands, then `compose/checks.py --cargo`, then the G5 getrandom check | e2e timing under parallel worlds (fixed by `575b486`) |
| `ignored-tests` | The peercred tests on the runner's kernel, and the `#[ignore]` ones as root | Kernel differences in `SO_PEERPIDFD` |
| `attacks` | `rv5_attacks` (release, single-threaded), then `rv5_fuzz` | — |
| `compose` | `make-config.py` must match `config/`, then throwaway credentials, then check, kit, checks, conformance and mutations | G3's boot-second probe (FG-3, FG-4; fixed by `9467f16`) |

## Reading a failure
```bash
gh run list --limit 20
gh run view <run-id> --json jobs -q '.jobs[] | "\(.databaseId) \(.name) \(.conclusion)"'
gh api repos/muffytalon/agent-authority-fabric/actions/jobs/<job-id>/logs | grep -E 'FAIL|panicked|assertion'
```

`gh run view --log-failed` returns nothing with the `gh` installed here; use the jobs API above. `gh pr edit` fails on a GraphQL deprecation; use `gh api -X PATCH repos/<owner>/<repo>/pulls/<n> -F body=@file`.

## Security posture of the workflow
Actions are pinned to commit SHAs, permissions are `contents: read`, and checkouts use `persist-credentials: false`. The credentials are created per run and guard only the stubs. CI never runs `sabotage.py` or `latency.py`.
