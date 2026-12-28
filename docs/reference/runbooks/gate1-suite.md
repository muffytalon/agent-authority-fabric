# Runbook: the Gate 1 suite (L3)

```bash
PEP_SECRETS_DIR=~/.config/pep-gate1/secrets python3 compose/gate1.py [--runs N] [--skip SUITE ...]
```

`compose/gate1.py` runs check, kit, checks, checks-cargo, mutations, conformance, sabotage and latency one after another, each as its own Compose project from empty volumes. It then writes `reports/Gate1 results.md`, with the tree each suite ran on. A full run takes several hours.

## Before you start
- The machine is quiet: no analysis scripts and no other Compose projects (FG-2).
- The images were built from the tree you are certifying. After any sabotage or probe build, rebuild and confirm (FG-11).
- The secrets directory: `~/.config/pep-gate1/secrets`, mode 0700, owned by you, with the broker credentials owned 20003 and the `.sha256` files owned by the tools' uids. Signer keys stay in `~/.config/pep-gate1/signers`.

## `--skip` and provenance
`--skip SUITE` reads that suite's last log in `reports/gate1-logs/` instead of running it. A result put together this way must name every suite's tree, which the report does. "Gate 1 met" is claimed only for a run where every suite ran afresh on one tree.

## What to record (P-2)
Record every official G4 block, failed ones included, in the same commit as the report. Until R-04's ledger exists, that means `compose/latency.py`'s `EARLIER_RUNS` string (FG-8).

## Sabotage
`compose/sabotage.py` copies the tree, wraps each defence in a `PEP_SABOTAGE` switch, and runs the attacks that each switch should break. It takes about 80 minutes, and `--status` reports progress from another terminal. It covers all 66 attacks: a baseline with every switch off, then 47 runs, each with the switches that should break its attacks. Four of them, marked "all layers off", remove every layer that would stop an attempt; `--run "all layers off"` runs those alone, after the baseline. The report does not count the attacks in `HELD_NOT_PROVEN`, which are held, not proven ([gate1.md](../gate1.md), G1); the run fails if any other attack is left unproven, or if one of those is no longer caught. `--resume` keeps the baseline and every finished run, but runs again any run with an attack that has no verdict ("did not run" or "timed out", as a VM pause that stalls Docker leaves them, FG-1); the report lists each first attempt under "Run again on resume", and `--status` says how many runs a resume would run again.
