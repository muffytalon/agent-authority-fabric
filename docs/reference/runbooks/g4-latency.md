# Runbook: G4 latency (L3)

```bash
PEP_SECRETS_DIR=~/.config/pep-gate1/secrets PEP_LOAD_RUNS=10 python3 compose/latency.py
```

This runs project `pep-load`, with `compose/load.yaml` over `compose.yaml`. The load is 44 episodes at 4 calls per second each, open loop, with 500 warm-up calls and then 10,000 measured, per run. The gate is O1's: the agent-side time less the tool's own `tool_us`, at p99, at most 25 ms in every run.

## Conditions the result depends on (disclose them)
The report's "The run" section lists them too (R-18).
- R1 (c): `forwarded` and `taint` records are fsynced behind the forward.
- 64 warm threads per pool (`limits.warm_threads` defaults to `connections`, capped at 64).
- The stub tools' state is on tmpfs (`compose/load.yaml`).
- The PEP is capped at 2 CPUs (`cpus: ${PEP_LOAD_CPUS:-2}`).
- The decision log is on a disk-backed volume (R-08), and its `allow` record is written before the forward.

## Diagnostic switches (never in an official block)
| Switch | Does |
|---|---|
| `PEP_LOAD_RAW=DIR` | Writes each run's calls, probes and full logs to `DIR` |
| `PEP_LOAD_DISK_PROBE=0` | Leaves out the disk probe |
| `PEP_LOAD_EXTRA_COMPOSE=FILE[:FILE]` | Layers overrides on top |
| `PEP_LOAD_CPUS=N`, N other than 2 | Changes the PEP's CPU cap |
| `PEP_LOAD_GAP_MS=N`, N other than 250 | Changes each episode's gap between calls |

The diagnostic scripts live in `reports/gate1-logs/diag/` (gitignored): `sample.py` (10 Hz cgroup samples), `timeline.py` (hop segments A to G), `stalls.py` and `classify.py`.

## When a run misses
1. Check whether the VM paused: look for gaps in the sampler and for `hv_utils: TimeSync` in `journalctl -b -1` (FG-1).
2. Look at the probe columns. A late sleep means CPU; a slow `sync_data` means disk.
3. A new attempt is a new, complete block. Never re-run only the runs that missed and merge them (P-2).
