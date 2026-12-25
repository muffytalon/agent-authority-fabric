# `src/journal.rs`: R1 (L2)

What must survive a restart: payment records, taint, the ratchet, quarantines, and the run markers `boot`, `stopped` and `resumed`.

## Writes
| API | Line | Durability | Used for |
|---|---|---|---|
| `commit` | `:1099` | Returns after the fsync | Ratchet rises, `boot`, `resumed`, `quarantine` |
| `write_ahead` | `:1112` | Returns after the write; the syncer fsyncs right behind. Fsyncs first when there is no boot id | `forwarded`, `taint` (`JournaledLabels::record_all`, `:1362`) |
| `enqueue` | — | Returns once the record is queued | `reserve`, `outcome` (losing one fails closed) |
| `close` | — | Fsyncs the record, which becomes the run's last | `stopped` (the signal thread, `src/main.rs:427`) |

The writer thread (`run_writer`, `:1259`) keeps records in order. `spawn_syncer` (`:1222`) fsyncs behind it. A failed fsync makes the journal refuse every later append, and leaves a marker (`mark_unsynced`, `:944`; `make_marker`, `:954`; `unsynced_marker`, `:936`).

## Boot
1. `Journal::open` (`:787`) takes the lock and reads the file.
   - A torn tail (a partial last line, then only zeros) is truncated.
   - A hole (a NUL with data after it) is first copied, fsynced, to `<journal>.hole-N` (`keep_aside`, `:881`), and boot leaves the unsynced marker (`make_marker`). Only then is anything truncated, so the hold is in place before any record is erased. `Journal::hole` reports the copy. If the copy or the marker fails, boot stops with the file untouched (R-01, fixed 2026-11-29).
2. `replay` (`:563`) rebuilds the ledgers, taint, quarantines and unresolved reservations. A reservation that was forwarded with no outcome, or with outcome unknown, returns as `NeedsReconcile`.
3. `boot_id` (`:686`) and `unclean_stop` (`:708`) decide the hold. They hold when the last run was on another kernel with no `stopped` record, or when the marker exists; `resumed` clears it.

## Before you change it
- `a_hole_is_kept_aside_and_holds_episodes_until_resume` and `a_hole_that_cannot_be_kept_stops_boot_with_the_journal_untouched` hold R-01's fix.
- Records are one JCS line each. A blank or unparsable *complete* line stops boot, while a partial last line is a torn tail.
- Keep the order safe for holds: write the record that keeps a hold before removing anything that set it (P-7).
