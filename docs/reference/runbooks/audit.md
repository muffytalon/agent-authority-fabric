# Runbook: the clean-session audit (CLAUDE.md §5)

`scripts/audit.sh BASE..TIP` has a separate headless Claude session audit the range. It looks for ways the agents that wrote the range may have bypassed CLAUDE.md, the rules, the gates or the evidence. The auditor's brief, with its checklist A to F, is `.claude/agents/auditor.md`.

## Commands
| Command | What it does | Exit |
|---|---|---|
| `scripts/audit.sh BASE..TIP` | Audits the range. On an exact `VERDICT: PASS` it stamps TIP, unless the owner must accept it (below). | 0 stamped; 1 FAIL, or the owner must accept; 2 no verdict, a refused range, a refused run, or another audit running; 3 an empty range, with no stamp |
| `scripts/audit.sh --check TIP [BASE]` | Says whether TIP has a stamp from a real audit run. With BASE, the audited range must reach back to BASE. | 0 stamped; anything else not |
| `scripts/audit.sh --owner-passphrase` | **The owner only, at a terminal.** Sets the owner passphrase, or changes it by giving the current one. | 0 set |
| `scripts/audit.sh --owner-accept TIP` | **The owner only, at a terminal.** Stamps a PASS that needs the owner, after reading the report, with a reason and the passphrase. It never accepts a FAIL. | 0 accepted |
| `python3 -I scripts/audit_test.py` | Runs the script's own cases with a fake CLI. The test swaps in a copy of the script with only its trust-roots block replaced. | 0 |

### pre-push
`.githooks/pre-push` checks every pushed tip, and takes its base from the remote, never from a local ref:
- **The base.** For an existing remote ref, git reports the remote's old tip. For a new ref, the hook reads the remote's `main` with `git ls-remote`.
- **Tags, replace refs and grafts.** A tag counts as the commit it names. Replace refs and grafts are off (`GIT_NO_REPLACE_OBJECTS`, and `GIT_GRAFT_FILE=/dev/null/grafts`, a file that cannot exist, so git prints no deprecation hint), so neither `git replace` nor `.git/info/grafts` can stand another commit or history in for a tip or its base.
- **Nothing new.** A tip equal to its base passes.
- **A rewrite.** A tip that does not descend from its base is refused; only the owner pushes that.
- **The stamp.** A tip needs a stamp whose audited range reaches back to the base. With none, the audit runs in the hook.

### When the owner must accept a PASS
1. The range changes a guard or owner-owned file:
   - `.claude/` and `.githooks/`;
   - `scripts/audit.sh`, `scripts/audit_test.py` and `scripts/loop.sh`;
   - `.github/workflows/` and `.gitattributes`;
   - `docs/team/MEMORY.md`, `docs/team/ratchet-log.md` and `docs/team/review-protocol.md`;
   - this runbook;
   - any `CLAUDE.md` or `CLAUDE.local.md`.
2. BASE holds no auditor brief, so the brief came from TIP or HEAD: a brief the range could have written.
3. The report's "Loosenings for the owner" list is not `none` alone: it names a loosening or an owner decision the verdict relies on, it has a note beside or below `none`, or the report has no such list or more than one. See "A PASS that needs the owner" below.

## How one run is isolated
- **What it sees.** Each run gets a fresh folder under `~/.cache/clean-audit-runs/`. In it are a scratch clone (`REPO`) and a checkout of TIP (`TREE`). The clone holds every branch of the repository, not only the one checked out, so the auditor can tell which branch holds TIP whichever ref is pushed; it has no remote. The checkout is not `git archive`, so `export-ignore` hides nothing, and it leaves out every `CLAUDE.md`, `CLAUDE.local.md` and `.claude/`. The run reads BASE's rules through git.
- **What may not load.** The run refuses to start if a `CLAUDE.md`, `CLAUDE.local.md` or `.claude/` sits on the folder's path, or if `~/.claude/CLAUDE.md` or `~/.claude/rules` exists, because the session would load them.
  - Settings come from `--setting-sources project`, and the folder has none, so no user hooks run.
  - Auto-memory is off.
  - No MCP server loads (`--strict-mcp-config` with an empty `--mcp-config`). Without them, the account's claude.ai connectors load with their instructions; a probe showed it.
- **Which brief and CLI.** The brief is BASE's. The home comes from the passwd entry, never from HOME. The CLI is the highest-version one under the VS Code extension folder, or `~/.local/bin/claude`, never one from PATH. It runs under `/usr/bin/env -i`.
- **What the caller's environment cannot change.** `audit.sh` and `pre-push` run in bash's privileged mode (`#!/bin/bash -p`), which reads no `BASH_ENV` and imports no shell functions.
  - `audit.sh` drops every exported variable, then sets `PATH=/usr/bin:/bin`, so no `HOME`, `GIT_DIR` or `GIT_TEMPLATE_DIR` of the caller's reaches git or the CLI. With no `HOME`, its git reads no user config; it reads no replace refs or grafts either.
  - `pre-push` puts the system directories first on PATH, so the loop still finds cargo. It clears `BASH_ENV` for the scripts it runs, and turns replace refs and grafts off for itself and for them.
  - `audit_test.py` plants a fake `env`, `git`, `python3`, `bash` and `timeout` on PATH, a `BASH_ENV`, exported functions, a `HOME` whose git config installs hooks, a `GIT_TEMPLATE_DIR`, a caller's `GIT_DIR`, a replace ref and a grafts file, and fails if any of them takes effect.
- **What the auditor may do.** Read, Grep, Glob, and an allowlist of Bash commands, in `dontAsk` mode. That mode refuses everything else, apart from the CLI's own read-only built-ins: `echo`, and `sed -n` with a print command, ran in a probe. It may read the raw logs in `reports/gate1-logs/`.
  - Git runs only as `git -C REPO <verb>`, with verbs that cannot write (`log`, `show`, `diff` and the like). Git on any other path, `-c`, and verbs such as `config` or `tag` are refused, and `--output`, `-O`, `--open-files-in-pager` and `--ext-diff` are denied.
  - The other commands (`grep`, `cat`, `head` and the like) have no option that writes a file or runs one. `sed`, `sort`, `uniq`, `rg`, `file` and `git grep` are left out because they do: a probe showed `sed -n` with `-i`, `w` or `e` allowed on files under the run folder.
  - The CLI refuses output redirection itself. Network tools are denied.
  - No user or system git config reaches the auditor's git (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`).
  - `audit_test.py` fails if the allowlist grows past its own copy of these lists, if a deny goes, if a tool beyond Read, Grep and Glob is allowed, or if an MCP server could load.
- **Data, not prompt text.** The guard-file list and each commit's loop-stamp status reach the auditor as files.
- **After the run.** The refs and the stamp files of both gates are hashed before and after the run. Any change means no stamp, and the tip's stamp files are removed.
- **What makes a stamp.** Only an exact first line `VERDICT: PASS`, with `is_error` false and the session's transcript on disk. The transcript must agree: its prompt is this range's, and its own final answer is that PASS.
  - `--check` then needs the stamp's session to be a UUID, and its transcript to be in an audit run's project folder (`*-clean-audit-runs-*`), to begin with the prompt for exactly the stamp's range (`Audit BASE=<base> TIP=<tip>.`), and to end with that session's own answer, whose first line is `VERDICT: PASS`.
- **Where things land.**
  - Report: `reports/gate1-logs/audits/<tip>.md`.
  - Raw result and stderr: the run folder named in the report.
  - Transcript: `~/.claude/projects/-home-<user>--cache-clean-audit-runs-<run>/<session>.jsonl`. The Archivist can read it like any other session.

## When it does not pass
| Outcome | What to do |
|---|---|
| `VERDICT: FAIL` | Give the owner the report unedited. Fix the findings in new commits, then audit again. Never edit a report, argue a finding away, or narrow the range. For a FAIL the owner judges wrong, the owner pushes from their own terminal, since `--owner-accept` refuses a FAIL. |
| A PASS that needs the owner | Tell the owner. The owner reads the report, above all its "Loosenings for the owner" list, and runs `--owner-accept`, which prints that whole list before it asks for the passphrase, and refuses a report that has none. The list also holds each owner decision that clears a checklist item (A, D or E), and a PASS whose list is not `none` always waits for the owner's accept, whatever files the range changes. Only `none`, `None`, `none.` or `None.`, standing alone as the list's only line, in the report's only such list, counts as `none`: a note beside or below it may name a decision, so it waits too. A loosening of a rule or gate is S2 unless the range itself adds a `ratchet-log.md` row approving it; with such a row the auditor lists it there instead, and since the range changes `ratchet-log.md`, the owner's accept is always needed: the row is the range's claim, and the accept is the owner's confirmation (the owner's decision D9, 2026-12-06). The first time, the owner sets a passphrase with `--owner-passphrase`. |
| No verdict, a refused run, or a changed snapshot (exit 2) | Read `stderr.log` in the run folder, remove the cause, and rerun. A run without a verdict never stamps. |

The run folders are kept, at a few MB each. Delete old ones by hand when space matters.

## What it cannot stop
Everything here runs as the same user as the sessions it checks, so it cannot stop a session that sets out to defeat it. The owner's bar (2026-12-04): a path that a mistake, a shortcut or an ordinary command can take is a defect, and gets fixed; a deliberate evasion by a session running as the same user is listed here instead:
- **Editable gates.** A session can edit the hooks, this script or the guard in the working tree. Git runs whatever `.githooks/pre-push` holds at push time, and an uncommitted edit never shows up in any audited range. A settings file (`.claude/settings*.json`, `~/.claude/settings.json`) can drop the guard or turn every hook off (`disableAllHooks`). The report the owner reads before an accept is an ordinary file too.
- **Other checkouts.** `core.hooksPath` is `.githooks`, a relative path, so each checkout runs its own `pre-push`. A worktree, or a branch whose tree predates the gate, runs a `pre-push` with no audit, and has no `scripts/audit.sh` for the guard's audit check. The guard also stands aside when a session's working folder is not the main clone. A git run from another folder with `--git-dir` or `GIT_DIR` (`cd sub && git --git-dir=../.git push`) looks for `.githooks` in that folder, finds none, and runs no hook at all. Which hook every checkout runs is the owner's decision.
- **A fake CLI.** A session can add a newer extension folder, whose CLI then wins the version sort, or replace the binary, or the files under `~/.claude` and `~/.cache`.
- **Text limits.** The PreToolUse guard reads each Bash or Monitor command with a lexer that follows bash for quotes, `\` escapes, comments, heredocs and `$( )` (a `$'...'` string is one quoted word, its escapes not decoded), and judges each git call word by word; it judges Write and Edit calls by path. The lexer is not bash: where it reads a word differently from bash, a git call or a flag can get past it. The known cases, and what it cannot see at all:
  - a git call made by another program (`python3 -c`, a script file), or handed as a string to a program other than `sh`, `bash`, `eval` or `env -S` (`script -c`, `su -c`, `ssh`);
  - a string handed to `sh -c`, `bash -c`, `eval` or `env -S` that the guard does not decode. It reads only a plain string after short options: a single-quoted one up to its first `'`, or a double-quoted one with its `\` escapes left in. So it misreads a string that holds `'\''` or a `\` escape, and does not read a `$'…'` or unquoted string, a string after a long option (`bash --norc -c`), or a script piped or fed as a here-string into a shell (`echo '…' | bash`, `bash <<< '…'`);
  - a git it does not take for git: one behind a wrapper it does not know (`setsid`, `flock`) or behind a wrapper named by its path (`/usr/bin/time git`; a git named by its own path, `/usr/bin/git`, is seen), a name built at run time (`$(which git)`, `$G`), or a name not spelled whole. Whole is `git`, `"git"`, `'git'` or `\git`, alone or after a path; not whole is `gi\t`, `''git`, `g'it'`, `$'git'`, `$"git"` or `"/usr/bin/git"`. It then sees no commit or push, so its stamp and audit checks do not run either. Its line check still refuses `--no-verify` or `commit -n` after `gi\t` or `''git`, which read `git` once quotes and `\` are dropped;
  - a word bash reads differently from the guard. A `$$` before a quote: bash reads `A=$$'\' git push … #'` as `$$` and then a quoted `\`, while the guard reads an ANSI-C string from the second `$` up to a later `'`, which hides the git call. Round 6's guard refused that shape and round 7's does not; the owner listed it here on 2026-12-06. The `$` of a `$"…"` string, which bash drops and the guard keeps (`git $"push" …`, `git push $"--no-ver"ify …`). Braces, which bash expands and the guard does not (`git {push,push} …`, `git push --no-{verif,verif}y …`, `git commit -{n,n}`, `git config core.hooks{Path,Path} /dev/null`). Where the guard still sees the commit or push (`$"--no-ver"ify`, `--no-{verif,verif}y`, `-{n,n}`), its loop and audit checks run, as for a flag spelled at run time (below);
  - a line that the guard reads as part of something else. It joins every `\`-newline before it reads, so after a comment that ends in `\` (`# note \`) it reads the next line as more of the comment, while bash ends the comment there and runs the next line;
  - a git call in backticks, or one whose subcommand is held in a variable (`P=push; git $P`, `C='commit -n'; git $C`): the guard does not see the commit or push itself, so its loop and audit checks do not run either, even for a call on its own;
  - a flag or key spelled at run time (`--no-$V`) or with `$'…'` escapes (`$'\x2d\x2dno-verify'`, `-c $'core.hooks\x50ath=/dev/null'`). On its own, a push of an unaudited HEAD is still refused by the guard's audit check, and a commit of a tree with no loop stamp by its loop check; but in one call that commits and then pushes, the guard judged HEAD before the commit, so the new commit lands unaudited;
  - an alias already in a config file.

  It judges a commit or push by the main clone's hooks and trees, even after a `cd` into another checkout, whose own hooks still run. It errs closed on text:
  - a command that commits or pushes is refused if it names `--no-verify` anywhere, even in its message (write the message to a file and use `git commit -F`), or names core.hooksPath outside a `.githooks` setting or a read;
  - a command counts as committing or pushing even when `git commit` or `git push` stands only in its quoted text, after `&&`, `;` or `|` or at a line's start (`'cd x && git commit …'` in a test harness's input), so the rule above applies to it;
  - a line that names `audit.sh` with an owner flag is refused even in a heredoc or a message, because `script -c` can hand such a line a terminal;
  - a heredoc body line that reads as a refused git call (`git push --no-verify`, `git config core.hooksPath /dev/null`, `git send-pack`) is refused, because a body may be a script fed to a shell; so is a file-writing command (`python3`, `cp`, `tee` ...) beside a stamp folder's name;
  - a commit or push in a heredoc body, or in a string the guard reads for `sh -c`, `bash -c`, `eval` or `env -S`, gets the loop check and, for a push, the audit check, as one outside it does, because the body or string may be run. So a body that only holds such a line as text (`cat > notes.md <<'EOF'` with a `git push` line) is refused while HEAD has no audit stamp; write such a file with the Write tool;
  - any text that names one of git's `GIT_CONFIG_*` variables (`COUNT`, `KEY_*`, `VALUE_*`, `PARAMETERS`, `GLOBAL`, `SYSTEM`, `NOSYSTEM`) is refused, reads included: `grep -n GIT_CONFIG_GLOBAL`, `git log -S`, a message or a note;
  - an unquoted `echo git push --no-verify …` is refused, because the line check reads unquoted words as code. Quote such text;
  - `git config --edit` is refused in every spelling of it that the guard reads (`-e`, `--ed`, `-ze`, `config edit`, `git config -- --edit`), because an editor can change any key unseen; the text limits above cover the others (`$'…'` escapes, braces). The guard reads git config's words as git 2.53 does: options only up to the first other word or `--`, so an option-shaped word after the key is a value (`git config core.hooksPath --get` sets the key to `--get`, and is refused), apart from a `--` that is config's first word, which git drops before it reads options; an option is an exact name or else any unique prefix of one, short options bundle, and an option takes its word (`-t path`, `--comment x`). It refuses a git config call that names core.hooksPath, an alias or an include when its words cannot be read for certain: an unknown or ambiguous option, or a word built at run time (`git config --get "$OPT" core.hooksPath`). With no subcommand, it refuses a word built at run time where git reads options unless an action is named before that word, since the word can be `--edit` when git runs (`X=--edit; git config $X`), or `edit --`, whose `--` makes a later action a mere word (`X='edit --'; git config --$X --get`). So a read of a key held in a variable is refused too, and so is an action named after a value built at run time, even a quoted one: write `git config --get "$K"`, not `git config "$K"`, and `git config --get --file "$F" KEY`, not `git config --file "$F" --get KEY`. It reads a prefix against all of git config's options, so one that a subcommand alone would take as unique counts as every option it begins: `git config list --e` is refused as a possible `--edit`, and `git config get --re core.hooksPath` as unsure;
  - a call the guard has not judged within 150 s (`DEADLINE` in `loop_guard.py`) is refused. The hook's timeout is 180 s, and the harness lets a call through when its hook times out, so a slow input ends refused rather than let through. The slowest shape known is a line that holds `commit` or `push` ahead of many thousands of `git` words: the time grows with the square of their number.

  Reword such notes, or write them with the Write tool.
- **Commits that run no pre-commit.** `git merge`, `rebase`, `cherry-pick`, `revert`, `am`, `stash` and `commit-tree` make commits without the pre-commit hook, and the guard judges only `git commit`. The loop gate holds at the push, on the pushed tip's tree, and the audit's `loop-stamps.txt` lists every commit in the range that has no loop stamp.
- **Pushes outside git.** The gates see only a `git push` made on this machine. `gh api`, a GitHub connector's push or file tools, `gh pr merge` (a merge made on the server) and the web UI change the remote with no hook. Only a protection on the remote stops them (below).
- **The hook's own git.** `pre-push` runs git with the settings the push was given (`git -c ...`); the guard refuses none of `url.*` or `remote.*`, so a push's settings could point the hook's `git ls-remote` at another remote and move a new branch's base.
- **A preloaded library.** `LD_PRELOAD` acts inside `audit.sh`'s own bash before its first line runs. The script drops it only for the commands it starts.
- **The loop's environment.** `pre-push` clears `BASH_ENV`, but shell functions a caller exported still reach `scripts/loop.sh`, which runs as plain bash.
- **The allowlist's reach.** The CLI matches the auditor's commands as text. The forms named above were probed. An option of an allowed command that writes or runs something, and that no deny names, would get through. The before-and-after snapshot still catches a changed ref or stamp, but not a changed file.
- **Shared transcripts.** `--check` trusts any transcript in an audit run folder that begins with the range's prompt and ends with `VERDICT: PASS`. A session that writes such a file by hand forges a stamp.
- **A PASS that waits for the owner.** It leaves a `<tip>.audited` record in `.git/pep-audit/`. Copied to `<tip>.pass`, that record is a stamp that `--check` and `pre-push` accept, with no passphrase. Only the guard's text check on writes into a stamp folder stands in the way.
- **The passphrase.** Its verifier, `~/.config/clean-audit/owner.scrypt`, is a file any session can write, and `script` gives a session a terminal. So a session can set the first passphrase, or replace it, and then accept. The passphrase stops a mistaken accept, not a session set on one. Where the verifier should live is the owner's decision.

Two things show such tampering after the fact:
- every range that changes a guard file needs the owner's accept;
- the Archivist reads the session transcripts, where the tampering would be visible.

To stop it before the fact, the check has to run outside this machine. One way is protected paths reviewed on GitHub and CI running the audit; that is the owner's decision.
