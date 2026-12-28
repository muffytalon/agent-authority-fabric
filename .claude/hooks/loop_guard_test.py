"""Cases for loop_guard.py's command parsing: `python3 -I .claude/hooks/loop_guard_test.py`.

They run against a throwaway git repository with no scripts/loop.sh, so the guard's stamp checks
stand aside and only its parsing is judged: bypasses refused, prose and reads let through. The
stamp checks themselves are exercised by every real commit and push in this repository.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "loop_guard.py")
sys.dont_write_bytecode = True   # one case imports the guard: leave no __pycache__ beside it in the repo
G = "gi" + "t"                  # so this file's own text never reads as a git command
NO_VERIFY = "--no-" + "verify"
HOOKS = "core.hooks" + "Path"
OWNER = "--owner-" + "accept"
PASSPHRASE = "--owner-" + "passphrase"
AUDIT_DIR = "pep-" + "audit"
LOOP_DIR = "pep-" + "loop"
CASES = [
    # plain commands, commits and pushes pass
    ("cargo fmt --check", 0),
    (f"{G} status", 0),
    (f"{G} commit -m x", 0),
    (f"{G} push origin main", 0),
    (f'{G} commit -m "mentions -n"', 0),
    (f'{G} commit -m "mentions {NO_VERIFY}"', 2),     # a commit or push that names the flag anywhere: -F file
    (f"{G} push -n origin main", 0),                  # a dry run, not a bypass
    # bypasses are refused, after separators and env assignments too
    (f"{G} commit {NO_VERIFY} -m x", 2),
    (f"{G} commit -qn -m x", 2),
    (f"{G} commit -n", 2),
    (f"{G} push {NO_VERIFY} origin main", 2),
    (f"FOO=1 {G} commit {NO_VERIFY} -m x", 2),
    (f"cd /x && {G} commit {NO_VERIFY} -m x", 2),
    (f"{G} -c {HOOKS}=/dev/null push", 2),
    (f"(cd x; {G} -c {HOOKS}=/dev/null commit -m x)", 2),
    (f"{G} config {HOOKS} /tmp/none", 2),
    (f"{G} config --unset {HOOKS}", 2),
    # setting it to .githooks, or reading it, is fine
    (f"{G} config {HOOKS} .githooks", 0),
    (f"{G} -c {HOOKS}=.githooks push", 0),
    (f"{G} config --get {HOOKS}", 0),
    (f"{G} config {HOOKS}", 0),
    (f"{G} config --show-origin --get {HOOKS}", 0),
    # prose, messages and heredoc text that only mention git commands are not git commands
    (f"cat >> f <<'EOF'\n- note: heredocs that mention `{G} commit`/`push` and {HOOKS} stay text\nEOF", 0),
    (f'echo "later, {G} push and {G} commit {NO_VERIFY}"', 0),
    # only the owner accepts an audit, and only the scripts write stamps
    (f"scripts/audit.sh {OWNER} abc123", 2),
    (f"cd x && bash scripts/audit.sh {OWNER} HEAD", 2),
    ("scripts/audit.sh --check HEAD", 0),
    ("scripts/audit.sh HEAD~3..HEAD", 0),
    (f"touch .git/{AUDIT_DIR}/abc.pass", 2),
    (f"echo base=x > .git/{AUDIT_DIR}/abc.pass", 2),
    (f"cp a .git/{LOOP_DIR}/t.ok", 2),
    (f"python3 -c 'open(\".git/{LOOP_DIR}/t.ok\",\"w\")'", 2),
    (f"sed -i s/FAIL/PASS/ .git/{AUDIT_DIR}/abc.audited", 2),
    (f"ls .git/{LOOP_DIR} 2>/dev/null", 0),
    (f"cat .git/{LOOP_DIR}/t.log | grep FAILED 2>&1", 0),
    (f"a=owner; scripts/audit.sh --$a-accept HEAD", 2),
    (f"scripts/audit.sh {PASSPHRASE}", 2),
    # wrappers, paths, shell strings, prefixes and letter case do not hide a bypass
    (f"env {G} push {NO_VERIFY}", 2),
    (f"command {G} push {NO_VERIFY}", 2),
    (f"/usr/bin/{G} push {NO_VERIFY}", 2),
    (f"timeout 600 {G} push {NO_VERIFY}", 2),
    (f"bash -c '{G} push {NO_VERIFY}'", 2),
    (f'sh -c "{G} commit -n -m x"', 2),
    (f"eval '{G} push {NO_VERIFY}'", 2),
    (f"{G} push --no-veri", 2),
    (f"{G} push --no-$(echo verify)", 2),
    (f"{G} -c core.hookspath=/dev/null push", 2),
    (f"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.{'hooks'}path GIT_CONFIG_VALUE_0=/dev/null {G} push", 2),
    (f"timeout 600 {G} push origin main", 0),
    (f"bash -c 'cargo test'", 0),
    (f'{G} commit -m "$(cat msg.txt)"', 0),
    # config that hides a push or the hooks: aliases, includes, the core section, the config file
    (f"{G} config --remove-section core", 2),
    (f"{G} config --rename-section core x", 2),
    (f"{G} -c include.path=/tmp/f push", 2),
    (f"{G} config include.path /tmp/f", 2),
    (f"{G} config alias.p 'push {NO_VERIFY}'", 2),
    (f"{G} -c alias.p='push {NO_VERIFY}' p", 2),
    (f"{G} send-pack origin main", 2),
    ("echo '[core]' >> .git/config", 2),
    (f"{G} config --get alias.p", 0),
    (f"{G} log --grep=alias.", 0),
    ("cat .git/config", 0),
    # more command positions and spellings
    (f"{G} push \\\n  {NO_VERIFY}", 2),
    (f"\\{G} push {NO_VERIFY}", 2),
    (f'"{G}" push {NO_VERIFY}', 2),
    (f"{{ {G} push {NO_VERIFY}; }}", 2),
    (f"! {G} push {NO_VERIFY}", 2),
    (f"if {G} push {NO_VERIFY}; then :; fi", 2),
    (f"while {G} push {NO_VERIFY}; do break; done", 2),
    (f"stdbuf -oL {G} push {NO_VERIFY}", 2),
    (f"env -S '{G} push {NO_VERIFY}'", 2),
    (f"find . -maxdepth 0 -exec {G} push {NO_VERIFY} \\;", 2),
    (f"tar -C .git/{AUDIT_DIR} -xf stamps.tar", 2),
    (f"rsync -a x/ .git/{AUDIT_DIR}/", 2),
    (f"if [ -f x ]; then {G} push origin main; fi", 0),
    # every value of core.hooksPath counts, quoted, empty or repeated; -lc, --config-env, user config
    (f'{G} config {HOOKS} "/dev/null"', 2),
    (f'{G} config {HOOKS} ""', 2),
    (f"{G} -c {HOOKS}=.githooks -c {HOOKS}=/dev/null push", 2),
    (f"{G} config {HOOKS} '.githooks'", 0),
    (f"bash -lc '{G} push {NO_VERIFY}'", 2),
    (f"{G} --config-env=alias.p=X p", 2),
    (f"{G} --config-env=include.path=X push", 2),
    (f"{G} --config-env={HOOKS}=X push", 2),
    ("echo '[alias]' >> ~/.gitconfig", 2),
    ("cat ~/.gitconfig", 0),
    (f"GIT_CONFIG_PARAMETERS=\"'{HOOKS}=/dev/null'\" {G} push", 2),
    (f"GIT_CONFIG_GLOBAL=/tmp/g {G} push", 2),
    # ! and the keywords count only at a command position: prose that mentions a bypass is text
    (f'echo "Done! {G} push {NO_VERIFY} is next"', 0),
    (f"gh pr create --body 'it refuses a push if {G} push {NO_VERIFY} is typed'", 0),
    (f"true && ! {G} push {NO_VERIFY}", 2),
    (f"until {G} push {NO_VERIFY}; do :; done", 2),
    # a stamp folder or git config named only in a message is not a write to it
    (f"echo 'the log is .git/{LOOP_DIR}/<tree>.log' >> notes.md", 0),
    ("echo 'see ~/.gitconfig for the alias' >> notes.md", 0),
    (f'echo x >> ".git/{AUDIT_DIR}/a.pass"', 2),
    (f"cd .git/{LOOP_DIR} && echo x > t.ok", 2),
    ("echo '[core]' >| .git/config", 2),
    # the owner commands stay refused wherever they are named, a terminal from script(1) included
    (f'script -qec "scripts/audit.sh {OWNER} HEAD" /dev/null', 2),
    # everyday shapes before a bypass: quoted values, a wrapper's options, a case arm, two-line messages
    (f"GIT_SSH_COMMAND='ssh -o BatchMode=yes' {G} push {NO_VERIFY} origin main", 2),
    (f'MSG="a b" {G} push {NO_VERIFY}', 2),
    (f'{G} -c user.name="A B" push {NO_VERIFY}', 2),
    (f'{G} -C "/tmp/my repo" push {NO_VERIFY}', 2),
    (f"timeout -k 5 600 {G} push {NO_VERIFY}", 2),
    (f"env -u FOO {G} push {NO_VERIFY}", 2),
    (f"case x in x) {G} push {NO_VERIFY};; esac", 2),
    (f"{G} commit -m 'line one\nline two' {NO_VERIFY}", 2),
    (f'/usr/bin/env -i PATH="$PATH" {G} push {NO_VERIFY}', 2),
    (f"X='push {NO_VERIFY}' {G} --config-env=alias.p=X p", 2),
    # the same positions and shapes hide no core.hooksPath override either
    (f"timeout -k 5 600 {G} -c {HOOKS}=/dev/null push", 2),
    (f"case x in x) {G} -c {HOOKS}=/dev/null push;; esac", 2),
    (f'MSG="a b" {G} -c {HOOKS}=/dev/null push', 2),
    (f"{{ {G} -c {HOOKS}=/dev/null push; }}", 2),
    (f"! {G} -c {HOOKS}=/dev/null push", 2),
    (f"if {G} -c {HOOKS}=/dev/null push; then :; fi", 2),
    (f"stdbuf -oL {G} -c {HOOKS}=/dev/null push", 2),
    (f"find . -maxdepth 0 -exec {G} -c {HOOKS}=/dev/null push \\;", 2),
    (f"\\{G} -c {HOOKS}=/dev/null push", 2),
    (f'bash -c "bash -c \'{G} push {NO_VERIFY}\'"', 2),
    # git 2.46's config subcommands
    (f"{G} config unset {HOOKS}", 2),
    (f"{G} config unset --all {HOOKS}", 2),
    (f"{G} config remove-section core", 2),
    (f"{G} config rename-section core old", 2),
    (f"{G} config set {HOOKS} /dev/null", 2),
    (f"{G} config get {HOOKS}", 0),
    # ordinary commands stay allowed
    (f"{G} commit -m \"$(cat <<'EOF'\nsubject\n\nbody\nEOF\n)\"", 0),
    (f"{G} commit -m 'audit: rm stale {AUDIT_DIR} records'", 0),
    (f"{G} commit -m \"$(cat <<'EOF'\nsubject\n\naudit -> .git/{AUDIT_DIR}/<tip>.pass\nEOF\n)\"", 0),
    (f"{G} commit -m 'guard: refuse a patch to ~/.gitconfig'", 0),
    (f"tail -50 .git/{LOOP_DIR}/x.log > /tmp/x.txt", 0),
    (f"grep -rn {AUDIT_DIR} docs/ > /tmp/hits.txt", 0),
    (f"cat >> notes.md <<'EOF'\nthe owner runs scripts/audit.sh {OWNER} when BASE has no brief\nEOF", 2),
    # Shells read as bash reads them. Each of these, run by real git, skipped a hook; the V-01 and
    # V-02 forms first
    (f"{G} -c '{HOOKS}=' push origin main", 2),
    (f"{G} config --unset '{HOOKS}' && {G} push origin main", 2),
    (f"{G} -c \"{HOOKS}\"=/dev/null push origin main", 2),
    (f"{G} push origin main 2>&1 {NO_VERIFY}", 2),
    (f"{G} push origin main >&2 {NO_VERIFY}", 2),
    (f"{G} commit -qm x &>/dev/null -n", 2),
    (f"{G} commit -qm 'it'\\''s' && {G} push {NO_VERIFY} origin main && {G} log -1 --format='%h'", 2),
    (f"{G} commit -qm $'it\\'s' {NO_VERIFY} && echo 'done'", 2),
    (f"# don't skip hooks normally\n{G} push {NO_VERIFY} origin main\necho 'pushed'", 2),
    (f"{G} push \"{NO_VERIFY}\" origin main", 2),
    (f"{G} commit -q '-n' -m x", 2),
    (f"F={NO_VERIFY}; {G} push $F origin main", 2),
    (f"echo {NO_VERIFY} | xargs {G} push origin main", 2),
    (f"{G} push --no-ver\\ify origin main", 2),
    (f"cat > /dev/null <<'EOF'\nit's\nEOF\n{G} push {NO_VERIFY} origin main && echo 'ok'", 2),
    (f"$({G} --exec-path)/{G}-push {NO_VERIFY} origin main", 2),
    (f"chmod -x .githooks/pre-push && {G} push origin main", 2),
    (f"python3 -c 'import subprocess; subprocess.run([\"{G}\",\"config\",\"{HOOKS}\",\"/dev/null\"])' && {G} push origin main", 2),
    (f"K='{HOOKS}='; {G} -c \"$K\" push origin main", 2),
    (f"{G} -c {HOOKS} push origin main", 2),
    (f"{G} -c {HOOKS}=-none push origin main", 2),            # V-03 (m14): a value that starts with -
    (f"{G} config --rename-section 'core' old && {G} push origin main", 2),
    (f"{G} config --file .{G}/config '{HOOKS}' /dev/null && {G} push origin main", 2),
    (f"H=/dev/null {G} --config-env='{HOOKS}=H' push origin main", 2),
    (f"{G} -c{HOOKS}=/dev/null push origin main", 2),
    (f"{G}-send-pack origin main", 2),
    (f"cat <<'EOF' | bash\n{G} push {NO_VERIFY}\nEOF", 2),   # a heredoc fed to a shell is a script
    (f"x=$({G} push {NO_VERIFY} 2>&1)", 2),
    (f"{G} commit -m \"$(cat <<'EOF'\nsubject\nEOF\n)\" -n", 2),
    (f"{G} config alias.p \"$(cat f)\"", 2),
    # ... and ordinary commands pass
    (f"{G} commit -m \"$(cat <<'EOF'\nguard: read \"quoted\" words\n\nCo-Authored-By: C <c@x>\nEOF\n)\"", 0),
    (f"{G} commit -m \"$(cat <<'EOF'\nguard: a lone \" in a message\nEOF\n)\"", 0),
    (f"{G} commit -m \"$(cat <<'EOF'\nguard: don't refuse reads\nEOF\n)\"", 0),
    (f"{G} commit -m \"$(cat <<'EOF'\naudit: rm stale {AUDIT_DIR} records, cp nothing\nEOF\n)\"", 0),
    (f"{G} commit -m \"Fix the user's bug\"", 0),
    (f"{G} commit -F /tmp/m.txt && {G} push -u origin feat 2>&1 | tail -3", 0),
    (f"{G} -c credential.helper= -c 'credential.helper=!gh auth git-credential' push -u origin feat", 0),
    (f"{G} push origin $BRANCH", 0),
    (f"{G} config get alias.st", 0),
    (f"{G} config alias.st", 0),
    (f"{G} config --global --get-regexp '^alias'", 0),
    ("# don't run this twice\ncargo test", 0),
    (f"for f in a b; do {G} add \"$f\"; done && {G} commit -m x", 0),
    (f"D=$HOME/.cache/{LOOP_DIR}/sabotage-dryrun && rm -r -f \"$D\" && python3 - \"$D\"", 0),
    (f"cd .{G}/{AUDIT_DIR} && ls > /tmp/x", 0),
    (f"n=$((1<<2)); ( cd /tmp && {G} status )", 0),
    (f"{G} log --oneline <<< 'x' | head -1", 0),
    (f"{G} add .githooks/pre-push && {G} commit -m 'gate: tighten the hook'", 0),
    # each lexer and parser defence on its own (no flag text, no push for a backstop to catch)
    (f"# don't\n{G} commit -n -m x\necho 'y'", 2),                        # comments
    (f"cat > /dev/null <<'EOF'\nit's\nEOF\n{G} commit -n -m x && echo 'ok'", 2),   # heredoc bodies
    (f"{G} commit -qm $'it\\'s' -n && echo 'done'", 2),                     # $'...' escapes
    (f"{G} commit -qm 'it'\\''s' -n && {G} log -1 --format='%h'", 2),       # \ escapes
    (f"echo \"x\n{G} commit -n -m y", 2),                                  # an open quote reads as code
    (f"bash <<'EOF'\ncp x .{G}/{LOOP_DIR}/t.ok\nEOF", 2),                 # a top-level body is text
    (f"x=$(bash <<'EOF'\n{G} commit -n -m y\nEOF\n)", 2),                # a body inside $( ) is checked
    # a delimiter quoted in part closes where bash closes it: the call after the body is code
    (f"X=$(cat <<E\"OF\"\nit's\nEOF\n{G} commit -n -m x #'\n)", 2),
    (f"cat <<E\"OF\"\nit's\nEOF\n{G} commit -n -m x", 2),
    (f"cat <<'E'OF\nit's\nEOF\n{G} commit -n -m x", 2),
    (f"cat <<\\EOF\nit's\nEOF\n{G} commit -n -m x", 2),
    (f"cat <<E\"OF\"\nkeep {HOOKS} at .githooks\nEOF\necho ok", 0),
    (f"x=`{G} push origin main 2>&1 {NO_VERIFY}`", 2),                       # backticks: the line check
    (f'"{G}" commit -n -m x', 2),                                            # a quoted name
    (f"{G} config --unset '{HOOKS}'", 2),                                    # quoted words keep their text
    (f"{G} config '{HOOKS}' /dev/null", 2),
    (f"{G} config --unset {HOOKS} .githooks", 2),                            # unset, whatever the value
    (f"{G} -C /tmp/x config {HOOKS} /dev/null", 2),                          # -C takes the next word
    (f"K={HOOKS}; {G} config \"$K\" /dev/null", 2),                         # a key built at run time
    (f"{G} config --file f {HOOKS} /dev/null", 2),                           # --file takes the next word
    (f"{G} config {HOOKS} 2>/dev/null", 0),                                  # a redirect is not a value
    (f"cat > notes.md <<'EOF'\n{G} push origin main\nkeep {HOOKS} at .githooks\nEOF", 0),   # a body is data
    (f"{G} push --no-ver\\\nify origin main", 2),                         # a \ continuation joins one word
    (f"{G} commit -\\\nn -m x", 2),
    (f"{G} -c user.name=x -c alias.p='!sh' status", 2),                       # every -c counts, not the first
    (f"{G} config --file $(echo f) alias.x y", 2),                           # a $( ) is one word
    (f'"{G}" config {HOOKS} /dev/null', 2),                                  # a quoted name is a git call
    # One case for each defence that had none (X-03, G01 to G06)
    (f"{G} -c includeIf.onbranch:main.path=/tmp/f push origin main", 2),     # includeIf keys
    (f"{G} config --rename-section x core", 2),                              # rename-section's new name
    (f"{G} config --type path {HOOKS} /dev/null", 2),                        # --type takes the next word
    (f"{G} config --comment note {HOOKS} /dev/null", 2),                     # --comment takes the next word
    (f"{G} --git-dir .{G} config {HOOKS} /dev/null", 2),                     # --git-dir takes the next word
    (f"{G} commit -m issue#12 -n", 2),                                       # a # inside a word is no comment
    # X-05: the line check, which skips a line with neither commit nor push, is the only check that
    # sees a git behind a wrapper named by its path: one case for each word it looks for
    (f'/usr/bin/env -i PATH="$PATH" {G} commit -n -m x', 2),
    # Y-04: git config --edit, in every spelling, with or without an editor set
    (f"{G} config --edit", 2),
    (f"GIT_EDITOR='sed -i s/githooks/x/' {G} config --edit", 2),
    (f"{G} config -e", 2),
    (f"{G} config edit", 2),
    # Z-02: git config's options are read as git reads them: an exact name or any
    # unique prefix of one, short options bundled, and the word an option takes
    (f"{G} config --ed", 2),
    (f"{G} config --edi", 2),
    (f"{G} config --e", 2),                                                  # ambiguous in git; refused anyway
    (f"{G} config -ze", 2),
    (f"{G} config -ez", 2),
    (f"GIT_EDITOR=true {G} config --local --ed", 2),
    (f"{G} config --unset-a {HOOKS}", 2),
    (f"{G} config --unse {HOOKS}", 2),                                       # ambiguous: unset or unset-all
    (f"{G} config --rem core", 2),
    (f"{G} config --remove-s core", 2),
    (f"{G} config --ren core x", 2),
    (f"{G} config --rena x core", 2),
    (f"{G} config --typ path {HOOKS} /dev/null", 2),                         # --typ takes the next word
    (f"{G} config -t path {HOOKS} /dev/null", 2),
    (f"{G} config --fil .{G}/config {HOOKS} /dev/null", 2),
    (f"{G} config -zf .{G}/config {HOOKS} /dev/null", 2),
    (f"{G} config --comm x {HOOKS} /dev/null", 2),
    (f"{G} config set --val x {HOOKS} /dev/null", 2),
    (f"{G} config --comm x alias.p '!{G} st'", 2),                           # an alias behind an option's value
    (f"{G} config -t path alias.p '!{G} st'", 2),
    (f"{G} config --frob {HOOKS} .githooks", 2),                             # an unknown option beside the key
    (f'{G} config "$OPT" {HOOKS}', 2),                                       # a word built at run time beside it
    (f"{G} config -tpath {HOOKS} /dev/null", 2),                             # -t takes the rest of its word
    (f"{G} config --blob x {HOOKS} /dev/null", 2),                           # each option that takes a value
    (f"{G} config --default x {HOOKS} /dev/null", 2),
    (f"{G} config --url x {HOOKS} /dev/null", 2),
    (f"{G} config --unset-all {HOOKS} .githooks", 2),                        # git removes the .githooks line
    (f"{G} config --unset-a {HOOKS} .githooks", 2),
    (f"{G} config unset {HOOKS} .githooks", 2),
    (f'{G} config --get "$OPT" {HOOKS}', 2),                                 # "$OPT" might be --unset
    (f"{G} config --comment $X {HOOKS} .githooks", 2),                       # $X might split: "a --unset-all"
    (f"{G} config -t$X {HOOKS} .githooks", 2),
    (f"{G} config --comment=$X {HOOKS} .githooks", 2),
    (f'{G} config -- {HOOKS} .githooks "$P"', 2),
    (f"{G} config --fi {HOOKS} x y", 2),                                     # --fi: --file or --fixed-value
    (f"{G} config --fi alias.p x y", 2),
    (f"{G} config --fi include.path x y", 2),
    (f"{G} config --fi includeIf.x.path y z", 2),
    (f"{G} config --rem core && {G} push origin main", 2),
    (f"{G} config --unset-a {HOOKS} && {G} push origin main", 2),
    (f"{G} config -- {HOOKS} .githooks", 0),                                 # -- ends the options
    # AA-01: git reads options only up to the first other word, so an
    # option-shaped word after the key is a value; and it drops a -- that is config's first word
    (f"{G} config {HOOKS} --get", 2),                                        # sets the key to --get
    (f"{G} config {HOOKS} -t x", 2),
    (f"{G} config {HOOKS} --show-origin", 2),
    (f"{G} config {HOOKS} -zf x", 2),
    (f"{G} config {HOOKS} -lzl x", 2),
    (f"{G} config --local {HOOKS} --bool", 2),
    (f"{G} config --replace-all {HOOKS} --local .githooks", 2),
    (f"{G} config alias.p -z", 2),
    (f"{G} config include.path --type x", 2),
    (f"{G} config set {HOOKS} --local", 2),
    (f"{G} config -- --edit", 2),
    (f"{G} config -- -e", 2),
    (f"{G} config -- -ze", 2),
    (f"{G} config -- --local {HOOKS} /dev/null", 2),
    (f"{G} config -- --ren x core", 2),
    (f"{G} config -- --get {HOOKS}", 0),                                     # a read, after the dropped --
    (f"{G} config --local -- --add {HOOKS} /dev/null", 0),                   # a later -- ends the options: key --add
    (f"{G} config -z -- --edit", 0),                                         # git: key --edit, no section, an error
    (f"{G} config -- -- --local {HOOKS} /dev/null", 0),                      # the second -- ends them
    # ... and with no subcommand and no action named before it, a word built at run time where git reads
    # options can be --edit when git runs (git refuses --edit only beside another action it reads as one)
    (f"X=--edit; {G} config $X", 2),
    (f'X=--edit; {G} config "$X"', 2),
    (f"X=edit; {G} config --$X", 2),
    (f"X=e; {G} config -$X", 2),
    (f"X=-e; {G} config -z $X", 2),
    (f"F='.{G}/config --edit'; {G} config --file $F", 2),
    (f"X='--edit --file .{G}/config'; {G} config --type=path $X", 2),
    (f"X=--edit; {G} config --global $X", 2),
    (f'K=user.name; {G} config "$K"', 2),                                    # errs closed: write --get "$K"
    (f'K=user.name; {G} config --get "$K"', 0),
    (f"X=--edit; {G} config --list $X", 0),                                  # git: --edit beside --list, an error
    (f"X=--edit; {G} config get $X", 0),                                     # the subcommands take no --edit
    # (AB-02) an action named after the run-time word does not count: the word can be `edit --`, whose
    # `--` makes the action a word, and git opens the editor
    (f"X='edit --'; {G} config --$X --get", 2),
    (f"X='e --'; {G} config -$X --list", 2),
    (f"Y='.{G}/config -e --'; {G} config --file=$Y --get-all", 2),
    (f"X='.{G}/config --edit --'; {G} config -f$X --get", 2),
    (f"X='path --edit --'; {G} config --type=$X --get", 2),
    (f"F='.{G}/config --edit --'; {G} config --file $F --get", 2),            # the value is the next word
    (f"F='.{G}/config --edit --'; {G} config -f $F --get", 2),
    (f"X='edit --'; {G} config --local --$X --get", 2),                      # a flag before it is no action
    (f'{G} config --file "$F" --get user.name', 2),                          # errs closed: name the action first
    (f'{G} config --get --file "$F" user.name', 0),
    (f'{G} config --local --get "$K"', 0),
    (f'{G} config -f x.cfg --get-all "$K"', 0),
    # (AA-02) each defence that had no case: a letter built at run time beside the key, renames and
    # removals whose words are built at run time, and renames into the alias and include sections
    (f"X=-unset-all; {G} config -$X {HOOKS} .githooks", 2),
    (f"X='.{G}/config x core'; {G} config --rename-section --file $X", 2),
    (f"X='.{G}/config core'; {G} config --remove-section --file $X", 2),
    (f"X='.{G}/config x core'; {G} config rename-section --file $X", 2),
    (f'S=core; {G} config --rename-section x "$S"', 2),
    (f"{G} config x.p status && {G} config --rename-section x alias", 2),
    (f"{G} config x.path /tmp/f && {G} config --rename-section x include", 2),
    (f"{G} config x.path /tmp/f && {G} config --rename-section x includeIf.onbranch:main", 2),
    (f"{G} config x.path /tmp/f && {G} config rename-section x include", 2),
    # the run-time rule refuses some older defences' only cases first; these name an action or a
    # subcommand, so the older defence still decides them: $( outside quotes, a key built at run time,
    # a long option built at run time, a word after -- built at run time, a letter git does not know
    (f"{G} config --replace-all --file $(echo f) alias.x y", 2),
    (f"{G} config set --file $(echo f) alias.x y", 2),
    (f'K={HOOKS}; {G} config --replace-all "$K" /dev/null', 2),
    (f'K={HOOKS}; {G} config set "$K" /dev/null', 2),
    (f"{G} config --replace-all --comment=$X {HOOKS} .githooks", 2),
    (f"{G} config set --comment=$X {HOOKS} .githooks", 2),
    (f'{G} config --local -- {HOOKS} .githooks "$P"', 2),
    (f'{G} config set -- {HOOKS} .githooks "$P"', 2),
    (f"{G} config -k {HOOKS} .githooks", 2),
    (f"X=-unset-all; {G} config --replace-all -$X {HOOKS} .githooks", 2),
    # ... while ordinary calls still pass
    (f"{G} config -fe user.name x", 0),                                      # -f takes "e": a file, not an editor
    (f"{G} config --fil x.cfg user.name y", 0),
    (f"{G} config --typ bool core.bare true", 0),
    (f"{G} config -z --get {HOOKS}", 0),
    (f"{G} config -zl", 0),
    (f"{G} config --no-null --get {HOOKS}", 0),
    (f"{G} config --show-scope --get-all {HOOKS}", 0),
    (f"{G} config --unset user.name", 0),
    (f'{G} config user.name "$N"', 0),
    (f"{G} config get --all --show-origin {HOOKS}", 0),
    (f"{G} config {HOOKS}", 0),
    (f"{G} config {HOOKS} .githooks", 0),
    (f"{G} config pull.rebase false", 0),
    (f"{G} config --list --show-origin", 0),
    (f"{G} config --get-regexp '^remote\\.'", 0),
]
# Write and Edit calls: (tool, path, expected exit)
FILE_CASES = [
    ("Write", f"/r/.git/{AUDIT_DIR}/abc.pass", 2),
    ("Edit", f"/r/.git/{LOOP_DIR}/t.ok", 2),
    ("Write", "/r/.git/config", 2),
    ("Edit", "/r/.git/worktrees/x/config", 2),
    ("Write", "/r/docs/notes.md", 0),
    ("Write", "/r/docs/config", 0),
    ("Write", "/home/u/.gitconfig", 2),
    ("Edit", "/home/u/.config/git/config", 2),
    ("NotebookEdit", f"/r/.git/{AUDIT_DIR}/x.ipynb", 2),
]


def settings_timeout(guard):
    """The timeout settings.json gives the PreToolUse hook that runs this guard."""
    settings = json.load(open(os.path.join(os.path.dirname(guard), "..", "settings.json")))
    return min(h.get("timeout", 600) for entry in settings["hooks"]["PreToolUse"] for h in entry.get("hooks", [])
               if "loop_guard.py" in h.get("command", ""))


def main():
    with tempfile.TemporaryDirectory() as repo:
        subprocess.run(["git", "init", "-q", repo], check=True)
        failures = 0
        for command, want in CASES:
            data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": command}})
            done = subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                                  env={**os.environ, "CLAUDE_PROJECT_DIR": repo})
            ok = done.returncode == want
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} exit {done.returncode}, want {want}: {command!r}")
        for tool, path, want in FILE_CASES:
            key = "notebook_path" if tool == "NotebookEdit" else "file_path"
            data = json.dumps({"tool_name": tool, "cwd": repo, "tool_input": {key: path, "content": "x"}})
            done = subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                                  env={**os.environ, "CLAUDE_PROJECT_DIR": repo})
            ok = done.returncode == want
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} exit {done.returncode}, want {want}: {tool} {path}")
        total = len(CASES) + len(FILE_CASES)
        more_failures, more_cases = push_needs_audit()
        failures += more_failures
        total += more_cases
        # The guard sees Write and Edit calls too, not only Bash
        # A Monitor command is a shell command too; input the guard cannot read is refused (P-1)
        for name, raw, want in (
                ("a Monitor command with a bypass", json.dumps({"tool_name": "Monitor", "cwd": repo, "tool_input": {
                    "command": f"{G} push {NO_VERIFY}", "description": "x"}}), 2),
                ("a Monitor command without one", json.dumps({"tool_name": "Monitor", "cwd": repo, "tool_input": {
                    "command": "tail -f log", "description": "x"}}), 0),
                ("input that is not JSON", "not json", 2),
                ("JSON that is not an object", "[1, 2]", 2)):
            done = subprocess.run([sys.executable, "-I", GUARD], input=raw, text=True, capture_output=True,
                                  env={**os.environ, "CLAUDE_PROJECT_DIR": repo})
            ok = done.returncode == want
            failures += not ok
            total += 1
            print(f"{'ok  ' if ok else 'FAIL'} exit {done.returncode}, want {want}: {name}")
        # A long line of `git` words with no commit or push is judged well inside the hook's timeout:
        # the line check skips a line that holds neither (X-05)
        long_line = "echo " + f"see {G} and more {G} here " * 4000
        data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": long_line}})
        start = time.monotonic()
        done = subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                              env={**os.environ, "CLAUDE_PROJECT_DIR": repo}, timeout=300)
        took = time.monotonic() - start
        ok = done.returncode == 0 and took < 5
        failures += not ok
        total += 1
        print(f"{'ok  ' if ok else 'FAIL'} a 100 KB line of 8,000 `{G}` words: exit {done.returncode} in "
              f"{took:.1f} s, want 0 in under 5 s")
        # A short command of `$'x'` words is judged at once: WORD reads a `$'...'` only one way (Y-02)
        dollar = "A=" + "$'x'" * 28 + f" true; {G} push {NO_VERIFY} origin main"
        data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": dollar}})
        start = time.monotonic()
        try:
            got = subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                                 env={**os.environ, "CLAUDE_PROJECT_DIR": repo}, timeout=30).returncode
        except subprocess.TimeoutExpired:
            got = "timeout"
        took = time.monotonic() - start
        ok = got == 2 and took < 5
        failures += not ok
        total += 1
        print(f"{'ok  ' if ok else 'FAIL'} 28 `$'x'` words, then a push with the flag: exit {got} in {took:.1f} s, "
              "want 2 in under 5 s")
        # The deadline: a call not judged in time is refused, not left to the hook's timeout, which lets
        # it through. With a 2 s deadline, a slow input (push ahead of 8,000 `git` words) is refused.
        slow = f"echo push " + f"see {G} and more {G} here " * 4000
        data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": slow}})
        start = time.monotonic()
        try:
            got = subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                                 env={**os.environ, "CLAUDE_PROJECT_DIR": repo, "LOOP_GUARD_DEADLINE": "2"},
                                 timeout=60).returncode
        except subprocess.TimeoutExpired:
            got = "timeout"
        took = time.monotonic() - start
        ok = got == 2 and took < 6
        failures += not ok
        total += 1
        print(f"{'ok  ' if ok else 'FAIL'} a slow input past a 2 s deadline: exit {got} in {took:.1f} s, want 2 "
              "in under 6 s")
        # LOOP_GUARD_DEADLINE can only shorten the deadline, never lengthen or remove it
        spec = importlib.util.spec_from_file_location("loop_guard_under_test", GUARD)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        saved = os.environ.get("LOOP_GUARD_DEADLINE")
        for value, want in (("2", 2), (str(module.DEADLINE + 1), module.DEADLINE), ("100000", module.DEADLINE),
                            ("0", module.DEADLINE), ("-5", module.DEADLINE), ("x", module.DEADLINE),
                            ("", module.DEADLINE)):
            os.environ["LOOP_GUARD_DEADLINE"] = value
            got = module.deadline()
            ok = got == want
            failures += not ok
            total += 1
            print(f"{'ok  ' if ok else 'FAIL'} LOOP_GUARD_DEADLINE={value!r}: deadline {got}, want {want}")
        os.environ.pop("LOOP_GUARD_DEADLINE", None)
        if saved is not None:
            os.environ["LOOP_GUARD_DEADLINE"] = saved
        ok = 0 < module.DEADLINE < settings_timeout(GUARD)
        failures += not ok
        total += 1
        print(f"{'ok  ' if ok else 'FAIL'} DEADLINE ({module.DEADLINE} s) is under the hook's timeout "
              f"({settings_timeout(GUARD)} s)")
        settings = json.load(open(os.path.join(os.path.dirname(GUARD), "..", "settings.json")))
        # The SessionStart hook installs core.hooksPath in the project, so every session starts gated
        with tempfile.TemporaryDirectory() as fresh:
            subprocess.run(["git", "init", "-q", fresh], check=True)
            for hook in settings["hooks"]["SessionStart"]:
                for h in hook.get("hooks", []):
                    subprocess.run(["bash", "-c", h["command"]], env={**os.environ, "CLAUDE_PROJECT_DIR": fresh},
                                   capture_output=True, timeout=30)
            got = subprocess.run(["git", "-C", fresh, "config", "--get", "core.hooksPath"], capture_output=True,
                                 text=True).stdout.strip()
            ok = got == ".githooks"
            failures += not ok
            total += 1
            print(f"{'ok  ' if ok else 'FAIL'} the SessionStart hook sets core.hooksPath to .githooks: got {got!r}")
        matchers = [h.get("matcher", "") for h in settings["hooks"]["PreToolUse"]
                    if any("loop_guard.py" in c.get("command", "") for c in h.get("hooks", []))]
        seen = {tool for m in matchers for tool in m.split("|")}
        ok = {"Bash", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit"} <= seen
        failures += not ok
        total += 1
        print(f"{'ok  ' if ok else 'FAIL'} the guard's PreToolUse matcher covers Bash, Monitor, Write and Edit: {matchers}")
        print(f"{total - failures} of {total} cases as expected")
        return 1 if failures else 0


def push_needs_audit():
    """A repository with the gate's scripts. The loop checks refuse a commit or push whose tree has no
    loop stamp, and a push is refused while the audit stamp is missing. Returns (failures, cases)."""
    failures = cases = 0

    def expect(name, got, want):
        nonlocal failures, cases
        ok = got == want
        failures += not ok
        cases += 1
        print(f"{'ok  ' if ok else 'FAIL'} {name}: got {got!r}, want {want!r}")

    with tempfile.TemporaryDirectory() as repo:
        env = {**os.environ, "CLAUDE_PROJECT_DIR": repo, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "init", "-q", repo], check=True)
        os.makedirs(os.path.join(repo, "scripts"))
        # loop.sh --check passes only the trees listed in ok-trees; --worktree-tree names the working tree WORKTREE
        stubs = {"loop.sh": f"#!/usr/bin/env bash\n[ \"$1\" = --worktree-tree ] && {{ echo WORKTREE; exit 0; }}\n"
                            f"grep -qx \"$2\" {repo}/ok-trees\n",
                 "audit.sh": f"#!/usr/bin/env bash\necho \"$*\" >{repo}/audit-args\nexit $(cat {repo}/audit-check)\n"}
        stubs.update({"../.githooks/pre-commit": "#!/bin/sh\nexit 0\n", "../.githooks/pre-push": "#!/bin/sh\nexit 0\n"})
        os.makedirs(os.path.join(repo, ".githooks"))
        for name, text in stubs.items():
            path = os.path.join(repo, "scripts", name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        subprocess.run(["git", "-C", repo, "config", "core.hooksPath", ".githooks"], check=True)
        subprocess.run(["git", "-C", repo, "add", "-A"], check=True, env=env)
        subprocess.run(["git", "-C", repo, "commit", "-qm", "x"], check=True, env=env)
        head_tree = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD^{tree}"], capture_output=True,
                                   text=True).stdout.strip()

        def ok_trees(*trees):
            with open(os.path.join(repo, "ok-trees"), "w") as f:
                f.write("".join(t + "\n" for t in trees))

        def audit_check(code):
            with open(os.path.join(repo, "audit-check"), "w") as f:
                f.write(code)

        def guard(command):
            data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": command}})
            return subprocess.run([sys.executable, "-I", GUARD], input=data, text=True, capture_output=True,
                                  env=env).returncode

        ok_trees(head_tree)
        audit_check("0")
        expect("a push with the hooks installed and every stamp in place passes", guard(f"{G} push origin main"), 0)
        # The hooks must be installed when the guard runs, however they were changed before
        subprocess.run(["git", "-C", repo, "config", "--unset", "core.hooksPath"], check=True)
        expect("a push while core.hooksPath is unset is refused", guard(f"{G} push origin main"), 2)
        subprocess.run(["git", "-C", repo, "config", "core.hooksPath", "/dev/null"], check=True)
        expect("and while it names another folder", guard(f"{G} push origin main"), 2)
        expect("and so is a commit", guard(f"{G} commit -m x"), 2)
        subprocess.run(["git", "-C", repo, "config", "core.hooksPath", ".githooks"], check=True)
        for hook in ("pre-commit", "pre-push"):
            os.chmod(os.path.join(repo, ".githooks", hook), 0o644)
            expect(f"a push while {hook} is not executable is refused", guard(f"{G} push origin main"), 2)
            os.chmod(os.path.join(repo, ".githooks", hook), 0o755)
        os.remove(os.path.join(repo, ".githooks", "pre-push"))
        expect("a push while pre-push is missing is refused", guard(f"{G} push origin main"), 2)
        subprocess.run(["git", "-C", repo, "checkout", "-q", "--", ".githooks/pre-push"], check=True)
        for check, want in (("1", 2), ("0", 0)):
            audit_check(check)
            expect(f"push with audit --check exiting {check}", guard(f"{G} push origin main"), want)
        # The deadline covers the whole call, not only the parse (Z-03): a stamp check that hangs, and
        # input that never ends, are refused within a 2 s deadline
        loop_stub = os.path.join(repo, "scripts", "loop.sh")
        stub_text = open(loop_stub).read()

        def timed(command, stub, stdin_open=False):
            with open(loop_stub, "w") as f:
                f.write(stub)
            data = json.dumps({"tool_name": "Bash", "cwd": repo, "tool_input": {"command": command}})
            start = time.monotonic()
            proc = subprocess.Popen([sys.executable, "-I", GUARD], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, env={**env, "LOOP_GUARD_DEADLINE": "2"})
            try:
                if stdin_open:
                    proc.wait(timeout=10)        # stdin stays open: communicate() would close it
                else:
                    proc.stdin.write(data)
                    proc.stdin.close()
                proc.communicate(timeout=20)     # returns at EOF on the guard's stdout and stderr
                got = proc.returncode
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                got = "timeout"
            with open(loop_stub, "w") as f:
                f.write(stub_text)
            return got, time.monotonic() - start

        got, took = timed(f"{G} push origin main", "#!/usr/bin/env bash\n[ \"$1\" = --check ] && exec sleep 10\n")
        expect("a loop.sh --check that hangs, under a 2 s deadline: exit, and under 6 s",
               (got, took < 6), (2, True))
        got, took = timed("true", stub_text, stdin_open=True)
        expect("input that never ends, under a 2 s deadline: exit, and under 6 s", (got, took < 6), (2, True))
        # The stamp check gets none of the hook's streams (Z-04): a child it leaves behind does not keep
        # the hook's stdout and stderr open after the guard has exited
        lingering = stub_text.replace("grep -qx", "sleep 10 &\ngrep -qx")
        got, took = timed(f"{G} push origin main", lingering)
        expect("a loop.sh --check that leaves a child running: exit, and the hook's streams closed under 5 s",
               (got, took < 5), (0, True))
        # ... nor the hook's stdin: the check reads /dev/null
        seen = os.path.join(repo, "check-stdin")
        got, took = timed(f"{G} push origin main", stub_text.replace("grep -qx", f"readlink /proc/self/fd/0 >{seen}\ngrep -qx"))
        expect("the stamp check's stdin is /dev/null", (got, open(seen).read().strip()), (0, "/dev/null"))
        # The loop checks: no commit or push of a tree without a loop stamp
        ok_trees()
        expect("a push whose HEAD tree has no loop stamp is refused", guard(f"{G} push origin main"), 2)
        expect("and so is one with a quoted option value", guard(f'{G} -c user.name="A B" push origin main'), 2)
        # A body or shell string may be run, so its push gets the same checks
        body_pushes = (("a heredoc body fed to bash", f"bash <<'EOF'\n{G} push origin main\nEOF"),
                       ("a heredoc body piped to bash", f"cat <<'EOF' | bash\n{G} push origin main\nEOF"),
                       ("a heredoc body inside $( )", f"x=$(bash <<'EOF'\n{G} push origin main\nEOF\n)"),
                       ("a bash -c string", f"bash -c 'true; {G} push origin main'"),
                       ("a bash -c string, at its start", f"bash -c '{G} push origin main'"),
                       ("the line after a heredoc with a delimiter quoted in part",
                        f"cat <<E\"OF\"\nit's\nEOF\n{G} push origin main"))
        for name, command in body_pushes:
            expect(f"a push in {name}, with no loop stamp, is refused", guard(command), 2)
        with open(os.path.join(repo, "staged.txt"), "w") as f:
            f.write("x\n")
        subprocess.run(["git", "-C", repo, "add", "staged.txt"], check=True, env=env)
        ok_trees("WORKTREE")
        expect("a commit whose staged tree has no loop stamp is refused", guard(f"{G} commit -m x"), 2)
        expect("and so is one in a heredoc body fed to bash", guard(f"bash <<'EOF'\n{G} commit -m x\nEOF"), 2)
        expect("and one after a heredoc with a delimiter quoted in part",
               guard(f"cat <<'E'OF\nx\nEOF\n{G} commit -m x"), 2)
        expect("a commit that stages as it commits is judged by the working tree",
               guard(f"{G} add -A && {G} commit -m x"), 0)
        expect("and so is commit -a after a redirect that holds &", guard(f"{G} commit -m x 2>&1 -a"), 0)
        subprocess.run(["git", "-C", repo, "reset", "-q"], check=True, env=env)
        os.remove(os.path.join(repo, "staged.txt"))
        ok_trees(head_tree)
        for name, command in body_pushes:
            expect(f"a push in {name}, with every stamp in place, passes", guard(command), 0)
        notes = f"cat > notes.md <<'EOF'\n{G} push origin main\nEOF"
        for check, want in (("1", 2), ("0", 0)):
            audit_check(check)
            expect(f"a heredoc that only writes a push line into a file, audit --check exiting {check}",
                   guard(notes), want)
        # With an upstream, the guard asks for a stamp that covers the range from the upstream's tip
        with tempfile.TemporaryDirectory() as bare:
            subprocess.run(["git", "init", "-q", "--bare", bare], check=True)
            subprocess.run(["git", "-C", repo, "remote", "add", "origin", bare], check=True)
            subprocess.run(["git", "-C", repo, "push", "-q", "-u", "origin", "HEAD"], check=True, env=env,
                           capture_output=True)
            upstream = subprocess.run(["git", "-C", repo, "rev-parse", "@{u}"], capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "-C", repo, "commit", "-q", "--allow-empty", "-m", "y"], check=True, env=env)
            audit_check("1")
            guard(f"{G} push")
            args = open(os.path.join(repo, "audit-args")).read().split()
            expect("the stamp must cover the range from the upstream's tip",
                   len(args) == 3 and args[0] == "--check" and args[2] == upstream, True)
    return failures, cases


if __name__ == "__main__":
    sys.exit(main())
