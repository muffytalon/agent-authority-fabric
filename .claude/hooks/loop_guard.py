r"""PreToolUse guard for Bash and Monitor commands, and for Write and Edit paths (CLAUDE.md §2):
the loop gate holds for every commit and push.

- Reads each command with a lexer (`lex`) that follows bash for quotes, `\` escapes, comments,
  heredoc bodies and `$( )` nesting, and splits each git call into its words, so a flag or key in
  quotes or after a `\` counts as what git will see. It is not bash, and where it reads a word
  differently it can miss a git call or a flag: it does not decode a `$'...'` string's `\` escapes
  (`\x2d`, `\055`); it reads `$$'` as a `$` and an ANSI-C string, where bash reads `$$` and a plain
  quote; it keeps the `$` of a `$"..."` string, which bash drops; it does not expand braces
  (`{push,push}`); it joins every `\`-newline before it reads, even at the end of a comment, where
  bash ends the comment and runs the next line; and it takes for git only a name that stands whole
  (see GIT below).
  The runbook (docs/reference/runbooks/audit.md) lists these under "What it cannot stop".
- Refuses the git hook bypasses: `--no-verify` (any prefix git takes) and `git commit -n`; a
  `core.hooksPath` other than `.githooks`, set, unset or removed by git config, or by `-c` or
  `--config-env`; `git config --edit` (an editor can change any key); git aliases and includes;
  renaming the core section; `git send-pack` (it skips the pre-push hook); a git config key built
  at run time. git config's words are read as git 2.53 reads them: options only up to the first other
  word or `--` (after it, `--get` or `-t x` is a value: `git config core.hooksPath --get` sets the key),
  except that git drops a `--` that is config's first word and reads options after it
  (`git config -- --edit`); an option is an exact name or any unique prefix of one (`--ed`,
  `--unset-a`), short options bundle (`-ze`), and an option takes its word (`-t path`,
  `--comment x`). A git config call whose words cannot be read for certain is refused if it names
  core.hooksPath, an alias or an include; so is one with no subcommand that has a word built at run
  time where git reads options, unless it names an action before that word (`X=--edit; git config $X`,
  and `X='edit --'; git config --$X --get`, where the `--` makes `--get` a word).
- Whole-command backstops: a command that commits or pushes is refused if its text names
  `--no-veri` anywhere (a message, a variable, a pipe into xargs), names core.hooksPath anywhere
  but in a `.githooks` setting or a read, or writes into `.githooks`.
- Refuses `git commit` and `git push` in the main clone while core.hooksPath is not `.githooks` or
  a hook in `.githooks` is not executable, however that came about.
- Refuses `git commit` and `git push` in the main clone when neither the staged tree nor the
  working tree (for a commit), or HEAD's tree (for a push), has passed `scripts/loop.sh`, and
  `git push` when HEAD is new to its upstream and has no audit stamp (`scripts/audit.sh --check`).
  The hooks would otherwise run the loop or the audit inside the Bash call and hit its timeout.
- Refuses the audit's owner accept and owner passphrase: they are the owner's, at a terminal.
- Refuses writes into the stamp folders (any path that names pep-loop or pep-audit, but not a
  `.cache/pep-loop`), and into git's config files, by command or by Write or Edit; and GIT_CONFIG_*
  variables.
- Looks through wrappers and their options (`env -u NAME`, `timeout -k 5 600`, `xargs`,
  `/usr/bin/git`, `git-push` by path), assignments, a git name quoted or escaped whole, heredoc bodies,
  `find -exec`, compound commands and `case` arms.
- Reads a plain string handed to `sh -c` or `bash -c` (short options only before `-c`), `eval` or
  `env -S`: one in single quotes, read up to its first `'`, or one in double quotes, read with its
  `\` escapes left in. It decodes no other shell string: one holding `'\''`, a `$'...'` or unquoted
  one, one after a long option (`bash --norc -c`), or a script piped into a shell (`echo ... | bash`).
These are text checks: they stop mistakes and shortcuts, not a session set on evading them
(docs/reference/runbooks/audit.md, "What it cannot stop").

Exit 2 blocks the call and shows the reason to Claude. A call the guard cannot judge (bad input,
an error, a git call that times out, or no verdict within DEADLINE seconds) is refused too (P-1);
every other path exits 0. Run with `python3 -I`.
"""
import json
import os
import re
import signal
import subprocess
import sys

# A git invocation at a command position: a line's start, or after ; & | ( ) { $( or find's -exec
# (`)` ends a case pattern), then any of the words ! if while until then do else elif, assignments,
# and wrappers that run their arguments as a command, with their options (env -u NAME, timeout -k 5
# 600, xargs, ...). A name counts when it stands whole: git, "git", 'git' or \git, alone or after a
# path (/usr/bin/git). One spelled any other way (gi\t, ''git, g'it', $'git', $"git", "/usr/bin/git")
# is not taken for git.
# Backticks are left out: Markdown quotes commands in them far more often than a shell runs one.
# A `$'...'` is read only by its own alternative: were its `$` also a plain character, a run of them
# could be split two ways each, and the search would try 2**n splits.
WORD = r"""(?:"(?:\\.|[^"\\])*"|\$'(?:\\.|[^'\\])*'|'[^']*'|\\.|(?!\$')[^\s"'\\;&|<>()])+"""
WRAP = (r"(?:(?:env|command|exec|nohup|time|nice|sudo|xargs|timeout|stdbuf)\b(?:\s+-\S+(?:\s+(?!-)" + WORD + r")??)*"
        r"(?:\s+\d+[smhd]?)?(?:\s+[A-Za-z_][A-Za-z0-9_]*=(?:" + WORD + r")?)*\s+)*")
START = (r"(?:^|[;&|({)]|\$\(|-exec(?:dir)?\b)\s*(?:(?:!|if|while|until|then|do|else|elif)\s+)*"
         r"(?:[A-Za-z_][A-Za-z0-9_]*=(?:" + WORD + r")?\s+)*" + WRAP + r"(?:[\w.~-]*/)*")
GIT = r"""(?:\\?git\b|"git"(?=\s)|'git'(?=\s))"""
REDIR_AMP = r"\d*[<>]&\d*-?|&>>?"   # a redirect that holds & (2>&1, >&2, &>file): a word, not a separator
REST = r"""(?:""" + REDIR_AMP + r"""|"(?:\\.|[^"\\])*"|\$'(?:\\.|[^'\\])*'|'[^']*'|\\.|[^\n;&|"'\\])*"""
GIT_VERB = re.compile(START + r"(?P<git>" + GIT + r")(?P<opts>(?:\s+(?:-[cC]\s+" + WORD + r"|-" + WORD + r"))*)"
                      r"\s+(?P<verb>commit|push)\b(?P<rest>" + REST + r")", re.M)
GIT_AT = re.compile(START + r"(?P<git>" + GIT + r")", re.M)
DASHED = re.compile(r"\bgit-(commit|push|send-pack)\b")
GIT_ADD = re.compile(START + GIT + r"(?:\s+-[cC]\s+" + WORD + r")*\s+add\b", re.M)
NO_VERIFY_LINE = re.compile(r"\bgit\b[^\n;&|]*?\s(commit|push)\b([^\n;&|]*)")
SHELL_STRING = re.compile(r"\b(?:(?:ba|da|z|k)?sh\s+(?:-\w+\s+)*-\w*c|eval|env\s+(?:-\w+\s+)*(?:-S|--split-string=?))"
                          r"\s*(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")")
# A heredoc's operator and its delimiter word, which may be quoted whole or in part (<<'EOF', <<E"OF",
# <<\EOF); bash removes the quotes and the \ to get the closing line (heredoc_delimiter).
HEREDOC = re.compile(r"(?<!<)<<(?!<)(-?)[ \t]*(?P<word>(?:'[^'\n]*'|\"(?:\\.|[^\"\\\n])*\"|\\[^\n]|[^\s;&|<>()'\"\\])+)")
HEREDOC_PART = re.compile(r"'([^']*)'|\"((?:\\.|[^\"\\])*)\"|\\(.)|([^'\"\\]+)")
GIT_CONFIG_FILE = re.compile(r"(?:\.git/(?:worktrees/[^/\s]+/)?config|\.gitconfig|\.config/git/config)\b")
GIT_ENV_CONFIG = re.compile(r"\bGIT_CONFIG_(?:COUNT|KEY_\w+|VALUE_\w+|PARAMETERS|GLOBAL|SYSTEM|NOSYSTEM)\b")
OWNER_ACCEPT = re.compile(r"audit\.sh\b[^\n]*-(?:accept|passphrase)\b")
STAMP_DIR = re.compile(r"(?<!\.cache/)pep-(?:audit|loop)\b")
HOOKS_DIR = re.compile(r"\.githooks\b")
HOOKS_KEY = re.compile(r"core\.hookspath", re.I)
FILE_WRITER = re.compile(r"\b(?:touch|cp|mv|ln|rm|tee|install|dd|truncate|chmod|python3?|perl|ruby|node|tar|rsync|unzip"
                         r"|cpio|patch)\b|\bsed\s+(?:-\w*\s+)*-i")
REDIRECT = re.compile(r">(?:>|\|)?\s*(\"[^\"]*\"|'[^']*'|[^\s;&|<>()]*)")   # the target of each > >> >|
HARMLESS_REDIRECT = re.compile(r"\d?>\s*/dev/null|\d?>&\d")
REDIR_OP = re.compile(r"&>>?|>>|>\||>&|<&|<<<|<<-|<<|<>|>|<")
# git's global options that take the next word as their value (git matches these exactly)
VALUE_GLOBALS = {"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--attr-source"}
# git config's options, as git 2.53 lists them (`git config -h`, and each subcommand's
# --git-completion-helper). git takes an exact name, or else any unique prefix of one (`--ed` is
# --edit), and bundles short options (`-ze` is -z -e; in `-zf F` and `-zfF`, f takes F). It reads
# options only before the first other word or `--`, apart from a first `--` (config_words).
CONFIG_TAKES = {"file", "blob", "type", "default", "comment", "value", "url"}   # these take a value
CONFIG_FLAGS = {"global", "system", "local", "worktree", "null", "name-only", "show-origin", "show-scope", "show-names",
                "fixed-value", "includes", "all", "regexp", "append"}
CONFIG_READS = {"get", "get-all", "get-regexp", "get-urlmatch", "get-color", "get-colorbool", "list"}
CONFIG_WRITES = {"replace-all", "add", "unset", "unset-all", "rename-section", "remove-section", "edit"}
CONFIG_LONG = (CONFIG_TAKES | CONFIG_FLAGS | CONFIG_READS | CONFIG_WRITES
               | {"bool", "int", "bool-or-int", "bool-or-str", "path", "expiry-date"}
               | {"no-" + o for o in CONFIG_TAKES | CONFIG_FLAGS})
CONFIG_SHORT = {"f": "file", "t": "type", "l": "list", "e": "edit", "z": "null"}
CONFIG_SUBS = {"list", "get", "set", "unset", "rename-section", "remove-section", "edit"}   # only as config's first word
HOOKS_MSG = "this command changes core.hooksPath. The pre-commit and pre-push hooks in .githooks must stay installed."
ALIAS_MSG = "a git alias or include can hide a commit, a push or core.hooksPath from this guard; define none here."
NO_VERIFY_MSG = "`git {}` with --no-verify (or `commit -n`) skips the loop gate; that is not allowed."
# The guard refuses a call it has not judged by then. The hook's timeout in settings.json is longer,
# and the harness lets the call through when a hook times out, so a slow input must end here, refused.
DEADLINE = 150


def block(reason):
    sys.stderr.write(f"loop gate (CLAUDE.md §2): {reason}\n")
    sys.exit(2)


def deadline():
    """DEADLINE, or a shorter one from LOOP_GUARD_DEADLINE (whole seconds, at least 1), so the cases
    can test it quickly. The variable can only shorten the deadline, never lengthen or remove it."""
    try:
        asked = int(os.environ.get("LOOP_GUARD_DEADLINE", ""))
    except ValueError:
        return DEADLINE
    return min(DEADLINE, asked) if asked >= 1 else DEADLINE


def out_of_time(signum, frame):
    block("the guard could not judge this call in time, so it refuses it. Shorten or split the command; "
          "if an ordinary command hits this, tell the owner.")


def git(repo, *args):
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=20)
    return done.stdout.strip() if done.returncode == 0 else None


def passed(repo, loop, tree):
    # Only the exit code counts. The check gets none of the hook's own streams, so a child it leaves
    # behind cannot hold the hook's stdout or stderr open after the guard has exited.
    return bool(tree) and subprocess.run([loop, "--check", tree], cwd=repo, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         timeout=30).returncode == 0


def heredoc_delimiter(word):
    """A heredoc's delimiter word as bash reads its closing line: quotes and \\ removed, so <<E"OF",
    <<'E'OF and <<\\EOF all close at a line `EOF`. In double quotes a \\ goes only before $ ` " \\."""
    out = []
    for m in HEREDOC_PART.finditer(word):
        single, double, escaped, plain = m.groups()
        if double is not None:
            out.append(re.sub(r"\\([$`\"\\])", r"\1", double))
        else:
            out.append(next(g for g in (single, escaped, plain) if g is not None))
    return "".join(out)


def lex(text):
    """Read `text` as bash does. Returns (kind, depth, bodies), one mark per character:
    kind is C code, L a character a \\ escapes, E that \\, D a quote mark, Q text in double quotes, S text
    in single quotes or $'...', H a heredoc's body and closing line, K a comment; depth counts the $( )
    and ` ` substitutions around it (their opening marks too: they belong to the word); bodies
    holds each heredoc body's text. A quote left open is read as code from where it opened: bash
    refuses that line, and reading it as code errs toward refusing."""
    n = len(text)
    kind, depth, bodies = ["C"] * n, [0] * n, []
    stack, heredocs = [], []          # frames: ["dq", start], ["sub", start, open parens], ["bt", start]
    i, word_start = 0, True

    def mark(a, b, k, d):
        for j in range(a, min(b, n)):
            kind[j], depth[j] = k, d

    while i < n:
        c = text[i]
        d = sum(1 for f in stack if f[0] != "dq")
        if stack and stack[-1][0] == "dq":
            if c == "\\" and i + 1 < n and text[i + 1] in '$`"\\\n':
                mark(i, i + 1, "E", d)
                mark(i + 1, i + 2, "Q", d)
                i += 2
            elif c == '"':
                mark(i, i + 1, "D", d)
                stack.pop()
                i += 1
            elif text.startswith("$(", i) or c == "`":
                step = 1 if c == "`" else 2
                mark(i, i + step, "Q", d + 1)
                stack.append(["bt", i] if c == "`" else ["sub", i, 0])
                i += step
                word_start = True
            else:
                mark(i, i + 1, "Q", d)
                i += 1
            continue
        if c == "\\":
            mark(i, i + 1, "E", d)
            mark(i + 1, i + 2, "L", d)
            i += 2
            word_start = False
        elif c == "#" and word_start:
            j = text.find("\n", i)
            j = n if j < 0 else j
            mark(i, j, "K", d)
            i = j
        elif text.startswith("$((", i) or (word_start and text.startswith("((", i)):   # arithmetic: no heredocs
            j, opened = i + (3 if c == "$" else 2), 2
            while j < n and opened:
                opened += {"(": 1, ")": -1}.get(text[j], 0)
                j += 1
            mark(i, j, "C", d)
            i = j
            word_start = False
        elif c == "'" or text.startswith("$'", i):
            q = i + (c == "$")
            j = q + 1
            while j < n and text[j] != "'":
                j += 2 if c == "$" and text[j] == "\\" else 1
            if j >= n:            # never closed: code
                mark(i, i + 1, "C", d)
                i += 1
            else:
                mark(i, q + 1, "D", d)
                mark(q + 1, j, "S", d)
                mark(j, j + 1, "D", d)
                i = j + 1
            word_start = False
        elif c == '"':
            mark(i, i + 1, "D", d)
            stack.append(["dq", i])
            i += 1
            word_start = False
        elif text.startswith("$(", i) or c == "`":
            if c == "`" and stack and stack[-1][0] == "bt":
                mark(i, i + 1, "C", d)
                stack.pop()
                i += 1
                word_start = False
                continue
            step = 1 if c == "`" else 2
            mark(i, i + step, "C", d + 1)
            stack.append(["bt", i] if c == "`" else ["sub", i, 0])
            i += step
            word_start = True
        elif c == "<" and HEREDOC.match(text, i):
            m = HEREDOC.match(text, i)
            heredocs.append((heredoc_delimiter(m.group("word")), m.group(1) == "-"))
            mark(i, m.end(), "C", d)
            i = m.end()
            word_start = False
        elif c == "\n" and heredocs:
            mark(i, i + 1, "C", d)
            pos, last = i + 1, n
            for delim, tabs in heredocs:
                start = pos
                while pos < n:
                    j = text.find("\n", pos)
                    j = n if j < 0 else j
                    if (text[pos:j].lstrip("\t") if tabs else text[pos:j]) == delim:
                        bodies.append(text[start:pos])
                        mark(start, j, "H", d)
                        pos, last = j + 1, j
                        break
                    pos = j + 1
                else:             # no closing line: bash reads to the end
                    bodies.append(text[start:])
                    mark(start, n, "H", d)
                    pos, last = n, n
            heredocs = []
            i = last
            word_start = True
        else:
            closes = False
            if stack and stack[-1][0] == "sub" and c in "()":
                if c == "(":
                    stack[-1][2] += 1
                elif stack[-1][2]:
                    stack[-1][2] -= 1
                else:
                    stack.pop()
                    closes = True
            mark(i, i + 1, "C", d)
            word_start = c in " \t\n;&|()" and not closes
            i += 1
    for frame in stack:           # a double quote never closed: what follows it is code
        if frame[0] == "dq":
            for j in range(frame[1], n):
                if kind[j] in "QD":
                    kind[j] = "C"
            break
    return kind, depth, bodies


def code_of(text, kind, depth, a=0, b=None):
    """The code in text[a:b]: quoted text, comments and \\ marks dropped, each quoted run or comment
    read as one space. A message's words are not flags. A heredoc body at the top level stays as its
    text (a body may be a script, fed to a shell); one inside a substitution, such as a commit message
    in "$(cat <<'EOF' ... )", is read as one newline."""
    out, prev = [], "C"
    for j in range(a, len(text) if b is None else b):
        k = kind[j]
        if k in "CL" or (k == "H" and depth[j] == 0):
            out.append(text[j])
        elif k in "QSDK" and prev not in "QSDK":
            out.append(" ")
        elif k == "H" and prev != "H":
            out.append("\n")
        prev = k if k != "E" else prev
    return "".join(out)


def read_word(text, kind, depth, i, d0):
    """One shell word from i, as git will get it -> ((word, built at run time), next index), or (None, i)."""
    cur, dyn, have, n = [], False, False, len(text)
    while i < n:
        k, dp, c = kind[i], depth[i], text[i]
        if dp < d0:
            break
        if dp > d0:               # a substitution's text: part of this word, known only at run time
            cur.append(c)
            dyn = have = True
        elif k in "HK":
            break
        elif k in "QSL":
            cur.append(c)
            have = True
            dyn = dyn or (k == "Q" and c == "$")
        elif k in "DE":
            have = True           # "" is a word: an empty value
        elif c in " \t\n;&|()<>":
            break
        else:
            dyn = dyn or c in "$`"
            cur.append(c)
            have = True
        i += 1
    return (("".join(cur), dyn) if have else None), i


def git_words(text, kind, depth, s, d0):
    """The words of the simple command that starts at s, with redirects and their targets left out."""
    words, i, n = [], s, len(text)
    while i < n:
        k, dp, c = kind[i], depth[i], text[i]
        if dp < d0 or (dp == d0 and k in "HK"):
            break
        if dp == d0 and k == "C":
            if c in " \t":
                i += 1
                continue
            if c in "\n;|()" or (c == "&" and not text.startswith("&>", i)):
                break
            op = REDIR_OP.match(text, i) if c in "<>&" else None
            if op:
                i = op.end()
                fd = re.compile(r"\d+-?|-").match(text, i) if op.group() in (">&", "<&") else None
                if fd:
                    i = fd.end()
                    continue
                while i < n and text[i] in " \t" and kind[i] == "C":
                    i += 1
                _, i = read_word(text, kind, depth, i, d0)   # the target
                continue
        word, j = read_word(text, kind, depth, i, d0)
        if j == i:
            i += 1
            continue
        i = j
        if word and word[0].isdigit() and i < n and text[i] in "<>" and kind[i] == "C":
            continue              # 2>file: the fd number belongs to the redirect
        if word:
            words.append(word)
    return words


def git_call(words):
    """A git call's words -> (its -c and --config-env settings, its subcommand, the subcommand's words)."""
    pairs, i = [], 0
    while i < len(words):
        w, dyn = words[i]
        if w in ("-c", "--config-env"):
            if i + 1 < len(words):
                pairs.append((w, words[i + 1]))
            i += 2
        elif w.startswith("--config-env="):
            pairs.append(("--config-env", (w[len("--config-env="):], dyn)))
            i += 1
        elif w in VALUE_GLOBALS:
            i += 2
        elif w.startswith("-"):
            i += 1
        else:
            return pairs, w, words[i + 1:]
    return pairs, None, []


def judge_key(key, value, unset):
    """Refuse a setting of `key` to `value` (None: no value, or one known only at run time), or its unset.
    Returns True for a core.hooksPath setting it allows."""
    if re.search(r"[$`]", key):
        block("a git config key built at run time cannot be checked; write it out.")
    low = key.lower()
    if low == "core.hookspath":
        if unset or value != ".githooks":
            block(HOOKS_MSG)
        return True
    if low.startswith("alias.") or low == "include.path" or low.startswith("includeif."):
        block(ALIAS_MSG)
    return False


def config_words(args, legacy=False):
    """git config's words after its subcommand, read as git 2.53 reads them
    -> (modes, words, values, sure, at_run_time, early).
    git reads options only up to the first word that is not one, or up to `--`: that word and every
    later one are words, however they look (`git config core.hooksPath --get` sets the key to `--get`).
    In the form with no subcommand (`legacy`), git's first parse, the one that looks for a subcommand,
    takes a `--` that is config's first word, and the second parse then reads options after it
    (`git config -- --edit` opens the editor); a later `--` ends the options.
    modes: every option an option word can stand for (an ambiguous prefix stands for each option it
    begins); words: the other words, in order; values: the words options take; sure: False when an
    option word is unknown or ambiguous, or any word, an option's value included, is built at run
    time (unquoted, it can split into several words), so that a word in `words` might be an option,
    or an option's value, when git runs; at_run_time: a word built at run time stands where git reads
    options (an option word, an option's value, or the first other word), so it may be an option;
    early: the options named before the first such word. A later option word is sure only on paper:
    that word can hold `--`, after which git reads none, or take the later word as its value."""
    modes, words, values, sure, i = set(), [], [], True, 0
    at_run_time, early = False, None
    while i < len(args):
        w, dyn = args[i]
        i += 1
        if w == "--":
            if legacy and i == 1:
                continue
            words += args[i:]
            sure = sure and not any(d for _, d in args[i:])
            break
        if w.startswith("--"):
            name, eq, _ = w[2:].partition("=")
            found = {name} & CONFIG_LONG or {o for o in CONFIG_LONG if o.startswith(name)}
            early = set(modes) if dyn and early is None else early
            modes |= found
            sure = sure and len(found) == 1 and not dyn
            at_run_time = at_run_time or dyn
            if found & CONFIG_TAKES and not eq and i < len(args):
                early = set(modes) if args[i][1] and early is None else early
                values.append(args[i])   # its value is the next word
                i += 1
        elif w.startswith("-") and len(w) > 1:   # one built at run time holds a $ or `: a letter git does not know
            early = set(modes) if dyn and early is None else early
            at_run_time = at_run_time or dyn
            for j, c in enumerate(w[1:], 2):
                name = CONFIG_SHORT.get(c)
                if name is None:
                    sure = False         # git refuses a letter it does not know; read on, in case
                    continue
                modes.add(name)
                if name in CONFIG_TAKES:
                    if j <= len(w) - 1:
                        values.append((w[j:], dyn))   # the rest of the word is its value
                    elif i < len(args):
                        early = set(modes) if args[i][1] and early is None else early
                        values.append(args[i])        # or else the next word
                        i += 1
                    break
        else:   # git reads no option after this word: it and every later word are words
            at_run_time = at_run_time or dyn
            words += args[i - 1:]
            sure = sure and not any(d for _, d in args[i - 1:])
            break
    run_time_value = any(dyn for _, dyn in values)
    return (modes, words, values, sure and not run_time_value, at_run_time or run_time_value,
            modes if early is None else early)


def risky_key(word):
    """A key whose setting can hide a commit, a push or the hooks: core.hooksPath, an alias, an include."""
    low = word.lower()
    return low == "core.hookspath" or low.startswith(("alias.", "includeif.")) or low == "include.path"


def judge_config(args):
    """git config's own words, with its options read as git reads them (`config_words`). Reads pass, and
    so does setting a key other than core.hooksPath, an alias or an include; core.hooksPath only to
    .githooks. Refused: an editor (`--edit`, `--ed`, `-ze`, `config edit`); with no subcommand, a word
    built at run time where git reads options, unless an action is named before it (that word may be
    `--edit`, or `edit --`, which ends the options and opens the editor; git refuses --edit only beside
    another action that it reads as one); renaming or removing the core, alias or include section; and
    a call whose words cannot be read for certain when one of them names core.hooksPath, an alias or an
    include. Returns how many core.hooksPath words it allowed."""
    sub = args[0][0] if args and not args[0][1] and args[0][0] in CONFIG_SUBS else None
    modes, words, values, sure, at_run_time, early = config_words(args[1:] if sub else args, legacy=not sub)
    if sub == "edit" or "edit" in modes:
        block("`git config --edit` (or `-e`, any prefix of --edit, or `config edit`) opens a config file in an "
              "editor, which can change core.hooksPath unseen; set a key with `git config KEY VALUE` instead.")
    if not sub and at_run_time and not early & (CONFIG_READS | CONFIG_WRITES):
        block("this git config call names no action before a word built at run time where git reads its options: "
              "when it runs, that word can be --edit, which opens an editor on the config. Write the options out, "
              "or name the action first (`git config --get --file \"$F\" KEY`).")
    named = words + values
    if not sure and any(risky_key(w) for w, _ in named):
        block("this git config call names core.hooksPath, an alias or an include, and its words cannot be read for "
              "certain (an option that is unknown, ambiguous or built at run time, or a word built at run time). "
              "Spell each option out in full.")
    if sub in ("rename-section", "remove-section") or modes & {"rename-section", "remove-section"}:
        for w, dyn in named if not sure else words:
            if dyn or w.lower().split(".")[0] in ("core", "alias", "include", "includeif"):
                block("this command renames or removes git's core, alias or include section; it is not allowed here.")
        return 0
    hooks = sum(1 for w, _ in named if HOOKS_KEY.fullmatch(w))
    writes = sub not in (None, "get", "list") or bool(modes & CONFIG_WRITES)
    if not writes and (modes & CONFIG_READS or sub or len(words) <= 1):
        return hooks              # a read
    if not words:
        return 0
    unset = sub == "unset" or bool(modes & {"unset", "unset-all"})
    value = words[1][0] if len(words) > 1 and not words[1][1] else None
    return int(judge_key(words[0][0], value, unset))


def judge_git(text, kind, depth, m):
    """Judge one git call at a code position. Returns (its subcommand, core.hooksPath words it allowed)."""
    s = m.end("git")
    pairs, sub, args = git_call(git_words(text, kind, depth, s, depth[m.start("git")]))
    allowed = 0
    for how, (setting, dyn) in pairs:
        key, eq, value = setting.partition("=")
        allowed += judge_key(key, value if eq and how == "-c" and not dyn else None, False)
    if sub == "send-pack":
        block("`git send-pack` pushes without running the pre-push hook; use `git push`.")
    if sub == "config":
        allowed += judge_config(args)
    if sub in ("commit", "push"):
        for w, _ in args:
            if w.startswith("--no-veri") or (sub == "commit" and re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", w)):
                block(NO_VERIFY_MSG.format(sub))
    return sub, allowed


def redirect_targets(command):
    """The target of each > >> >| outside quoted text; a quoted target right after one counts too.
    So a message such as "audit -> .git/pep-audit/<tip>.pass" redirects nothing."""
    def keep(m):
        return m.group(0) if re.search(r">[>|]?\s*$", command[max(0, m.start() - 8):m.start()]) else " "
    return REDIRECT.findall(HARMLESS_REDIRECT.sub(" ", re.sub(r"\"(?:\\.|[^\"\\])*\"|'[^']*'", keep, command)))


def writes_into(place, command, code):
    """`command` names a path that `place` matches, and can write there: a file-writing command (cp,
    tee, python3 -c, ...) in its code, a redirect whose target is such a path, or a redirect to a
    relative path after a `cd` into one (`cd .git/pep-loop && echo x > t.ok`). A path that is only
    read, or named in a message, with a redirect elsewhere, gets nothing written:
    `tail .git/pep-loop/x.log > /tmp/x`, `cd .git/pep-audit && ls > /tmp/x`,
    `git commit -m 'rm stale pep-audit files'`."""
    if not place.search(command):
        return False
    if FILE_WRITER.search(code):
        return True
    targets = [t.strip("\"'") for t in redirect_targets(command)]
    into = re.search(r"\b(?:cd|pushd)\s+[^\n;&|]*" + place.pattern, command)
    return any(place.search(t) for t in targets) or (bool(into) and any(not t.startswith(("/", "~")) for t in targets))


def bypasses(command, level=0, data=False):
    """Refuse the hook bypasses in `command`, in the plain strings it hands to `bash -c` or `eval` (see
    the module's docstring for which), and in its heredoc bodies. Returns the git commit and push
    invocations at its code positions, with their flags, and those in its shell strings and bodies.
    A heredoc body (`data`) is checked for bypasses as a possible script; the checks of what the whole
    command writes or names ran on the command that holds it."""
    command = re.sub(r"\\\r?\n", "", command)   # bash drops a \ and its newline: --no-ver\<newline>ify is one word
    kind, depth, bodies = lex(command)
    # A commit or push in a shell string or a heredoc body counts as this command's own: a body may
    # be a script fed to a shell, so its calls get the loop and audit checks too (erring closed).
    inner = []
    if level < 3:
        for m in SHELL_STRING.finditer(command):
            inner += bypasses(m.group(1) if m.group(1) is not None else m.group(2), level + 1)
        for body in bodies:
            inner += bypasses(body, level + 1, data=True)
    code = code_of(command, kind, depth)
    if OWNER_ACCEPT.search(command):
        block("the audit's owner accept and owner passphrase are the owner's, at a terminal; an agent never "
              "runs them. Report the audit verdict to the owner instead.")
    if not data and writes_into(STAMP_DIR, command, code):
        block("this command writes into a stamp folder (pep-loop or pep-audit). Only scripts/loop.sh and "
              "scripts/audit.sh write stamps; use their --check to read one.")
    if GIT_ENV_CONFIG.search(command):
        block("git configuration through the environment (GIT_CONFIG_*) can replace core.hooksPath; it is not allowed here.")
    if not data and writes_into(GIT_CONFIG_FILE, command, code):
        block("this command writes git's config file directly, which can replace core.hooksPath; it is not allowed here.")
    subs, allowed_hooks = set(), 0
    for m in GIT_AT.finditer(command):
        if kind[m.start("git")] in "CELD":
            sub, allowed = judge_git(command, kind, depth, m)
            subs.add(sub)
            allowed_hooks += allowed
    for m in DASHED.finditer(command):
        if kind[m.start()] not in "KH":
            if m.group(1) == "send-pack":
                block("`git send-pack` pushes without running the pre-push hook; use `git push`.")
            subs.add(m.group(1))
    verbs = []
    for m in GIT_VERB.finditer(command):
        if kind[m.start("git")] in "KH":     # a comment; a heredoc body has its own pass
            continue
        subs.add(m.group("verb"))
        if kind[m.start("git")] in "CELD":
            verbs.append((m.group("verb"), code_of(command, kind, depth, m.start("opts"), m.end("rest"))))
    if subs & {"commit", "push"} and not data:
        # Whatever the parse above misses, a command that commits or pushes and names the flag, or
        # core.hooksPath outside a setting the parse allowed, or writes into .githooks, is refused.
        if "--no-veri" in command:
            block("this command commits or pushes and names --no-verify; that is not allowed. A message that "
                  "mentions the flag goes in a file (`git commit -F`).")
        if len(HOOKS_KEY.findall(command)) > allowed_hooks:
            block("this command commits or pushes and names core.hooksPath; change or read it in its own call, "
                  "and only to .githooks.")
        if writes_into(HOOKS_DIR, command, code):
            block("this command changes a file in .githooks and commits or pushes; the hooks must stay as they are.")
    # Line by line, in the code with quoted text and redirects read as words: no shape before the
    # flag (a wrapper option, a case arm, 2>&1) hides it. The pattern needs commit or push on its
    # line, so a line with neither is skipped: on a long line, the scan would cost a pass per `git`.
    for line in re.sub(REDIR_AMP, " ", code).split("\n"):
        if "commit" not in line and "push" not in line:
            continue
        for m in NO_VERIFY_LINE.finditer(line):
            if re.search(r"--no-veri\w*", m.group(2)) or (
                    m.group(1) == "commit" and re.search(r"(?:^|\s)-[a-zA-Z]*n[a-zA-Z]*(?=\s|$)", m.group(2))):
                block(NO_VERIFY_MSG.format(m.group(1)))
    for verb, flags in verbs:
        if re.search(r"--no-veri\w*", flags) or (verb == "commit" and re.search(r"(?:^|\s)-[a-zA-Z]*n[a-zA-Z]*(?=\s|$)", flags)):
            block(NO_VERIFY_MSG.format(verb))
        if re.search(r"\$\(|`", flags):
            block(f"`git {verb}` with options built at run time cannot be checked; write them out.")
    return verbs + inner


def main():
    signal.signal(signal.SIGALRM, out_of_time)
    signal.alarm(deadline())
    data = json.loads(sys.stdin.read())
    tool_input = data.get("tool_input") or {}
    command = tool_input.get("command")
    if not isinstance(command, str):   # Write, Edit, MultiEdit, NotebookEdit
        path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if STAMP_DIR.search(path):
            block("only scripts/loop.sh and scripts/audit.sh write into the stamp folders (pep-loop, pep-audit).")
        if GIT_CONFIG_FILE.search(path):
            block("git's config file is not edited here: it can replace core.hooksPath.")
        return 0
    verbs = bypasses(command)
    if not verbs:
        return 0
    project = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or "."
    cwd = data.get("cwd") or project
    repo, here = git(project, "rev-parse", "--show-toplevel"), git(cwd, "rev-parse", "--show-toplevel")
    loop = os.path.join(repo or "", "scripts", "loop.sh")
    if not repo or repo != here or not os.access(loop, os.X_OK):
        return 0   # another repository, or a branch without the gate: the git hooks decide
    # The hooks must be installed now, whatever changed them before this call
    if git(repo, "config", "--get", "core.hooksPath") != ".githooks" or not all(
            os.access(os.path.join(repo, ".githooks", h), os.X_OK) for h in ("pre-commit", "pre-push")):
        block("the git hooks are not installed: core.hooksPath must be .githooks, and .githooks/pre-commit and "
              "pre-push executable. Run `git config core.hooksPath .githooks` (the SessionStart hook does), "
              "and restore the hooks' files and modes from HEAD.")
    for verb, flags in verbs:
        if verb == "commit":
            # A command that stages as it commits (`git add ... && git commit`, `commit -a`) commits what the
            # working tree holds; otherwise the commit holds exactly what is staged now.
            stages = GIT_ADD.search(command) or re.search(
                r"(?:^|\s)(?:-[a-zA-Z]*a[a-zA-Z]*|--all)(?=\s|$)", flags)
            if stages:
                tree = subprocess.run([loop, "--worktree-tree"], cwd=repo, capture_output=True, text=True,
                                      timeout=60).stdout.strip()
                what = "the working tree"
            else:
                tree = git(repo, "write-tree")
                what = "the staged tree"
                if tree == git(repo, "rev-parse", "HEAD^{tree}"):
                    continue   # nothing is staged, and git refuses the commit itself
            if not passed(repo, loop, tree):
                block(f"{what} ({tree}) has no passing loop. First run `scripts/loop.sh` in the background, "
                      "and commit when it reports 8 of 8 green. To commit a subset, stage it in its "
                      "own call, run `scripts/loop.sh --tree $(git write-tree)`, then commit. The pre-commit hook "
                      "checks the exact tree that is committed.")
        else:
            head = git(repo, "rev-parse", "HEAD^{tree}")
            if not passed(repo, loop, head):
                block("HEAD's tree has no passing loop. First run `scripts/loop.sh --tree HEAD` in the background, "
                      "and push when it reports 8 of 8 green. The pre-push hook checks every pushed tip.")
            audit = os.path.join(repo, "scripts", "audit.sh")
            if os.access(audit, os.X_OK):
                tip = git(repo, "rev-parse", "HEAD")
                upstream = git(repo, "rev-parse", "--verify", "--quiet", "@{u}")
                pushed = bool(upstream) and subprocess.run(
                    ["git", "-C", repo, "merge-base", "--is-ancestor", "HEAD", upstream],
                    capture_output=True, timeout=20).returncode == 0
                check = [audit, "--check", tip or ""] + ([upstream] if upstream else [])
                if not pushed and subprocess.run(check, cwd=repo, capture_output=True, timeout=30).returncode != 0:
                    block("HEAD has no passing clean-session audit. First run `scripts/audit.sh <upstream tip>..HEAD` "
                          "in the background, and push when it stamps PASS. A FAIL goes to the owner, and so does a "
                          "PASS that needs the owner's accept: a range that changes guard or owner-owned files, a BASE "
                          "with no auditor brief, or a report whose list for the owner is not `none` alone. "
                          "The pre-push hook audits every pushed tip.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as error:   # P-1: a call the guard cannot judge is refused, never let through
        block(f"the guard could not judge this call ({type(error).__name__}); it refuses it. Retry; if it "
              "persists, tell the owner.")
