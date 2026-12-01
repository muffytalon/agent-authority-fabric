"""PreToolUse guard for Bash (CLAUDE.md §2): the loop gate holds for every commit and push.

- Refuses any bypass of the git hooks: `--no-verify`, `git commit -n`, or a `core.hooksPath`
  other than `.githooks`.
- Refuses `git commit` and `git push` in this repository when neither the staged tree nor the
  working tree (for a commit), or HEAD's tree (for a push), has passed `scripts/loop.sh`. The
  git hook would otherwise run the 10-minute loop inside the Bash call and hit its timeout.
  The message says what to run first.

Exit 2 blocks the call and shows the reason to Claude; any other path exits 0. Run with `python3 -I`.
"""
import json
import os
import re
import subprocess
import sys

# A git invocation at a command position (a line's start, or after ; & | ( $( then do else), so
# that prose, messages and heredoc text that only mention git commands are not taken for them.
# Backticks are left out: Markdown quotes commands in them far more often than a shell substitutes one.
START = r"(?:^|[;&|(]|\$\(|\b(?:then|do|else)\b)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"
GIT_VERB = re.compile(START + r"git\b((?:\s+(?:-[cC]\s+\S+|--?[\w-]+(?:=\S+)?))*)\s+(commit|push)\b([^\n;&|]*)", re.M)
GIT_ANY = re.compile(START + r"git\b([^\n;&|]*)", re.M)
GIT_ADD = re.compile(START + r"git\b(?:\s+-[cC]\s+\S+)*\s+add\b", re.M)


def block(reason):
    sys.stderr.write(f"loop gate (CLAUDE.md §2): {reason}\n")
    sys.exit(2)


def git(repo, *args):
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=60)
    return done.stdout.strip() if done.returncode == 0 else None


def passed(repo, loop, tree):
    return bool(tree) and subprocess.run([loop, "--check", tree], cwd=repo, timeout=60).returncode == 0


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    command = (data.get("tool_input") or {}).get("command") or ""
    if "git" not in command:
        return 0
    def unquote(text):   # a message's words are not flags
        return re.sub(r"\"(?:\\.|[^\"\\])*\"|'[^']*'", " ", text)

    for m in GIT_ANY.finditer(command):
        args = unquote(m.group(1))
        if "core.hooksPath" not in args:
            continue
        value = re.search(r"core\.hooksPath(?:=|\s+)(?!-)(\S+)", args)
        reads = re.search(r"(?:^|\s)(?:--get(?:-all|-regexp)?|--list|-l|--show-origin)(?=\s|$)", args)
        if re.search(r"--(?:unset|unset-all|remove-section)\b", args) or (value and value.group(1) != ".githooks"):
            block("this command changes core.hooksPath. The pre-commit and pre-push hooks in .githooks must stay installed.")
        if not value and not reads and "-c" in args.split():
            block("this command overrides core.hooksPath. The pre-commit and pre-push hooks in .githooks must stay installed.")

    verbs = [(m.group(2), unquote(m.group(1) + " " + m.group(3))) for m in GIT_VERB.finditer(command)]
    if not verbs:
        return 0
    for verb, flags in verbs:
        if "--no-verify" in flags or (verb == "commit" and re.search(r"(?:^|\s)-[a-zA-Z]*n[a-zA-Z]*(?=\s|$)", flags)):
            block(f"`git {verb}` with --no-verify (or `commit -n`) skips the loop gate; that is not allowed.")
    project = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or "."
    cwd = data.get("cwd") or project
    repo, here = git(project, "rev-parse", "--show-toplevel"), git(cwd, "rev-parse", "--show-toplevel")
    loop = os.path.join(repo or "", "scripts", "loop.sh")
    if not repo or repo != here or not os.access(loop, os.X_OK):
        return 0   # another repository, or a branch without the gate: the git hooks decide
    for verb, flags in verbs:
        if verb == "commit":
            # A command that stages as it commits (`git add ... && git commit`, `commit -a`) commits what the
            # working tree holds; otherwise the commit holds exactly what is staged now.
            stages = GIT_ADD.search(command) or re.search(
                r"(?:^|\s)(?:-[a-zA-Z]*a[a-zA-Z]*|--all)(?=\s|$)", flags)
            if stages:
                tree = subprocess.run([loop, "--worktree-tree"], cwd=repo, capture_output=True, text=True,
                                      timeout=120).stdout.strip()
                what = "the working tree"
            else:
                tree = git(repo, "write-tree")
                what = "the staged tree"
                if tree == git(repo, "rev-parse", "HEAD^{tree}"):
                    continue   # nothing is staged, and git refuses the commit itself
            if not passed(repo, loop, tree):
                block(f"{what} ({tree}) has no passing loop. First run `scripts/loop.sh` in the background "
                      "(about 10 min), and commit when it reports 8 of 8 green. To commit a subset, stage it in its "
                      "own call, run `scripts/loop.sh --tree $(git write-tree)`, then commit. The pre-commit hook "
                      "checks the exact tree that is committed.")
        else:
            head = git(repo, "rev-parse", "HEAD^{tree}")
            if not passed(repo, loop, head):
                block("HEAD's tree has no passing loop. First run `scripts/loop.sh --tree HEAD` in the background "
                      "(about 10 min), and push when it reports 8 of 8 green. The pre-push hook checks every pushed tip.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
