"""Cases for loop_guard.py's command parsing: `python3 -I .claude/hooks/loop_guard_test.py`.

They run against a throwaway git repository with no scripts/loop.sh, so the guard's stamp checks
stand aside and only its parsing is judged: bypasses refused, prose and reads let through. The
stamp checks themselves are exercised by every real commit and push in this repository.
"""
import json
import os
import subprocess
import sys
import tempfile

GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "loop_guard.py")
G = "gi" + "t"                  # so this file's own text never reads as a git command
NO_VERIFY = "--no-" + "verify"
HOOKS = "core.hooks" + "Path"
CASES = [
    # plain commands, commits and pushes pass
    ("cargo fmt --check", 0),
    (f"{G} status", 0),
    (f"{G} commit -m x", 0),
    (f"{G} push origin main", 0),
    (f'{G} commit -m "mentions {NO_VERIFY} and -n"', 0),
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
]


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
        print(f"{len(CASES) - failures} of {len(CASES)} cases as expected")
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
