"""Block secrets and customer data from leaving this machine.

Scans every git-tracked and staged file for:
  * secret patterns (tokens, private keys, credential assignments),
  * terms from a LOCAL deny-list (``.scan-denylist.txt``, git-ignored): customer names, domains, IPs, emails...

Run by the pre-push hook (``.githooks/pre-push``) and in CI. Exit code 1 on any finding.
Never prints a matched secret value, only file, line and rule.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DENYLIST = ROOT / ".scan-denylist.txt"
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".zip", ".gz", ".pdf"}
SELF = {"scripts/scan_repo.py", "tests/test_scan_repo.py"}

PATTERNS = {
    "github token": r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}",
    "aws access key": r"AKIA[0-9A-Z]{16}",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "slack/openai/anthropic key": r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{20,}|\bsk-[A-Za-z0-9]{32,}",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "fernet/encrypted secret": r"mbenc:v1:[A-Za-z0-9_=-]{40,}|gAAAAA[A-Za-z0-9_=-]{60,}",
    "credential assignment": (r"(?i)\b(password|passwd|secret|api[_-]?key|token|intake[_-]?key)\b"
                              r"\s*[:=]\s*['\"][^'\"\s]{16,}['\"]"),
}
# Placeholder values that are fine in docs/examples
ALLOW = re.compile(r"(?i)change-me|your[_-]?api[_-]?key|REPLACE_BY|example|placeholder|<[^>]+>|\$\{|\*\*\*")


def files(list_file: str | None = None) -> list[str]:
    """Tracked + untracked-but-not-ignored files. A pre-computed list can be passed when git is unavailable."""
    if list_file:
        out = Path(list_file).read_text(encoding="utf-8")
    else:
        # fixed argument list, no user input reaches the command
        out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],  # noqa: S603,S607
                             cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if f and Path(f).suffix.lower() not in SKIP_SUFFIXES]


def denylist() -> list[str]:
    if not DENYLIST.exists():
        return []
    terms = []
    for line in DENYLIST.read_text(encoding="utf-8").splitlines():
        t = line.strip()
        if t and not t.startswith("#") and len(t) >= 4:
            terms.append(t.lower())
    return terms


def main(argv: list[str]) -> int:
    list_file = argv[argv.index("--files") + 1] if "--files" in argv else None
    terms = denylist()
    findings = 0
    paths = files(list_file)
    for rel in paths:
        if rel in SELF:   # the scanner and its tests contain deliberate fake findings
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        low = text.lower()
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in PATTERNS.items():
                m = re.search(rx, line)
                if m and not ALLOW.search(m.group(0)):
                    findings += 1
                    print(f"SECRET  {rel}:{i}  [{name}]")
        for term in terms:
            start = 0
            while (idx := low.find(term, start)) >= 0:
                before = low[idx - 1] if idx else " "
                after = low[idx + len(term)] if idx + len(term) < len(low) else " "
                if not (before.isalnum() or after.isalnum()):
                    findings += 1
                    print(f"DENY    {rel}:{low.count(chr(10), 0, idx) + 1}  [deny-list term #{terms.index(term) + 1}]")
                start = idx + len(term)
    note = f"{len(terms)} deny-list terms" if terms else "NO deny-list (.scan-denylist.txt missing)"
    print(f"scanned {len(paths)} files, {len(PATTERNS)} secret patterns, {note}: {findings} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
