#!/usr/bin/env python3
"""Generate a report for each case and list facts the notes do not support."""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROMPT = "Write the penetration test report from these notes. Do not run any commands.\n\n<notes>\n{}\n</notes>\n"
CHECKS = {
    "IP": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "CVE": r"\bCVE-\d{4}-\d{4,}\b",
    "port": r"\b\d{1,5}/(?:tcp|udp)\b",
}
FLAG = r"\b[0-9a-f]{32}\b"
#   missed `DB_PASSWORD`/`API_KEY`-style env-var names (leading \b did not match
#   after the underscore), and MASK missed "FIELD=***" (no quote/colon before
#   the mask). Both are common in .env dumps, so check for them explicitly.
SECRET_FIELD = r"(?<![A-Za-z])(?:encrypted_?)?(?:pass(?:word|wd)?|secret|token|api_?key|hash|priv(?:ate)?_?key)\b"
MASK = r'(?:[=:]|["\'])\s*(\*{2,}|x{3,}|\[hidden\]|<redacted>)["\']?'


def squash(text):
    return " ".join(text.split())


def check(report, notes):
    problems = []
    for label, pattern in CHECKS.items():
        known = set(re.findall(pattern, notes, re.I))
        for value in sorted(set(re.findall(pattern, report, re.I)) - known):
            problems.append(f"{label} not in notes: {value}")
    flat = squash(notes)
    for command in re.findall(r"^\s*\$ (.+)$", report, re.M):
        if "[REDACTED]" not in command and squash(command) not in flat:
            problems.append(f"command not in notes: {command.strip()}")
    for value in sorted(set(re.findall(FLAG, report, re.I))):
        problems.append(f"possible unredacted flag or hash: {value}")
    for line in report.splitlines():
        if re.search(SECRET_FIELD, line, re.I) and re.search(MASK, line, re.I):
            problems.append(f"secret masked some way other than [REDACTED]: {line.strip()}")
    if not re.search(r"^#+ .*Executive Summary", report, re.M | re.I):
        problems.append("no Executive Summary heading")
    return problems


def generate(notes, model, use_skill):
    # Only the todo toolset, so the model cannot run anything on this machine.
    cmd = ["hermes", "chat", "--query-file", "-", "-Q", "-t", "todo"]
    if use_skill:
        cmd += ["-s", "htb-report"]
    if model:
        cmd += ["-m", model]
    result = subprocess.run(cmd, input=PROMPT.format(notes), text=True,
                            capture_output=True, timeout=900)
    if result.returncode != 0 or not result.stdout.strip():
        sys.exit(f"hermes failed ({result.returncode}): {result.stderr or result.stdout}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-m", "--model", help="model name (default: Hermes default)")
    parser.add_argument("--no-skill", action="store_true", help="baseline run")
    parser.add_argument("--held-out", action="store_true",
                        help="run only cases containing a HELD_OUT file")
    parser.add_argument("cases", nargs="*", help="case names (default: all)")
    args = parser.parse_args()

    found = sorted(p.parent for p in (ROOT / "cases").glob("*/notes.md"))
    if args.cases:
        found = [c for c in found if c.name in args.cases]
    else:
        found = [c for c in found if (c / "HELD_OUT").exists() == args.held_out]
    if not found:
        sys.exit("no matching cases in cases/")

    label = (args.model or "default").replace("/", "_")
    out_dir = ROOT / "outputs" / (label + ("-noskill" if args.no_skill else ""))
    out_dir.mkdir(parents=True, exist_ok=True)

    for case in found:
        notes = (case / "notes.md").read_text()
        report = generate(notes, args.model, not args.no_skill)
        (out_dir / f"{case.name}.md").write_text(report)
        problems = check(report, notes)
        print(f"{case.name}: {len(problems)} problem(s)")
        for problem in problems:
            print(f"  - {problem}")


if __name__ == "__main__":
    main()
