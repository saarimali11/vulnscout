# This file is the command-line interface: it reads what the user typed
# and decides what to run and how to print the results.

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .scanner import scan_path
from .simulate import run_simulations


def build_parser() -> argparse.ArgumentParser:
    """Set up which commands and flags the program understands."""
    parser = argparse.ArgumentParser(
        prog="vulnscout",
        description="Static security scanner for Python, mapped to the OWASP Top 10.",
    )
    # Gives us "vulnscout --version" for free
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    # Subcommands let us add more later (like "vulnscout rules").
    # required=True means the user has to pick one.
    sub = parser.add_subparsers(dest="command", required=True)

    # The "scan" subcommand: vulnscout scan <path>
    scan = sub.add_parser("scan", help="scan a file or directory")
    # type=Path converts the typed string into a Path object automatically
    scan.add_argument("path", type=Path)
    # choices= rejects anything except these two values
    scan.add_argument("--format", choices=["text", "json"], default="text")

    # The "simulate" subcommand: vulnscout simulate
    # Runs real attack payloads against vulnerable vs hardened code (see simulate.py)
    sim = sub.add_parser("simulate", help="run simulated attacks against vulnerable vs hardened code")
    sim.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def run_simulate(output_format: str) -> int:
    """Run every simulated attack and print the results.

    Exit code: 0 = every hardened version held up, 1 = at least one got compromised.
    """
    results = run_simulations()

    if output_format == "json":
        # Same trick as the scan output: dataclass -> dict -> JSON
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            print(f"[{r.rule_id}] {r.attack}")
            print(f"  payload:    {r.payload}")
            if r.skipped:
                print(f"  SKIPPED     {r.evidence}\n")
                continue
            # Small helper so both lines read the same way
            label = lambda hit: "COMPROMISED" if hit else "BLOCKED"
            print(f"  vulnerable: {label(r.vulnerable_compromised)}")
            print(f"  hardened:   {label(r.hardened_compromised)}")
            print(f"  evidence:   {r.evidence}\n")

        # Only count attacks that actually ran on this machine
        ran = [r for r in results if not r.skipped]
        got_in = sum(r.vulnerable_compromised for r in ran)
        held = sum(not r.hardened_compromised for r in ran)
        print(f"{got_in}/{len(ran)} attacks compromised the vulnerable code.")
        print(f"{held}/{len(ran)} attacks were blocked by the hardened code.")

    # The thing we actually care about: did any FIX fail?
    return 1 if any(r.hardened_compromised for r in results) else 0


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns an exit code: 0 = clean, 1 = findings, 2 = bad input."""
    # argv=None means "use what was typed in the terminal".
    # Tests pass a list instead so they can call main() directly.
    args = build_parser().parse_args(argv)

    # "simulate" doesn't take a path, so handle it before the path check
    if args.command == "simulate":
        return run_simulate(args.format)

    # Validate input before doing any work
    if not args.path.exists():
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2

    findings = scan_path(args.path)

    if args.format == "json":
        # asdict turns each Finding into a plain dictionary so json can handle it.
        # Severity is a str subclass,  so it serializes fine too.
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        # Print in the common "file:line:col" format that editors can click on
        for f in findings:
            print(f"{f.file}:{f.line}:{f.col} [{f.severity.value.upper()}] "
                  f"{f.rule_id} ({f.owasp}) {f.message}")
        print(f"\n{len(findings)} issue(s) found.")

    # Non-zero exit code when issues exist. This is how CI knows to fail the build.
    return 1 if findings else 0