#!/usr/bin/env python3
"""
scripts/local_review.py - Zero-Sign-in Direct Local Code Reviewer

Runs comprehensive static analysis, security auditing, type checking, and test
verification locally without external accounts, cloud subscriptions, or sign-in.

Tools included:
- Ruff: Linter, syntax, and logic check (replaces Flake8/Black/isort)
- Mypy: Strict static typing & contract verification
- Bandit: AST security scanner for Python (CWE/OWASP Top 10 vulnerabilities)
- Pytest: Regression test suite verification
"""

import subprocess
import sys
import time
from pathlib import Path


def run_step(name: str, cmd: list[str]) -> tuple[bool, str]:
    print(f"[*] Running {name}...")
    start = time.time()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
        )
        elapsed = time.time() - start
        success = proc.returncode == 0
        status = "PASSED" if success else "FAILED"
        print(f"[{status}] {name} in {elapsed:.2f}s")
        return success, proc.stdout
    except Exception as exc:
        print(f"[ERROR] {name}: {exc}")
        return False, str(exc)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    print("=" * 60)
    print(" PROJECT ARGON: DIRECT LOCAL CODE REVIEW (NO SIGN-IN)")
    print("=" * 60)

    steps = [
        ("Ruff Linter & Bug Check", ["ruff", "check", "backend", "tests"]),
        ("Mypy Static Type Verification", ["mypy", "backend"]),
        ("Bandit AST Security Scanner", [sys.executable, "-m", "bandit", "-r", "backend/", "sandbox/", "-ll"]),
        ("Pytest Test Verification", [sys.executable, "-m", "pytest", "-q"]),
    ]

    results = []
    has_failure = False

    for name, cmd in steps:
        ok, out = run_step(name, cmd)
        results.append((name, ok, out))
        if not ok:
            has_failure = True

    print("\n" + "=" * 60)
    print(" REVIEW SUMMARY")
    print("=" * 60)

    for name, ok, out in results:
        badge = " [PASS] " if ok else " [FAIL] "
        print(f"{badge} {name}")
        if not ok:
            print("-" * 40)
            lines = out.strip().splitlines()
            # print up to 15 lines of failure output
            print("\n".join(lines[:15]))
            if len(lines) > 15:
                print(f"... ({len(lines) - 15} more lines)")
            print("-" * 40)

    print("=" * 60)
    if has_failure:
        print("Review completed with issues. See details above.")
        return 1

    print("All static checks, security scans, and tests passed cleanly!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
