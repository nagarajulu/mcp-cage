#!/usr/bin/env python3
"""
Stage 1-3 Zero-Drift Pipeline Gate Runner (`run_pipeline_gate.py`).

Executes:
  G1. `INV-10` Recursive Stdlib-Purity AST Audit (`mcp_cage/**/*.py` via `rglob`)
  G2. `INV-02/05/06` Stateful Multi-Tab & Cross-Plane Ownership Model Checker
  G3. `INV-01/02/03/04/06` Tri-Plane Differential Equivalence Suite
  G4. `INV-03/04/08` Grammar, Canonicalizer, Policy & Anti-ReDoS Fuzzer

Supports running either:
  - Out-of-repo during parallel work: `python3 run_pipeline_gate.py --repo /path/to/mcp-cage`
  - In-repo after adoption:           `python3 tests/fuzz/run_pipeline_gate.py`
"""

from __future__ import annotations

import argparse
import ast
import os
import subprocess
import sys
import time
from pathlib import Path

STDLIB_NAMES = set(sys.stdlib_module_names) | {"mcp_cage", "mcp_cage_core"}


def check_recursive_stdlib_purity(repo_root: Path) -> tuple[bool, str]:
    pkg_dir = repo_root / "mcp_cage"
    if not pkg_dir.is_dir():
        return False, f"Package directory not found: {pkg_dir}"
    violations: list[str] = []
    scanned = 0
    for py_file in sorted(pkg_dir.rglob("*.py")):
        scanned += 1
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        rel = py_file.relative_to(repo_root)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in STDLIB_NAMES:
                        violations.append(f"{rel}:{node.lineno}: non-stdlib import '{alias.name}'")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in STDLIB_NAMES:
                        violations.append(f"{rel}:{node.lineno}: non-stdlib from-import '{node.module}'")
    if violations:
        return False, "\n".join(violations)
    return True, f"Scanned {scanned} package files via rglob: 0 external imports."


def main() -> int:
    parser = argparse.ArgumentParser(description="Run mcp-cage Stage 1-3 Zero-Drift Pipeline Gate.")
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to mcp-cage repository root (defaults to parent of tests/fuzz).",
    )
    args = parser.parse_args()

    fuzz_dir = Path(__file__).resolve().parent
    repo_root = args.repo.resolve() if args.repo else fuzz_dir.parent.parent

    print("=" * 84)
    print(f"  MCP-CAGE 4-STAGE ZERO-DRIFT PIPELINE GATE (target: {repo_root.name})")
    print("=" * 84)

    overall_ok = True
    t_total = time.perf_counter()

    # Gate 1: Recursive stdlib purity
    t0 = time.perf_counter()
    ok_pure, pure_msg = check_recursive_stdlib_purity(repo_root)
    dt0 = time.perf_counter() - t0
    print(f"  [{'PASS' if ok_pure else 'FAIL'}] G1. INV-10 Recursive Stdlib-Purity AST Audit ({dt0:.2f}s) -- {pure_msg}")
    if not ok_pure:
        overall_ok = False

    # Gates 2-4: Fuzz & invariant suites
    env = os.environ.copy()
    env["MCP_CAGE_REPO_ROOT"] = str(repo_root)
    suites = [
        ("G2. INV-02/05/06 Stateful Multi-Tab Ownership Model Checker", fuzz_dir / "test_fuzz_session_ownership.py"),
        ("G3. INV-01/02/03/04/06 Tri-Plane Differential Equivalence", fuzz_dir / "test_fuzz_plane_parity.py"),
        ("G4. INV-03/04/08 Grammar, Canonicalizer, Policy & ReDoS Fuzzer", fuzz_dir / "test_fuzz_parsers_and_redos.py"),
    ]
    for label, script in suites:
        ts = time.perf_counter()
        proc = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True)
        dt = time.perf_counter() - ts
        ok = proc.returncode == 0
        print(f"  [{'PASS' if ok else 'FAIL'}] {label} ({dt:.2f}s)")
        if not ok:
            overall_ok = False
            print("    --- STDERR / FAILURE ---")
            for line in (proc.stderr or proc.stdout).splitlines()[-35:]:
                print(f"    {line}")

    print("-" * 84)
    print(f"  VERDICT: {'GO (ALL PIPELINE GATES PASSED)' if overall_ok else 'NO-GO (INVARIANT VIOLATION DETECTED)'} in {time.perf_counter() - t_total:.2f}s")
    print("=" * 84)
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
