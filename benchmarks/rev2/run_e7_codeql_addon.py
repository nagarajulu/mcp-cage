#!/usr/bin/env python3
"""
Rev2 Experiment Suite E7 Add-On: GitHub CodeQL CLI (`security-extended`) Benchmark
on All 15 Publicly Published MCP GitHub Security Advisories (GHSAs).

Imports `PUBLISHED_CASES`, matched exclusion rules, and `match_findings()` directly
from `run_e7_scanner_benchmark.py` for 100% symmetric ground-truth scoring across
all 4 static scanners: `mcp-cage`, `Semgrep OSS`, `Bandit`, and `GitHub CodeQL`.

Produces strictly public-safe, scrubbed JSON (`results_e7_codeql.json`) with zero
hostnames, user paths, or unpublished repository references.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import run_e7_scanner_benchmark as e7


CODEQL_LANG_MAP = {
    "python": ("python", "codeql/python-queries:codeql-suites/python-security-extended.qls"),
    "typescript": ("javascript-typescript", "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"),
    "javascript": ("javascript-typescript", "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"),
    "go": ("go", "codeql/go-queries:codeql-suites/go-security-extended.qls"),
}


def is_excluded_relpath(rel_path: str, file_size: int | None = None) -> bool:
    """Applies the exact same directory, test-file, minified-file, and max-size exclusions as mcp-cage/Semgrep/Bandit."""
    parts = Path(rel_path).parts
    if any(p in e7.MATCHED_SKIP_DIRS for p in parts[:-1]):
        return True
    name = parts[-1] if parts else rel_path
    for pat in e7.MATCHED_SKIP_FILE_GLOBS:
        if fnmatch.fnmatch(name, pat):
            return True
    if file_size is not None and file_size > e7.MATCHED_MAX_TARGET_BYTES:
        return True
    return False


def stage_matched_source_tree(src_dir: Path, dst_dir: Path) -> int:
    """Copies only files passing matched exclusions into a clean staging tree for CodeQL database creation."""
    copied = 0
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in e7.MATCHED_SKIP_DIRS]
        rel_root = Path(root).relative_to(src_dir)
        for fname in files:
            rel_file = (rel_root / fname).as_posix()
            full_src = Path(root) / fname
            try:
                fsize = full_src.stat().st_size
            except OSError:
                continue
            if is_excluded_relpath(rel_file, file_size=fsize):
                continue
            full_dst = dst_dir / rel_root / fname
            full_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(full_src, full_dst)
            copied += 1
    return copied


def parse_sarif_findings(sarif_path: Path, staged_dir: Path) -> list[dict[str, Any]]:
    """Extracts normalized findings with CWE tags from a CodeQL SARIF 2.1.0 file."""
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    for run in data.get("runs", []):
        rules_by_id: dict[str, dict[str, Any]] = {}
        driver = run.get("tool", {}).get("driver", {})
        for rule in driver.get("rules", []):
            rules_by_id[rule.get("id", "")] = rule
        for ext in run.get("tool", {}).get("extensions", []):
            for rule in ext.get("rules", []):
                rules_by_id[rule.get("id", "")] = rule

        for res in run.get("results", []):
            rule_id = res.get("ruleId", "")
            rule_meta = rules_by_id.get(rule_id, {})
            tags = rule_meta.get("properties", {}).get("tags", [])
            cwes: set[str] = set()
            for tag in tags:
                m = re.search(r"cwe-(\d+)", str(tag), re.IGNORECASE)
                if m:
                    cwes.add(f"CWE-{int(m.group(1))}")
            # Also scan rule_id / message just in case
            cwes.update(e7.extract_cwe_ids(rule_id))

            severity = (
                rule_meta.get("properties", {}).get("problem.severity")
                or res.get("level")
                or "warning"
            )
            sec_sev = rule_meta.get("properties", {}).get("security-severity")

            locs = res.get("locations", [])
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            rel_path = e7.normalize_rel_path(uri, staged_dir)
            if is_excluded_relpath(rel_path):
                continue
            region = phys.get("region", {})
            start_line = int(region.get("startLine") or 0)
            end_line = int(region.get("endLine") or start_line)

            findings.append({
                "rule_id": rule_id,
                "rel_path": rel_path,
                "line": start_line,
                "end_line": end_line,
                "cwes": sorted(cwes),
                "severity": str(severity).upper(),
                "security_severity": float(sec_sev) if sec_sev is not None else None,
                "message": (res.get("message", {}).get("text") or "")[:240],
            })
    return findings


def run_codeql_on_case(
    codeql_bin: Path,
    case: e7.PublishedGHSACase,
    snapshot_dir: Path,
    threads: int,
) -> dict[str, Any]:
    lang_info = CODEQL_LANG_MAP.get(case.language.lower())
    if not lang_info:
        return {
            "applicable": False,
            "reason": f"Unsupported language: {case.language}",
            "total_findings": 0,
            "strict_same_cwe_tp": False,
            "related_sink_cwe_tp": False,
            "coarse_file_cwe_hit": False,
        }

    ql_lang, ql_suite = lang_info
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="e7_codeql_") as tmp:
        tmp_path = Path(tmp)
        staged_dir = tmp_path / "src"
        staged_dir.mkdir()
        db_dir = tmp_path / "db"
        sarif_path = tmp_path / "results.sarif"

        staged_files = stage_matched_source_tree(snapshot_dir, staged_dir)

        create_cmd = [
            str(codeql_bin),
            "database",
            "create",
            str(db_dir),
            f"--language={ql_lang}",
            f"--source-root={staged_dir}",
            f"--threads={threads}",
            "--overwrite",
        ]
        # For Go repos without full build deps, try --build-mode=none first (supported in CodeQL 2.17+)
        # and fall back to autobuild if needed; Python/JS-TS are natively extractor-based (--build-mode=none).
        if ql_lang == "go":
            create_cmd.append("--build-mode=none")

        c_proc = subprocess.run(create_cmd, capture_output=True, text=True, timeout=300)
        build_mode_used = "none" if ql_lang == "go" else "extractor"
        if c_proc.returncode != 0 and ql_lang == "go":
            # Fallback to autobuild for Go if --build-mode=none failed
            shutil.rmtree(db_dir, ignore_errors=True)
            create_cmd_fb = [x for x in create_cmd if not x.startswith("--build-mode=")]
            c_proc = subprocess.run(create_cmd_fb, capture_output=True, text=True, timeout=300)
            build_mode_used = "autobuild"

        if c_proc.returncode != 0:
            elapsed = round(time.perf_counter() - t0, 3)
            return {
                "applicable": True,
                "language": ql_lang,
                "suite": ql_suite,
                "build_mode": build_mode_used,
                "staged_files": staged_files,
                "elapsed_sec": elapsed,
                "db_create_ok": False,
                "analyze_ok": False,
                "error": (c_proc.stderr or c_proc.stdout)[-400:],
                "total_findings": 0,
                "strict_same_cwe_tp": False,
                "related_sink_cwe_tp": False,
                "coarse_file_cwe_hit": False,
            }

        analyze_cmd = [
            str(codeql_bin),
            "database",
            "analyze",
            str(db_dir),
            ql_suite,
            "--format=sarif-latest",
            f"--output={sarif_path}",
            f"--threads={threads}",
            "--ram=8192",
        ]
        a_proc = subprocess.run(analyze_cmd, capture_output=True, text=True, timeout=600)
        elapsed = round(time.perf_counter() - t0, 3)
        if a_proc.returncode != 0 or not sarif_path.exists():
            return {
                "applicable": True,
                "language": ql_lang,
                "suite": ql_suite,
                "build_mode": build_mode_used,
                "staged_files": staged_files,
                "elapsed_sec": elapsed,
                "db_create_ok": True,
                "analyze_ok": False,
                "error": (a_proc.stderr or a_proc.stdout)[-400:],
                "total_findings": 0,
                "strict_same_cwe_tp": False,
                "related_sink_cwe_tp": False,
                "coarse_file_cwe_hit": False,
            }

        findings = parse_sarif_findings(sarif_path, staged_dir)
        scored = e7.match_findings(case, findings)

        high_crit = sum(
            1
            for f in findings
            if (f.get("security_severity") is not None and f["security_severity"] >= 7.0)
            or f.get("severity") in ("ERROR", "HIGH", "CRITICAL")
        )
        return {
            "applicable": True,
            "language": ql_lang,
            "suite": ql_suite,
            "build_mode": build_mode_used,
            "staged_files": staged_files,
            "elapsed_sec": elapsed,
            "db_create_ok": True,
            "analyze_ok": True,
            "total_findings": len(findings),
            "high_or_error_findings": high_crit,
            "strict_same_cwe_tp": scored["strict_same_cwe_tp"],
            "related_sink_cwe_tp": scored["related_sink_cwe_tp"],
            "coarse_file_cwe_hit": scored["coarse_file_cwe_hit"],
            "strict_hits": scored["strict_hit_findings"][:5],
            "related_hits": scored["related_hit_findings"][:5],
            "coarse_hits": [],
            "coarse_hits_count": scored["coarse_hit_count"],
            "coarse_hits_by_rule": scored.get("coarse_hits_by_rule", {}),
            "top_rule_ids": Counter(f["rule_id"] for f in findings).most_common(5),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="E7 Add-On: GitHub CodeQL CLI security-extended benchmark on 15 published MCP GHSAs")
    parser.add_argument("--codeql-bin", type=Path, required=True, help="Path to codeql CLI binary")
    parser.add_argument("--snapshot-root", type=Path, required=True, help="Directory with the 15 clean pre-fix public GHSA snapshots")
    parser.add_argument("--output-json", type=Path, required=True, help="Output JSON path")
    parser.add_argument("--threads", type=int, default=max(1, min(8, os.cpu_count() or 4)), help="CodeQL threads")
    args = parser.parse_args()

    ver_proc = subprocess.run([str(args.codeql_bin), "--version"], capture_output=True, text=True)
    codeql_version = (ver_proc.stdout.strip().splitlines()[0] if ver_proc.stdout.strip() else "unknown")

    started_at = datetime.now(timezone.utc).isoformat()
    t_all = time.perf_counter()

    per_repo: list[dict[str, Any]] = []
    strict_tp = 0
    related_tp = 0
    coarse_hits = 0
    total_findings = 0
    high_error_findings = 0
    analyzed_ok = 0

    for case in e7.PUBLISHED_CASES:
        snap = args.snapshot_root / case.repo.replace("/", "__")
        if not snap.exists():
            raise FileNotFoundError(f"Missing public snapshot for {case.repo}: {snap}")
        print(f"[{case.index:02d}/15] CodeQL ({case.language}) -> {case.repo} ({case.ghsa_id})...", flush=True)
        res = run_codeql_on_case(args.codeql_bin, case, snap, threads=args.threads)
        if res.get("analyze_ok"):
            analyzed_ok += 1
        if res.get("strict_same_cwe_tp"):
            strict_tp += 1
        if res.get("related_sink_cwe_tp"):
            related_tp += 1
        if res.get("coarse_file_cwe_hit"):
            coarse_hits += 1
        total_findings += int(res.get("total_findings", 0))
        high_error_findings += int(res.get("high_or_error_findings", 0))
        print(
            f"   ok={res.get('analyze_ok')} findings={res.get('total_findings')} "
            f"strict_tp={res.get('strict_same_cwe_tp')} related_tp={res.get('related_sink_cwe_tp')} "
            f"coarse={res.get('coarse_file_cwe_hit')} ({res.get('elapsed_sec')}s)",
            flush=True,
        )
        per_repo.append({
            "index": case.index,
            "repo": case.repo,
            "ghsa_id": case.ghsa_id,
            "language": case.language,
            "severity": case.severity,
            "cvss": case.cvss,
            "ghsa_cwes": list(case.ghsa_cwes),
            "codeql": res,
        })

    n_cases = len(e7.PUBLISHED_CASES)
    report = {
        "suite": "E7_CodeQL_SecurityExtended_Addon",
        "timestamp_utc": started_at,
        "codeql_version": codeql_version,
        "query_suites": {
            "python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
            "javascript-typescript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
            "go": "codeql/go-queries:codeql-suites/go-security-extended.qls",
        },
        "matched_exclusions_applied": {
            "skip_dirs": list(e7.MATCHED_SKIP_DIRS),
            "skip_file_globs": list(e7.MATCHED_SKIP_FILE_GLOBS),
            "max_target_bytes": e7.MATCHED_MAX_TARGET_BYTES,
        },
        "summary": {
            "applicable_repos": n_cases,
            "analyzed_ok_repos": analyzed_ok,
            "strict_same_cwe_tp_count": strict_tp,
            "strict_same_cwe_recall_pct": round(100.0 * strict_tp / n_cases, 2),
            "strict_same_cwe_95_ci_pct": list(e7.clopper_pearson_95_ci(strict_tp, n_cases)),
            "related_sink_cwe_tp_count": related_tp,
            "related_sink_cwe_recall_pct": round(100.0 * related_tp / n_cases, 2),
            "related_sink_cwe_95_ci_pct": list(e7.clopper_pearson_95_ci(related_tp, n_cases)),
            "coarse_file_cwe_hit_count": coarse_hits,
            "total_alerts": total_findings,
            "high_or_error_alerts": high_error_findings,
            "median_alerts_per_repo": sorted(r["codeql"].get("total_findings", 0) for r in per_repo)[n_cases // 2],
            "total_elapsed_sec": round(time.perf_counter() - t_all, 2),
        },
        "per_repo": per_repo,
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved CodeQL E7 results to {args.output_json} ({report['summary']['total_elapsed_sec']}s)")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
