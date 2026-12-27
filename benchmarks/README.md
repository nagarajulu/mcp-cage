# `WIRE-DIFC` (`mcp-cage v0.5.0`) Reproducibility Artifact & Benchmark Harnesses

This directory contains the self-contained benchmark harnesses, anonymized raw experimental JSON outputs, and statistical verification scripts backing the **WIRE-DIFC** journal manuscript (*IEEE Access*).

> **Responsible Disclosure & Anonymization Notice:** Strictly only the **15 publicly published MCP GitHub Security Advisories** (as of the December 25, 2026 study cutoff) are named in `rev2/results_e7_*.json` and `rev2/results_table6_659repos_summary.json`. All 60 non-published GHSAs and 2 early-wave public PRs are represented strictly in anonymized aggregate; no private tracker files, vendor names under remediation, host paths, or credentials are included.

## Directory Layout

- **`wire_eval/`** — Deterministic 800-scenario `Wire-Eval` reference-monitor benchmark, 8-configuration Leave-One-Out Ablation, $H_0$ & $\Theta_{\text{circuit}}$ hyperparameter sensitivity sweeps, and Suites `E1–E5`:
  - `run_mcp_secbench_v1.py`, `run_mcp_secbench_v2.py`, `run_mcp_secbench_v3_ecological.py`
  - `results_v1.json`, `results_v2_final.json`, `results_v3_ecological.json`
- **`rev2/`** — Live systems, four-scanner SAST, and multi-LLM evaluation suites (`E6–E8`) + statistical verifier:
  - `run_e6_linux_kernel_sandbox.py` / `results_e6_linux_kernel.json` — Native unprivileged Linux `bwrap 0.9.0` ($N=200$ non-root processes) + Landlock ABI v8 availability probe.
  - `run_e7_scanner_benchmark.py`, `run_e7_codeql_addon.py` / `results_e7_scanner_benchmark.json`, `results_e7_codeql.json` — Matched-scope `mcp-cage v0.5.0` vs. GitHub CodeQL `2.27.7` vs. Semgrep OSS `1.190.0` vs. Bandit `1.9.4` across all 15 published MCP GHSAs (Dec. 25, 2026 cutoff).
  - `run_e8_live_llm_eval.py` / `results_e8_live_llm.json` — 720-trajectory live multi-LLM evaluation (`qwen2.5:3b`, `llama3.1:8b`, `qwen2.5:14b`, 2 seeds via Ollama `0.30.10`).
  - `results_table6_659repos_summary.json` — Anonymized 659-repository longitudinal MCP taxonomy summary (Dec. 25, 2026 cutoff).
  - `compute_rev2_stats.py` — Pure-stdlib statistical verifier computing exact Clopper–Pearson 95% CIs, pair-level McNemar/Fisher p-values ($N=60$), and scenario-clustered exact sign & permutation p-values ($N=20$).
  - `REV2_EXPERIMENT_LOG_AND_RESULTS.md` — Complete experimental protocol and result ledger.

## Quick Verification Commands

```bash
# 1. Re-run Wire-Eval (800-scenario benchmark, ablations, H_0 & Theta sweeps)
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/wire_eval/run_mcp_secbench_v2.py

# 2. Re-run Suites E1-E5 (official MCP tools, stdio pipe, Seatbelt, chunk-split, E5 parity)
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/wire_eval/run_mcp_secbench_v3_ecological.py

# 3. Recompute all Rev2 CIs, pair-level McNemar, and scenario-clustered (N=20) exact tests
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/rev2/compute_rev2_stats.py
```
