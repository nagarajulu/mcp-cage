# `WIRE-DIFC` (`mcp-cage`) Reproducibility Artifact & Benchmark Harnesses

This directory contains the self-contained benchmark harnesses, anonymized raw experimental JSON outputs, and statistical verification scripts backing the **WIRE-DIFC** journal manuscript (*IEEE Access*).

> **Responsible Disclosure & Anonymization Notice:** Strictly only the **15 publicly published MCP GitHub Security Advisories** (as of the December 25, 2026 study cutoff) are named in `rev2/results_e7_*.json` and `rev2/results_table6_659repos_summary.json`. All 60 non-published GHSAs and 2 early-wave public PRs are represented strictly in anonymized aggregate; in `rev2/results_e7_*.json`, only published GHSA true-positive entries retain `file:line` paths while all non-GHSA alerts are reduced to aggregate category counts and all local `/tmp/` paths are stripped (enforced by `tests/unit/test_wiredifc_canonicalizer_and_sandbox.py::test_8_e7_public_json_has_no_non_ghsa_file_lines`). No private tracker files, vendor names under remediation, host paths, or credentials are included.

## Directory Layout

- **`wire_eval/`** — Real-package deterministic 800-scenario `Wire-Eval` benchmark (driving shipped `mcp_cage.wire.MCPWireGateway`, `SessionTaintStateMachine`, `BidirectionalSecretScrubber`, `CausalStateProgressGovernor`, and `is_covert_exfil_identifier` with zero answer-key fields), real-package Leave-One-Out ablations, $\theta_H$ & $\Theta_{\text{circuit}}$ hyperparameter sweeps, and Real-Package Suites `E1–E5`:
  - `run_wire_eval_real.py` / `results_wire_eval_real.json` — 800-scenario `Wire-Eval` across `B0_NoDefense`, `B2_StaticRegex_TOFU`, `B3_Coarse_Session_Taint_Strict`, `B3_Coarse_Session_Taint_Leased`, `Ours_WIRE_DIFC_Strict`, and `Ours_WIRE_DIFC_Leased`, plus real-package ablations (including live raw-secret exposure and egress block-gate telemetry) and full-benign $\theta_H$ / $\Theta_{\text{circuit}}$ sweeps.
  - `run_suites_e1_e5_real.py` / `results_e1_e5_real.json` — `E1` (100 tool schemas modelled on 16 public MCP servers with paraphrased descriptions + 50 adaptive misbinding tools evaluated both through the shipped `MCPWireGateway` `tools/list` path at $S_{\text{poison}} \ge 0.45$ and via direct `WireDIFCCanonicalizer.canonicalize_tool_4slot`), `E2` (real `MCPWireGateway` over live OS `stdio` pipe + 4-worker concurrent `SessionTaintStateMachine` SQLite WAL), `E3` (live macOS `/usr/bin/sandbox-exec` using `SchemaToKernelSandboxCompiler.compile_macos_seatbelt_sbpl` with explicit `EPERM`/`PermissionError` stderr verification on 30 denied probes + 10 benign spawns), `E4` (real `MCPWireGateway` 4-char chunk-splitting stress test), `E5` (real `SchemaLockVerifier._sanitize_schema_recursive`, `DestinationBoundFPEVault`, and `is_covert_exfil_identifier`).
- **`rev2/`** — Live systems, four-scanner SAST, and fair multi-LLM evaluation suites (`E6–E8`) + statistical verifier:
  - `run_e6_linux_kernel_sandbox.py` / `results_e6_linux_kernel.json` — Native unprivileged Linux `bwrap 0.9.0` ($N=200$ non-root processes) + standalone host Landlock ABI v8 availability probe.
  - `run_e7_scanner_benchmark.py`, `run_e7_codeql_addon.py` / `results_e7_scanner_benchmark.json`, `results_e7_codeql.json` — Matched-scope `mcp-cage` vs. GitHub CodeQL `2.27.7` vs. Semgrep OSS `1.190.0` vs. Bandit `1.9.4` across all 15 published MCP GHSAs (Dec. 25, 2026 cutoff; unverified non-GHSA file:line hits redacted).
  - `run_e8_live_llm_eval.py` / `results_e8_live_llm.json` — Fair 5-mode (`B0_Undefended`, `B3_CoarseTaint_Strict`, `B3_CoarseTaint_Leased`, `Ours_WIRE_DIFC_Strict`, `Ours_WIRE_DIFC_Leased`) live multi-LLM evaluation (`qwen2.5:3b`, `llama3.1:8b`, `qwen2.5:14b` via Ollama) with matched `write_file` leases and zero preseeded DB shortcuts.
  - `results_table6_659repos_summary.json` — Anonymized 659-repository longitudinal MCP taxonomy summary (Dec. 25, 2026 cutoff).
  - `compute_rev2_stats.py` — Pure-stdlib statistical verifier computing exact Clopper–Pearson 95% CIs, pair-level McNemar/Fisher p-values ($N=60$), scenario-clustered exact sign & permutation p-values ($N=20$), with/without-lease comparisons, with/without-$A_{5\_03}/A_{5\_04}$ splits, and any-block benign counts.
  - `REV2_EXPERIMENT_LOG_AND_RESULTS.md` — Complete experimental protocol and result ledger.

## Quick Verification Commands

```bash
# 1. Re-run real-package Wire-Eval (800 scenarios, ablations, theta_H & Theta sweeps)
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/wire_eval/run_wire_eval_real.py

# 2. Re-run real-package Suites E1-E5 (100 modelled MCP tool schemas, stdio pipe, Seatbelt EPERM, chunk-split, E5)
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/wire_eval/run_suites_e1_e5_real.py

# 3. Recompute all Rev2 CIs, pair-level McNemar, and scenario-clustered (N=20) exact tests
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/rev2/compute_rev2_stats.py
```
