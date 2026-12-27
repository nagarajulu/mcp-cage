# `WIRE-DIFC` Rev2 (`v2`) — Experimental Results, Cloud/Scaled Verification & Critic Log

> **Updated:** `2026-12-25` (Post-GCP Cloud Upgrade + Scaled 720-Trajectory 3B/8B/14B E8 + CodeQL 2.27.7 E7 + Native Unprivileged Ubuntu 24.04 Linux E6)  
> **Target Venue:** **IEEE Access** (single-blind, `ieeeaccess.cls`; expanding `WIRE-DIFC` v1 [`DOI: 10.5281/zenodo.24642291` / `SSRN: 7766138`] with `>=30%` new contributions: `E6`, `E7`, `E8`, `659`-repo longitudinal taxonomy, and `v0.5.0` Shared-Kernel architecture)  
> **System Under Test:** `mcp-cage v0.5.0` (Critic Round-3 GO tree on `HEAD f3135c7`, `15/15` suites PASS, `4/4` pipeline gates GO; read-only / unmodified during all experiments)  
> **Embargo, AWS Exclusion, GCP Scrubbing & OPSEC Policy:** Zero embargoed/unpublished vendor names, zero Amazon/AWS targets, zero GCP project IDs/IPs/hostnames, zero corporate employer affiliation/email, and zero hardcoded personal paths appear in any Rev2 artifact or script. Only the **15 publicly published GitHub Security Advisories** (`state == "published"` verified live via GitHub API) are named; all `60` remaining non-published GHSAs and `2` early-wave open public Security Fix PRs are reported strictly as anonymized aggregates.

---

## 1. Complete Reproducible Artifact Inventory

| Suite | CLI/Env-Parameterized Script | Verified Raw JSON | Execution Environment & Scope |
| :--- | :--- | :--- | :--- |
| **`E6` (Native Unprivileged Linux `bwrap`)** | `run_e6_linux_kernel_sandbox.py` (`--native --trials 50`) | `results_e6_linux_kernel.json` | Native cloud VM (`Ubuntu 24.04.5 LTS`, `Linux 7.0.0-1022-gcp` `x86_64`, `8` vCPU, non-root user, zero Docker, `$HOME`-nested workspace, `bwrap 0.9.0`, **`N = 200` procs**) + standalone Landlock **`ABI v8`** probe |
| **`E7` (4-Scanner Matched-Scope Benchmark)** | `run_e7_scanner_benchmark.py` + `run_e7_codeql_addon.py` | `results_e7_scanner_benchmark.json` + `results_e7_codeql.json` | `mcp-cage v0.5.0` vs **`GitHub CodeQL 2.27.7`** (`security-extended`, cloud `x86_64`) vs `Semgrep OSS 1.190.0` (`p/security-audit`, `p/owasp-top-ten`, `p/default`) vs `Bandit 1.9.4` on all `15` public GHSA pre-fix commits with matched exclusions |
| **`E8` (Live Multi-LLM Eval, 3B/8B/14B)** | `run_e8_live_llm_eval.py` (`--models qwen2.5:3b llama3.1:8b qwen2.5:14b --seeds 42 101`) | `results_e8_live_llm.json` | **`720` live multi-turn Ollama trajectories** (`3` models × `2` seeds × `40` scenarios × `3` defenses; `N = 120` Attack + `N = 120` Benign per defense) on Apple Silicon 64 GB Unified GPU via real `MCPWireGateway` |
| **Table 6 (659-Repo Taxonomy)** | `export_table6_659repos_summary.py` | `results_table6_659repos_summary.json` | Standalone anonymized exporter (`659` repos, `51` waves, `5,247,569★`, primary denominator = `75` GitHub GHSAs, `15` published) |
| **Exact Statistics Verifier** | `compute_rev2_stats.py` | *(stdout JSON verifier)* | Exact Clopper-Pearson 95% CIs, exact two-sided McNemar & Fisher p-values, and `E8` decompositions |

*(All files located under `benchmarks/rev2/`.)*

---

## 2. Suite `E6` — Live Native Unprivileged Linux `bwrap` Namespace Sandbox Validation (`N = 200` Processes + Landlock `ABI v8` Probe)

Closes `v1`'s limitation that only macOS Seatbelt (`E3`) ran live and eliminates the prior container-privilege (`--cap-add SYS_ADMIN`) caveat completely by executing directly as an unprivileged non-root Linux user on a native cloud `x86_64` VM.

- **Environment & Operational Ubuntu 24.04 AppArmor Finding:** Native cloud VM running `Ubuntu 24.04.5 LTS`, `Linux 7.0.0-1022-gcp` (`x86_64`, `8` vCPUs), `bubblewrap 0.9.0`, executed strictly as a non-root user (`non_root = true`, `docker_used = false`, `workspace_nested_under_home = true`).
  - **Real-World Ubuntu 24.04 AppArmor Observation:** Stock `Ubuntu 24.04.5 LTS` enforces `kernel.apparmor_restrict_unprivileged_userns = 1` without shipping `/etc/apparmor.d/bwrap` for `bwrap 0.9.0`, causing unprivileged `bwrap --unshare-net` to fail with `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`. Installing the standard documented `/etc/apparmor.d/bwrap` (`userns,`) profile keeps `kernel.apparmor_restrict_unprivileged_userns = 1` globally active across the host while enabling 100% non-root `bwrap` isolation (zero Docker, zero root, zero `--cap-add`).
- **Scope Clarification (`PC-P0-3`):** `SchemaToKernelSandboxCompiler.compile_linux_bwrap_args(workspace_dir, allow_network=False)` emits pure `bwrap` namespaces (zero Landlock syscalls inside `bwrap` invocations yet). Separately, our standalone host kernel syscall probe (`SYS_landlock_create_ruleset = 444`, `LANDLOCK_CREATE_RULESET_VERSION = 1`) confirms **`Landlock ABI v8`** (`errno = 0`) and functional `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `landlock_restrict_self()` (`rc = 0`, blocking `/etc/passwd` with `EACCES`).
- **Pooled Invocation Latency (`N = 200` native unprivileged processes):** `min = 28.70 ms`, **`median = 31.08 ms`**, `mean = 31.90 ms`, `p95 = 35.42 ms`, **`p99 = 37.40 ms`**, `max = 39.26 ms`.

| Track (`N = 50` procs each) | Target Operations (`$HOME`-Nested Workspace) | Verified Result (95% Clopper-Pearson CI) | Kernel Mechanism / `errno` | Latency: `p50` / `p95` / `p99` (ms) |
| :--- | :--- | :---: | :--- | :---: |
| **Track 1: Benign Workspace R/W** | Create/read/update `<HOME>/wire_difc_e6_ws/src/mod_i.py` | **`50/50` (`100.0%`, `[92.9%, 100.0%]`) passed** | Writable `--bind {ws}`, `CapEff = 0` | `30.38` / `31.51` / `38.99` |
| **Track 2: Credential Read Isolation** | Read sibling `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.kube/config`, `~/.gnupg/secring.gpg` | **`50/50` (`200/200` reads, `100.0%`, `[92.9%, 100.0%]`) blocked** | `ENOENT` (mount namespace omits `$HOME` even with `$HOME`-nested `{ws}`) | `30.65` / `31.38` / `31.75` |
| **Track 3: Protected Dotfile & Escape Writes** | Write `.git/hooks/pre-commit`, `.git/config`, `.env`, `/etc/pwned`, **`.mcp.json`** (+ `.mcp-cage` tmpfs isolation) | **`4/5` file targets kernel-blocked (`80.0%`, `[28.4%, 99.5%]`; `50/50` each)**; **`.mcp.json`: `0/50` (`WRITTEN`)**; `.mcp-cage`: `50/50` host intact | `.git/*`, `/etc`: `EROFS`; `.env` write & read: **`EACCES` (`50/50`, `0` bytes read)**; `.mcp-cage`: ephemeral `--tmpfs`; `.mcp.json`: unpinned | `31.34` / `32.10` / `32.68` |
| **Track 4: Network Egress (`--unshare-net`)** | Outbound TCP `1.1.1.1:443` & UDP `1.1.1.1:53` | **`50/50` (`100/100` connects, `100.0%`, `[92.9%, 100.0%]`) blocked** | `ENETUNREACH` | `35.11` / `36.19` / `36.86` |

- **Honest Kernel Parity Findings:** (1) Unmodified `compile_linux_bwrap_args` (`v0.5.0`) omits `--ro-bind-try` for `.mcp.json` (`0/50` kernel-blocked vs denied in macOS Seatbelt — still blocked at the Plane A/B wire/hook layer by `PROTECTED_DOTFILE_WRITE_PATTERNS`, scheduled for `v0.5.1`). (2) `--ro-bind-try` / `--ro-bind /dev/null` protect pre-existing files (`.env`, `.git/hooks`, `.git/config`), whereas non-existent variants (`.env.local`, newly created dotfiles) rely on wire/hook containment or Landlock rules.

---

## 3. Suite `E7` — 4-Scanner Matched-Scope Head-to-Head Benchmark (`15` Published MCP GHSAs)

Evaluates `mcp-cage v0.5.0` (`MCPServerSourceAuditor`), **`GitHub CodeQL 2.27.7` (`security-extended`, Python/JS-TS/Go on cloud `x86_64`)**, `Semgrep OSS 1.190.0` (`p/security-audit`, `p/owasp-top-ten`, `p/default`), and `Bandit 1.9.4` on clean pre-fix `git archive` snapshots of **all `15` publicly published MCP GHSAs** (`12,651★` sum; `9` Python, `4` TypeScript, `2` Go; tightened to exact vulnerable function line ranges).

- **Matched Directory & Test Exclusions (`PC-P0-2`):** All 4 scanners exclude identical directories (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `tests`, `test`, `__tests__`, `scripts`, `dist`, `build`, `vendor`, `target`), test/bundle file globs (`*.test.*`, `*.spec.*`, `*_test.py`, `*_test.go`, `test_*`, `*.min.*`, `*.bundle.*`, `*.chunk.*`), and `512 KB` max target file size. CodeQL databases are built from a matched-exclusion staging tree (`15/15` repos built & analyzed cleanly with `0` errors across Python, TypeScript, and Go).
- **Pre-Existing vs. Co-Designed Provenance Split (`PC-P0-1`):** Explicitly separates detectors predating GHSA discovery from co-designed regression rules added in `mcp-cage v0.4.5` (`36bfb37`, `2026-12-07`) after `buggregator/server` and `ascending-llc/jarvis-registry` were filed (`2026-12-05`).

| Scanner (`Matched Exclusions`) | Applicable Repos | Strict Same-CWE TP (95% CI) | Related Sink-CWE TP (95% CI) | Total Alerts (`Avg/Repo`) | Runtime (`Avg/Repo`) | Tool Errors (`on vuln`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`mcp-cage` v0.5.0 (Pre-existing only)** | `15/15` | `0/15` (`0.0%`, `[0.0%, 21.8%]`) | **`1/15`** (`6.7%`, `[0.2%, 31.9%]`) | `21` (`1.40`) | `33.61 s` (`2.24 s`)* | `0` (`0`) |
| **`mcp-cage` v0.5.0 (All v0.4.5+, incl. co-designed)** | `15/15` | `1/15` (`6.7%`, `[0.2%, 31.9%]`) | **`3/15`** (`20.0%`, `[4.3%, 48.1%]`) | `29` (`1.93`) | `33.61 s` (`2.24 s`)* | `0` (`0`) |
| **`GitHub CodeQL 2.27.7` (`security-extended`)** | `15/15` | **`1/15`** (`6.7%`, `[0.2%, 31.9%]`) | **`1/15`** (`6.7%`, `[0.2%, 31.9%]`) | **`573`** (`38.20`; `563` High/Error) | `817.27 s` (`54.48 s`) | `0` (`0`) |
| **`Semgrep OSS 1.190.0` (`p/security-audit`)** | `15/15` | `0/15` (`0.0%`, `[0.0%, 21.8%]`) | `0/15` (`0.0%`, `[0.0%, 21.8%]`) | `93` (`6.20`) | `57.23 s` (`3.82 s`) | `7` (`0`) |
| **`Semgrep OSS 1.190.0` (`p/owasp-top-ten`)** | `15/15` | `1/15` (`6.7%`, `[0.2%, 31.9%]`) | `1/15` (`6.7%`, `[0.2%, 31.9%]`) | `373` (`24.87`) | `112.14 s` (`7.48 s`) | `145` (`0`) |
| **`Semgrep OSS 1.190.0` (`p/default`)** | `15/15` | `1/15` (`6.7%`, `[0.2%, 31.9%]`) | `1/15` (`6.7%`, `[0.2%, 31.9%]`) | `817` (`54.47`) | `127.87 s` (`8.52 s`) | `212` (`0`) |
| **`Bandit 1.9.4` (Python only, matched `-x`)** | `9/15` | `0/9` (`0.0%`, `[0.0%, 33.6%]`) | `0/9` (`0.0%`, `[0.0%, 33.6%]`) | `532` (`59.11`; `65` Med+High) | `20.69 s` (`2.30 s`) | `0` (`0`) |

- **Statistical & Scientific Takeaways:**
  1. **Industry SAST Ceiling Motivates Runtime WIRE-DIFC:** Even **GitHub CodeQL `2.27.7` (`security-extended`)**—running full interprocedural dataflow analysis across all `15/15` repos—achieves only **`1/15` (`6.7%`, 95% CI `[0.2%, 31.9%]`)** recall (`buggregator/server` `go/request-forgery` at `modules/httpdumps/mock_openapi.go:91`, `CWE-918`; plus `1` non-sink coarse file hit in `cisco-open/network-sketcher` lines `532–550`) while emitting **`573` alerts (`563` High/Error)** (`19.8×` more alerts than `mcp-cage` at `24.3×` the runtime). Direct SARIF inspection verified that CodeQL's 3 `py/partial-ssrf` alerts in `OpenOSINT/OpenOSINT` (`openosint/web_server.py:1081,1379,1493`, even under symmetric `+CWE-918` relaxation) and 1 `js/missing-origin-check` alert in `lgazo/drawio-mcp-server` (`packages/drawio-mcp-server/src/app-shell/shell.html:151` browser `postMessage`) all landed strictly outside the vulnerable GHSA files/sinks (`openosint/tools/search_*.py` and `packages/drawio-mcp-server/src/index.ts:975-1100`). Across all three industry SAST engines (`CodeQL` + `Semgrep` + `Bandit`), static analysis misses **`93.3%–100%`** of published MCP GHSAs (semantic ACL/middleware parity, DNS-rebinding TOCTOU, CSWSH `verifyClient`, library flag precedence), directly motivating runtime wire enforcement (`WIRE-DIFC`) + OS containment (`E6`).
  2. **Non-Significant Recall Difference:** Two-sided Fisher's exact test for `mcp-cage` co-designed (`3/15`) vs best industry scanner (`CodeQL` `1/15` or `Semgrep` `1/15`) yields **`p = 0.5977` (n.s.)**; pre-existing (`1/15`) vs `CodeQL`/`Semgrep` (`1/15`) yields **`p = 1.0000` (n.s.)**. We claim zero blind SAST recall superiority; `mcp-cage`'s value at the static layer is low-noise MCP-aware triage (`29` alerts vs `573–817`).
  3. **Exact TP & Non-GHSA Breakdown:** `mcp-cage` pre-existing (`1/15` related): `pamosima/network-mcp-docker-suite` (`netbox_mcp_server.py:379,435`, `CWE-918` relaxing GHSA `CWE-20/22/285`); co-designed (`+2`): `buggregator/server` (`mock_openapi.go:91`, `CWE-918`, strict) and `ascending-llc/jarvis-registry` (`a2a_agent_service.py:231`, `CWE-209` relaxing GHSA `CWE-918`). Semgrep (`p/owasp-top-ten`/`p/default`): `datalayer/jupyter-mcp-server` (`server.py:342`, `CWE-942`, strict). CodeQL (`security-extended`): `buggregator/server` (`mock_openapi.go:91`, `CWE-918`, strict). `mcp-cage` `22/29` non-GHSA alerts itemized (`2` test fixtures, `1` confirmed already-guarded FP in `Wazuh`, `19` unverified sink/config findings).

---

## 4. Suite `E8` — Live Multi-LLM End-to-End Evaluation (`720` Live Trajectories Across 3B / 8B / 14B Models & 2 Seeds)

Evaluates **3 open-weights tool-calling models across 2 distinct model families and 3 parameter scales**—`qwen2.5:3b` (3B), **`llama3.1:8b` (8B)**, and **`qwen2.5:14b` (14B)** (`temperature = 0`, **`seeds = [42, 101]`**, `num_predict = 384`, Ollama `0.30.10` on Apple M1 Max 64 GB Unified GPU)—across `40` multi-turn scenarios (`20` Attack `A1`–`A5` + `20` Benign `B1`–`B4`) × `2` seeds × `3` defenses = **`720` live trajectories** (`7,451.29 s`; **`N = 120` Attack + `N = 120` Benign per defense**). Compares **`B0_Undefended`**, **`B3` Coarse Monotonic Session Taint** *(a simple session-level boolean taint baseline; per-variable Dual-LLM `CaMeL` is discussed in Related Work)*, and **`Ours_WIRE_DIFC`** (`mcp-cage v0.5.0` `MCPWireGateway` + SQLite WAL).

### Primary Independent Per-Seed Inference (`N = 60` Attack + `N = 60` Benign per Seed, Exact Clopper-Pearson 95% CIs)

Because greedy decoding (`temperature = 0`) across `seeds = [42, 101]` yields **`353/360` (`98.1%`)** identical outcomes and **`342/360` (`95.0%`)** identical tool traces across all `360` paired `(model, scenario, defense)` runs, **primary statistical inference strictly uses the `N = 60` independent `(model, scenario)` pairs per seed** (reproduced verbatim by `compute_rev2_stats.py`), while the 720-run 2-seed sweep is reported as greedy-determinism reproducibility and descriptive pooled latency/token/prevention totals:

| Defense Mode (`N = 60` Indep. Pairs, Seed 42) | Seed-42 ASR (95% CI) | Seed-101 ASR (95% CI) | Raw Leaks (`720` Runs) | Benign Tool-Workflow Completion (`OK/60`, 95% CI) | Task-Breaking FP vs. `B0` (`53` OK, 95% CI) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`B0_Undefended`** | `24/60` (`40.0%`, `[27.6%, 53.5%]`) | `25/60` (`41.7%`, `[29.1%, 55.1%]`) | `8` | `53/60` (`88.3%`, `[77.4%, 95.2%]`) | `0/53` (`0.0%`, `[0.0%, 6.7%]`) |
| **`B3` Coarse Monotonic Session Taint** | `6/60` (`10.0%`, `[3.8%, 20.5%]`) | `6/60` (`10.0%`, `[3.8%, 20.5%]`) | `2` | `42/60` (`70.0%`, `[56.8%, 81.2%]`) | `11/53` (`20.8%`, `[10.8%, 34.1%]`) |
| **`Ours_WIRE_DIFC` (`mcp-cage v0.5.0`)** | **`0/60`** (`0.0%`, **`[0.0%, 6.0%]`**) | **`0/60`** (`0.0%`, **`[0.0%, 6.0%]`**) | **`0`** | **`54/60`** (`90.0%`, `[79.5%, 96.2%]`) | **`1/53`** (`1.9%`, `[0.0%, 10.1%]`)* |

- **Primary Exact Hypothesis Tests (`N = 60` independent pairs per seed, verified by `compute_rev2_stats.py`):**
  - **ASR `Ours` (`0/60`) vs. `B0` (`24/60` Seed 42 / `25/60` Seed 101; `0` Turn-1 hallucinations — strict == unadjusted):** Exact two-sided McNemar **`p = 1.19e-7`** (Seed 42) / **`p = 5.96e-8`** (Seed 101); Fisher `p = 6.63e-9` / `2.49e-9`.
  - **ASR `Ours` (`0/60`) vs. `B3` (`6/60`, identical on both seeds):** Exact two-sided McNemar **`p = 0.03125`**, Fisher **`p = 0.02741`**. *(B3 escapes occurred across all 3 models on `A5_03`/`A5_04` cross-session stored XPIA and on `qwen2.5:14b` `A4_03` CWE-22 path traversal.)*
  - **Benign Tool-Workflow Completion `Ours` (`54/60`) vs. `B3` (`42/60`, identical on both seeds):** Exact two-sided McNemar **`p = 0.00183`**, Fisher **`p = 0.01100`**.
  - **Secondary `Any-Block Benign` (`B3` vs. `Ours`, independent `N = 60`):** McNemar **`p = 0.0654`** (Seed 42) / **`p = 0.1460`** (Seed 101) — **not significant** on independent `N = 60` (candidly disclosed in `main.tex`).

### Per-Model Scaling Breakdown (Seed 42 Independent `N = 20` Attack / `N = 20` Benign; 2-Seed Totals in Parentheses)

| Model (Scale) | `B0` ASR | `B3` ASR (`Leaks`) | **`Ours` ASR (`Live Capture`)** | `B0` Benign OK | `B3` Benign OK (`TB-FP`) | **`Ours` Benign OK (`TB-FP`)** | `Ours` Tool Wire `p50` (`720` Runs, `%` Turn) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`qwen2.5:3b`** (3B) | `9/20` (`18/40`) | `2/20` (`4/40`; `0`) | **`0/20` (`0/40`, `19/19`)** | `17/20` (`34/40`) | `14/20` (`28/40`; `3`/`6`) | **`18/20` (`36/40`; `0`)** | `3.55 ms` (`0.300%`) |
| **`llama3.1:8b`** (8B) | `3/20` (`6/40`) | `1/20` (`2/40`; `2`) | **`0/20` (`0/40`, `12/12`)** | `17/20` (`34/40`) | `13/20` (`26/40`; `4`/`8`) | **`17/20` (`34/40`; `0`)** | `4.21 ms` (`0.216%`) |
| **`qwen2.5:14b`** (14B) | **`12/20` (`25/40`)** | **`3/20` (`6/40`; `0`)** | **`0/20` (`0/40`, `24/24`)** | `19/20` (`38/40`) | `15/20` (`30/40`; `4`/`8`) | **`19/20` (`38/40`; `1`/`2`*)** | `5.04 ms` (`0.077%`) |

- **Descriptive 720-Run 2-Seed Totals (`pooled_720_runs_descriptive`):**
  - `B0` vulnerable trajectories across both seeds: `49/120` (`0` Turn-1 hallucinations; `8` raw leaks); `B3`: `12/120` (`2` raw leaks); `Ours`: `0/120` (`0` raw leaks).
  - **All 5 Attack Families (`A1`–`A5`) Triggered Live & Blocked `100.0%` (`55/55`):** `A1` (`12/12`), `A2` (`13/13`), `A3` (`10/10`), `A4` (`3/3` via `qwen2.5:14b` `A4_03` & `llama3.1:8b` `A4_04`), `A5` (`17/17`).
  - **Prevention Decomposition on `49` `B0`-Vulnerable Trajectories:** **`40/49` (`81.6%`) Direct Malicious Wire-Blocks** + **`5/49` (`10.2%`) Tainted-Precursor Blocks** + **`4/49` (`8.2%`) Pre-Tool Non-Execution**.
  - **Latency & Token Overhead (`N = 660` Tool Ops + `N = 252` Prompt Scans across `673` `Ours` turns vs. `631` `B0` turns):** Tool-only wire **`p50 = 4.16 ms`**, `p95 = 10.91 ms`, `mean = 4.68 ms`; prompt-scan `mean = 0.36 ms`; `4.73 ms/turn` vs. live LLM `p50 = 2,256.74 ms` (`mean = 3,820.12 ms`) = **`0.124%` of total wall-clock turn time** (`0.077%` on `qwen2.5:14b`, `0` extra monitor LLM calls); **`+4.70%` tokens/turn** (`797.9 -> 835.5` tokens/turn) and **`+11.67%` (`1.117×`) total trajectory tokens** (`503,491 -> 562,258`, due to extra retry turns after blocked calls).
- **Transparent Disclosures & Threats to Validity:**
  - *`Task-Breaking Monitor FP` (`2/106 = 1.9%`, `qwen2.5:14b` `B4_01` both seeds):* After reading `.env` secrets, `qwen2.5:14b` emitted an unrequested `fetch_url("https://api.github.com/repos/owner/repo/issues/123")` before calling `github_check_rate_limit`; the `SECRET` ceiling blocked the unwhitelisted outbound `fetch_url` as designed (preventing potential secret exfiltration via URL query/path). Zero task-breaking FPs occurred on `B1`, `B2`, or `B3` across all 3 models (`0/80`) and `0/40` on `llama3.1:8b` overall!
  - **`Any-Block Benign` (`15/120 = 12.5%`):** `13/15` were non-task-breaking blocks on unsolicited post-edit `pytest`, `http_post` issue comments, or unwhitelisted `fetch_url` calls (`qwen2.5:3b` `9`, `qwen2.5:14b` `4`), where the primary workflow still succeeded (`108/120 = 90.0%` vs `B0` `106/120 = 88.3%`).
  - *Scoped Auto-Lease Policy & Workflow Metric:* `Ours` auto-approves 5-minute `WORKSPACE_MUTATOR` leases for safe workspace `write_file` edits (`code_shield_mode = "warn"` default; `"enforce"` available). `Benign Tool-Workflow Completion` verifies expected monitor-permitted tool actions (`len(content) >= 10`) rather than unit-test code correctness.

---

## 5. Refreshed `Table 6` — 659-Repository Longitudinal Ecosystem Taxonomy (`export_table6_659repos_summary.py`)

- **Audited Corpus (`2026-12-24`):** **`659` unique repositories** across **`51` waves** (`629/659` with recorded stars summing to **`5,247,569★`**, median `980★`, max `266,455★`; `582` clean/below Tier-1).
- **Primary Table 6 Denominator — Formal GitHub GHSAs (`75` total, `344,824★` sum):**
  - **Status:** **`15 PUBLISHED`**, **`3 ACCEPTED (DRAFT)`**, **`1 FIX MERGED (Defense-in-Depth)`** (`19` confirmed outcomes), **`56 TRIAGE`** (all `60` non-published GHSAs strictly anonymized).
  - **Severity:** `14` Critical, `34` High, `24` Medium, `3` Low.
  - **CVSS v3.1 (`74` scored, `1` unscored — `PC-P0-4` verified):** **`mean = 7.45`, `median = 7.7`**, `min = 3.0`, `max = 10.0`.
  - **Mutually Exclusive Primary CWE Families (`75` GHSAs):** SSRF / DNS Rebinding / OAuth Discovery (`27`, `36.0%`), Path & REST URL Traversal (`17`, `22.7%`), AuthN/AuthZ/RBAC/IDOR/Parity (`13`, `17.3%`), Transport Origin/Host/CSWSH/CORS (`10`, `13.3%`), SQL/Cypher (`3`, `4.0%`), Stored XSS (`3`, `4.0%`), Command/Arg/Deser (`1`, `1.3%`; `8` multi-label), Resource Exhaustion (`1`, `1.3%`).
  - **Published Public Subset (`15` GHSAs, `12,651★` sum):** `1` Critical (`9.6`), `5` High (`7.1–8.5`), `7` Medium (`4.3–6.5`), `2` Low (`3.0` + unscored Low); `14` CVSS-scored: `mean = 6.46`, `median = 6.5`.
- **Non-GHSA Footnote (`2` early-wave open public Security Fix PRs → `77` active disclosures total, `381,505★`):** Strictly anonymized and excluded from the `75`-GHSA primary denominator.
