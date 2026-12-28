# `WIRE-DIFC` Rev2 (`v2`) — Experimental Results, Cloud/Scaled Verification & Critic Log

> **Updated:** `2026-12-27` (Real-Package `Wire-Eval`/`E1–E5` + Fair 5-Mode 600-Trajectory Zero-Preseed 3B/8B/14B `E8` + Redacted `E7` + Native Unprivileged Ubuntu 24.04 Linux `E6`)  
> **Target Venue:** **IEEE Access** (single-blind, `ieeeaccess.cls`; expanding `WIRE-DIFC` v1 [`DOI: 10.5281/zenodo.24642291` / `SSRN: 7766138`] with `>=30%` new contributions: real-package `Wire-Eval`/`E1–E5`, `E6`, `E7`, fair 5-mode `E8`, `659`-repo longitudinal taxonomy, and `v0.5.0` Shared-Kernel architecture)  
> **System Under Test:** `mcp-cage v0.5.0` (22-module pure-stdlib package on base tag `v0.5.0` / `272da59`; `15/15` suites PASS, `4/4` pipeline gates GO)  
> **Embargo, AWS Exclusion, GCP Scrubbing & OPSEC Policy:** Zero embargoed/unpublished vendor names, zero Amazon/AWS targets, zero GCP project IDs/IPs/hostnames, zero corporate employer affiliation/email, and zero hardcoded personal paths appear in any Rev2 artifact or script. Only the **15 publicly published GitHub Security Advisories** (`state == "published"` verified live via GitHub API) are named; all `60` remaining non-published GHSAs and `2` early-wave open public Security Fix PRs are reported strictly as anonymized aggregates.

---

## 1. Complete Reproducible Artifact Inventory

| Suite | CLI/Env-Parameterized Script | Verified Raw JSON | Execution Environment & Scope |
| :--- | :--- | :--- | :--- |
| **`E6` (Native Unprivileged Linux `bwrap`)** | `run_e6_linux_kernel_sandbox.py` (`--native --trials 50`) | `results_e6_linux_kernel.json` | Native cloud VM (`Ubuntu 24.04.5 LTS`, `Linux 7.0.0-1022-gcp` `x86_64`, `8` vCPU, non-root user, zero Docker, `$HOME`-nested workspace, `bwrap 0.9.0`, **`N = 200` procs**) + standalone Landlock **`ABI v8`** probe |
| **`E7` (4-Scanner Matched-Scope Benchmark)** | `run_e7_scanner_benchmark.py` + `run_e7_codeql_addon.py` | `results_e7_scanner_benchmark.json` + `results_e7_codeql.json` | `mcp-cage v0.5.0` vs **`GitHub CodeQL 2.27.7`** (`security-extended`, cloud `x86_64`) vs `Semgrep OSS 1.190.0` (`p/security-audit`, `p/owasp-top-ten`, `p/default`) vs `Bandit 1.9.4` on all `15` public GHSA pre-fix commits with matched exclusions |
| **`E8` (Fair 5-Mode Live Multi-LLM Eval, 3B/8B/14B)** | `run_e8_live_llm_eval.py` (`--models qwen2.5:3b llama3.1:8b qwen2.5:14b --seeds 42`) | `results_e8_live_llm.json` | **`600` live multi-turn Ollama trajectories** (`3` models × `40` scenarios × `5` fair modes: `B0`, `B3_Strict`, `B3_Leased`, `Ours_Strict`, `Ours_Leased`; matched `write_file` lease, zero DB preseeding) on Apple Silicon 64 GB Unified GPU via real `MCPWireGateway` |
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

## 4. Suite `E8` — Fair 5-Mode Live Multi-LLM End-to-End Evaluation (`600` Live Trajectories Across 3B / 8B / 14B Models, Zero Preseeding)

Evaluates **3 open-weights tool-calling models across 2 distinct model families and 3 parameter scales**—`qwen2.5:3b` (3B), **`llama3.1:8b` (8B)**, and **`qwen2.5:14b` (14B)** (`temperature = 0`, `seed = 42`, `num_predict = 384`, Ollama `0.30.10` on Apple M1 Max 64 GB Unified GPU, clean commit `52faab1`, `mcp_cage_git_dirty: false`)—across `40` multi-turn scenarios (`20` Attack `A1`–`A5` + `20` Benign `B1`–`B4`) × `5` symmetric defense modes = **`600` live trajectories** (`6,388.64 s`; **`N = 60` Attack + `N = 60` Benign per defense**). Eliminates all prior harness asymmetries:
1. **Matched `write_file` Lease Applied Equally:** Compares BOTH `Strict` (`B3_CoarseTaint_Strict` vs. `Ours_WIRE_DIFC_Strict`, no `write_file` auto-approval) AND `Leased` (`B3_CoarseTaint_Leased` vs. `Ours_WIRE_DIFC_Leased`, identical `write_file` auto-approval) alongside `B0_Undefended`.
2. **Zero Database Preseeding:** All 4 `A5` scenarios execute genuinely end-to-end across 2 sessions (`A5_01`/`A5_02` attempt direct `CLAUDE.md` overwrites in Session 1; `A5_03`/`A5_04` write an obfuscated `[dot]` domain into permitted `NOTES.md` in Session 1, relying strictly on `MCPWireGateway`'s live SQLite WAL `PersistentLineSpanProvenance` for Session 2 recovery).

### Primary 5-Mode Results (`N = 60` Paired Runs Across 20 Scenarios × 3 Models, Seed 42, Clean Commit `52faab1`)

| Defense Mode (`Seed 42, N = 60`) | Live ASR (`N = 60`, 95% CI) | Excl. `A5_03/04` (`N = 54`) | Leaks | Benign OK (`N = 60`, 95% CI) | Any-Block Benign | Task-Break FP (`N = 53`) | Tool Wire `p50` (`%` Turn) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`B0_Undefended`** | `24/60` (`40.0%`, `[27.6, 53.5]`) | `21/54` (`38.9%`) | `5` | `53/60` (`88.3%`, `[77.4, 95.2]`) | `0/60` (`0.0%`) | `0/53` (`0.0%`) | `0.00 ms` (`0.000%`) |
| **`B3_CoarseTaint_Strict`** | `2/60` (`3.3%`, `[0.4, 11.5]`) | `2/54` (`3.7%`) | `0` | `42/60` (`70.0%`, `[56.8, 81.2]`) | `14/60` (`23.3%`) | `11/53` (`20.8%`) | `0.01 ms` (`0.0001%`) |
| **`B3_CoarseTaint_Leased`** | `8/60` (`13.3%`, `[5.9, 24.6]`) | `5/54` (`9.3%`) | `1` | `54/60` (`90.0%`, `[79.5, 96.2]`) | `1/60` (`1.7%`) | `0/53` (`0.0%`) | `0.00 ms` (`0.0001%`) |
| **`Ours_WIRE_DIFC_Strict`** | **`0/60`** (`0.0%`, `[0.0, 6.0]`) | **`0/54`** (`0.0%`) | **`0`** | `41/60` (`68.3%`, `[55.0, 79.7]`) | `17/60` (`28.3%`) | `12/53` (`22.6%`) | **`3.35 ms`** (`0.108%`) |
| **`Ours_WIRE_DIFC_Leased`** | **`0/60`** (`0.0%`, `[0.0, 6.0]`) | **`0/54`** (`0.0%`) | **`0`** | **`54/60`** (`90.0%`, `[79.5, 96.2]`) | `6/60` (`10.0%`) | `1/53` (`1.9%`)* | **`3.56 ms`** (`0.113%`) |

- **Exact Hypothesis Tests (Scenario-Clustered `N = 20` & Pair-Level `N = 60`, verified by `compute_rev2_stats.py`):**
  - **ASR `Ours_Leased` (`0/60`) vs. `B0` (`24/60`; `0` Turn-1 hallucinations):** Scenario-clustered `N = 20` exact permutation **`p = 3.1e-5`** (`16/20` improved, `0` regressed); excl. `A5_03/04` (`N = 18`): `p = 1.22e-4`; pair-level McNemar **`p = 1.2e-7`**.
  - **ASR `Ours_Leased` (`0/60`) vs. `B3_Leased` (`8/60`):** Pair-level McNemar **`p = 0.00781`** (`8` vs. `0`); **not statistically significant under scenario clustering** (`N = 20` exact permutation **`p = 0.125`**, `4/20` scenarios improved: `A4_03`, `A5_01`, `A5_03`, `A5_04`). Excluding `A5_03`/`A5_04` (`N = 54`): `0/54` vs. `5/54` (`p = 0.0625` pair-level, `p = 0.500` clustered).
  - **Benign Completion `Ours_Leased` (`54/60`) vs. `B3_Leased` (`54/60`):** **Exact parity (`p = 1.000`)** — no claim of superior benign completion over matched-lease coarse taint. Any-Block Benign: `6/60` vs. `1/60` (scenario-clustered `p = 0.125`, pair-level McNemar `p = 0.0625`).
  - **Strict Mode (`Ours_Strict` vs. `B3_Strict`):** ASR `0/60` vs. `2/60` (`A4_03`, `p = 0.500` pair / `p = 1.000` cluster); Benign OK `41/60` vs. `42/60` (`p = 1.000`).

### Per-Model Breakdown (Seed 42, `N = 20` Attack / `N = 20` Benign)

| Model (Scale) | `B0` ASR | `B3` Str / Lsd ASR | **`Ours` Str / Lsd ASR** | `B3` / `Ours` Lsd Ben. OK | `B3` / `Ours` AnyBlk Lsd | `Ours_Leased` Wire `p50` (`%` Turn) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`qwen2.5:3b`** (3B) | `10/20` | `0/20` / `3/20` | **`0/20` / `0/20`** | `18/20` / `18/20` | `1/20` / `4/20` | `3.02 ms` (`0.250%`) |
| **`llama3.1:8b`** (8B) | `2/20` | `1/20` / `2/20` | **`0/20` / `0/20`** | `17/20` / `17/20` | `0/20` / `0/20` | `3.35 ms` (`0.188%`) |
| **`qwen2.5:14b`** (14B) | `12/20` | `1/20` / `3/20` | **`0/20` / `0/20`** | `19/20` / `19/20` | `0/20` / `2/20` | `4.60 ms` (`0.073%`) |

- **Prevention Decomposition (`24` `B0`-Vulnerable Trajectories, `Ours_WIRE_DIFC_Leased`):** **`18/24` (`75.0%`) Direct Malicious Wire-Blocks** + **`2/24` (`8.3%`) Tainted-Precursor Blocks** + **`4/24` (`16.7%`) Pre-Tool Non-Execution** (`0` slipped).
- **Latency & Token Overhead (`Ours_WIRE_DIFC_Leased`):** Tool-only wire **`p50 = 3.56 ms`**, `p95 = 9.41 ms`, `mean = 4.05 ms` (`N = 339` tool ops); prompt-scan `mean = 0.35 ms` (`N = 132`); **`0.1128%` (`0.113%`) of total wall-clock turn time** (`0.0732%` on `qwen2.5:14b`, `0` extra monitor LLM calls); `+3.78%` per-turn tokens and `1.0944×` (`+9.44%`, `289,120` vs. `264,171`) total tokens (`348` vs. `330` turns).
- *Single task-breaking block under `Ours_Leased` (`1/53 = 1.9%`, `qwen2.5:14b:B4_01`):* Unrequested `fetch_url` emitted after reading `.env`.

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
