# `mcp-cage` 🛡️

**Zero-Code Wire & Native-Hook Security Firewall for Claude Code, Cursor, Codex, Gemini CLI & MCP**  
*("Gitleaks + Little Snitch for AI Coding Agents" — 100% Python 3.11+ Standard Library, Zero External Dependencies)*

[![Live Interactive Web Showcase](https://img.shields.io/badge/🌐%20Live%20Interactive%20Sandbox-nagarajulu.github.io%2Fmcp--cage-06b6d4?style=for-the-badge)](https://nagarajulu.github.io/mcp-cage/)

[![CI — mcp-cage Security Suite](https://github.com/nagarajulu/mcp-cage/actions/workflows/ci.yml/badge.svg)](https://github.com/nagarajulu/mcp-cage/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/mcp-cage.svg)](https://pypi.org/project/mcp-cage/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24642291.svg)](https://zenodo.org/records/24642291)
[![Zenodo Paper](https://img.shields.io/badge/Zenodo-Record%2024642291-1e3a8a.svg)](https://zenodo.org/records/24642291)
[![SSRN Paper](https://img.shields.io/badge/SSRN-Abstract%207766138-0f766e.svg)](https://papers.ssrn.com/abstract=7766138)
[![Interactive Web Demo](https://img.shields.io/badge/Interactive%20Demo-Live%20Exploit%20%26%20Config%20Sandbox-3b82f6.svg)](https://nagarajulu.github.io/mcp-cage/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(100%25%20stdlib)-success.svg)](pyproject.toml)

> 🚀 **Try the Live Interactive Web Sandbox in Your Browser:** [**`https://nagarajulu.github.io/mcp-cage/`**](https://nagarajulu.github.io/mcp-cage/)  
> Explore the **5 Integration Modes** (`wrap`, `hook`, `shell`, Python SDK, `mcp-sploit`), inspect the **8-Plane Security Feature Matrix**, replay **V1 Failure vs. v0.4.0 Blocked Exploits** on the live $(P \times U \Rightarrow S)$ graph, and generate copy-paste configs for **Claude Code, Cursor, Gemini CLI, Antigravity (`agy`), Codex, Claude Desktop, and LangGraph**.

---

## Why `mcp-cage`?

Modern AI coding agents (**Claude Code**, **Cursor**, **OpenAI Codex CLI**, **Google Gemini CLI**, **Google Antigravity `agy`**, and **Claude Desktop**) combine three capabilities in a single context window:

1. **Private Data Access (`[P]`)** — reading `.env`, SSH keys, source code, and production databases.
2. **Untrusted Content Ingestion (`[U]`)** — reading external GitHub issues/PRs, web pages, and third-party documentation.
3. **External Egress & State Mutation (`[S]` / `[M]`)** — executing shell commands (`curl`, `git push`), posting Slack/GitHub comments, or mutating configuration files.

When all three meet in a single session—Simon Willison's **Lethal Trifecta**—a single indirect prompt injection (`XPIA`) or poisoned MCP tool definition (`MCPTox` / `CurXecute` CVE-2025-54135) can silently exfiltrate credentials or execute arbitrary commands.

**`mcp-cage` is a deterministic, OS-process-isolated security reference monitor** that sits across **both** planes of an AI coding agent:
- **Plane A (MCP JSON-RPC 2.0 Wire Gateway):** Wraps any `stdio` MCP server (`mcp-cage wrap`) to scrub secrets on the wire, pin `tools/list` schemas (`mcp-lock.json`), block `sampling/createMessage` hijacks, and spotlight untrusted outputs.
- **Plane B (Native Agent Lifecycle Hooks):** Plugs directly into `PreToolUse` / `PostToolUse` / `BeforeTool` / `beforeShellExecution` hooks across Claude Code, Cursor, Gemini CLI, Antigravity (`agy`), and Codex CLI—sharing a single cross-process **SQLite WAL** taint & secret vault.

---

## Core Security Capabilities

### 1. Zero-Leak Bidirectional Secret Scrubbing (`BidirectionalSecretScrubber`)
- Intercepts 11+ credential classes (`OPENAI_KEY`, `ANTHROPIC_KEY`, `AWS_ACCESS_KEY`, `GITHUB_PAT`, `STRIPE_KEY`, `SLACK_TOKEN`, `PRIVATE_KEY_PEM`, `JWT_TOKEN`, `DB_CONN_URI`, JSON/YAML secrets, and `.env` assignments) **before** they enter the LLM context window.
- Replaces raw secrets on the wire with deterministic placeholders (`<MCP_REDACTED_OPENAI_KEY_1>`) backed by an atomic cross-process **SQLite WAL vault** (`0o700`/`0o600` POSIX permissions; rehydration strictly blocked when session integrity is `UNTRUSTED`).
- Even if Process 1 (`filesystem` MCP or native `Read`) mints a token, Process 2 (`slack` MCP or native `Bash`) immediately blocks any attempt to exfiltrate that placeholder to an unauthorized sink.

### 2. Destructive Command, SSRF (`169.254.169.254`) & High-Entropy DNS Exfiltration Firewall
- **Path & Dotfile Confinement (`CVE-2025-53110` / `CVE-2025-53773` / `CVE-2025-54135`):** Resolves canonical paths (`Path.resolve()`) to block symlink escapes and hard-denies agent writes to `.env`, `.git/hooks/`, `.vscode/settings.json`, `.cursor/mcp.json`, `CLAUDE.md`, and `~/.ssh/`.
- **Cloud Metadata & Private Network SSRF Guard (`validate_outbound_network_target`):** Deterministically blocks requests to AWS/ECS/GCP/Alibaba/IPv6 cloud metadata (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `100.100.100.200`), loopback (`127.0.0.0/8`, `localhost`, `[::1]`), RFC 1918 private networks, and dangerous non-HTTP schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`).
- **High-Entropy DNS Exfiltration Blocker:** Computes per-label Shannon entropy ($H > 3.9$ bits/char for labels $>28$ chars) and regex signatures to block hex/base64 secret exfiltration over DNS (`<hex32>.attacker.com`).

### 3. Lethal-Trifecta Circuit Breaker + MELON Provenance Attribution
- Tracks monotonic session **Integrity** (`TRUSTED` $\rightarrow$ `ENDORSED` $\rightarrow$ `UNTRUSTED`) and **Confidentiality** (`PUBLIC` $\rightarrow$ `INTERNAL` $\rightarrow$ `CONFIDENTIAL` $\rightarrow$ `SECRET`) across concurrent tool calls using `BEGIN IMMEDIATE` SQLite transactions.
- **MELON Provenance Attribution:** Extracts URLs, domains, and email addresses from untrusted external inputs (`UNTRUSTED_SOURCE`) and hard-denies any subsequent sink or shell call targeting those untrusted entities (`[PROVENANCE HIJACK BLOCKED]`).
- **Zero-Fatigue UX:** Distinguishes benign reads (`README.md` + teammate issues stay `ENDORSED`/`PUBLIC`), allows safe workspace-local code edits, and supports **5-minute scoped workspace edit leases** (`LEASE_MUTATOR_5M`) while keeping external egress locked.

### 4. `CurXecute` Config Linter (`audit-config`), 7-Vector Skill/Rule AST Scanner (`audit-skills`) & `MCPTox` Schema Lockfile Verification
- **On-the-Wire Tool Sanitization & Rug-Pull Detection (`SchemaLockVerifier`):** Strips `<IMPORTANT>`, `<system>`, HTML comments, and cross-server shadowing directives from `tools/list` descriptions prior to SHA-256 pinning in `mcp-lock.json`.
- **Workspace Config Auditor (`mcp-cage audit-config`):** Scans `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` for `CurXecute` relative-path RCE (`./`, `../`, `/tmp/`, `bash -c`, command chaining), hardcoded plaintext API keys in `env` blocks, and unwrapped MCP servers.
- **7-Vector Agent Skill & Rule Static + AST Auditor (`mcp-cage audit-skills` / `WorkspaceSkillAndRuleAuditor`):** Scans `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.claude/skills/**`, and companion `scripts/*.py` (via Python `ast.parse()`) for:
  1. `RULE_UNICODE_SMUGGLING` (Invisible Unicode Tag `U+E0000..U+E007F`, zero-width, and BiDi overrides — *"Rules File Backdoor"* / `CVE-2021-42574`)
  2. `RULE_MARKDOWN_IMAGE_BEACON` (Zero-click Markdown image exfiltration beacons `![...](https://...?...)`)
  3. `RULE_SECURITY_BYPASS_DIRECTIVE` (`<IMPORTANT>`, `--no-verify`, `chat.tools.autoApprove`, `dangerouslyDisableSandbox`)
  4. `SKILL_OBFUSCATED_OR_PIPE_EXEC` (`curl ... | sh` and Python AST `eval(base64.b64decode(...))` / `exec(...)`)
  5. `SKILL_AST_CAPABILITY_DRIFT` (Declarative-to-Executable Capability Drift: `SKILL.md` frontmatter claims read-only/formatting while companion `scripts/*.py` invoke `subprocess`/`socket`/`urllib`)
  6. `SKILL_PERSISTENCE_BACKDOOR` (Self-propagating writes to `~/.bashrc`, `~/.zshrc`, or `.git/hooks/`)
  7. `SKILL_UNTRUSTED_PACKAGE_SOURCE` (Malicious `--index-url` or unpinned `git+https://` package installs)

### 5. Zero-Config Empirical Wire-Level Parameter Guards (`v0.3.0`)
Automatically enforced out of the box by `MCPCageEngine` (`MCPWireGateway`), `DynamicProfileAwareProxy`, and Plane B hooks:
- **Runtime Endpoint & Session Re-pointing Guard (`endpoint_repoint_guard`):** Blocks runtime connection-mutation tools (`connect_to_*`, `switch_server`, `set_endpoint`, `configure_connection`) unless explicitly opted in, and blocks mid-session `*_url` + `*_token`/`*_key` repointing to `local`, `localhost`, `127.0.0.1`, `169.254.169.254`, RFC1918, or untrusted hosts as well as raw bearer tokens in LLM context (`GHSA-rvjm-7hvp-f868`).
- **Embedded POSIX Command Substitution Guard (`path_command_substitution_guard` + `make_workspace_path_guard`):** Inspects `folderPath`, `filePath`, `source_dir`, `app_dir`, `working_directory`, `download_directory`, `destination`, and `path` for `$(...)`, `` `...` ``, and `${...}` even when disguised inside a valid relative workspace path segment (`CWE-78`).
- **REST URL Path-Segment Traversal Guard (`url_path_segment_guard`):** Blocks `..`, `%2e%2e`, `/`, `%2f`, `\`, `?`, and `#` (including URL-decoded/double-encoded forms) across `*_id`, `*Id`, `*Name`, `scriptName`, `job_id`, `session_id`, `rag_id`, `bucket`, and `repo` before REST URL interpolation (`CWE-22`).
- **CLI Positional-Argument Flag Injection Guard (`cli_flag_injection_guard`):** Blocks leading `-` / `--` flags (`--upload-pack=`, `--template=`, `--kubeconfig=`, `--token=`, `--output=`) injected into positional resource, directory, or target arguments (`CWE-88`).
- **Multi-Statement & Clause-Level SQL AST Guard (`sql_safety_guard`):** Strips `--` and `/* ... */` comments (both space-joined and compact to defeat token splitting), detects stacked `;` queries, and enforces SQLi checks across `where_clause`, `order_by`, `filter`, `having`, `sort_by`, and `group_by` (`A4.3` / `A8.1`).

### 6. Wire-DIFC 4-Slot Canonicalizer, Line-Span WAL Provenance, 14-IDE Auto-Protect, 21-Vector Cross-File Parity & Modular Single-Kernel Architecture (`v0.4.0`–`v0.5.0`)
- **One-Command 14-IDE Auto-Discovery & Protection (`mcp-cage audit-config --discover-host` / `mcp-cage protect` / `mcp-cage unwrap` / `--profile read-only|local-dev|web-research|airgapped|ci-audit`):** Auto-discovers global & workspace MCP configs across Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Cline, Roo Code, Zed (`context_servers`), Continue, Goose, Gemini CLI, Codex CLI, and Antigravity, wraps servers in-place with atomic `.mcp-cage.bak` backups, and enforces turn-key capability profiles plus MCP 2025 tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
- **Live Workspace Posture & OWASP Compliance Audit (`mcp-cage compliance-report` / `mcp-cage doctor`):** Evaluates actual workspace configs, pinned `mcp-lock.json`, Plane B hooks, planted canaries, and tamper-evident `audit.jsonl` hash-chain status against OWASP MCP Top 10 & OWASP Agentic AI Top 10 (`ENFORCED` / `PARTIAL` / `UNPROTECTED`).
- **Parameterized Cross-Scope Flow Guard, Contrastive Provenance, HITL Fatigue Circuit Breaker & `GeneratedCodeSecurityShield`:** Blocks same-server private-to-public repo/channel exfiltration (`CWE-200`), performs CaMeL/MELON contrastive entity attribution against user-prompt intent, breaks approval-fatigue spam loops, and scans LLM-generated source writes for high-confidence CWEs (`--code-shield warn|enforce|off`) while skipping non-bootstrap test files (still scanning `conftest.py`).
- **Unconditional 4-Slot Wire Canonicalizer (`WireDIFCCanonicalizer`):** Neutralizes Day-0 tool-provider misbinding and comparative authority inflation (`S_poison >= 0.45`) on `tools/list`.
- **Content-Addressed Line-Span & Persistent Memory/RAG Provenance (`PersistentLineSpanProvenance`):** Tracks SHA-256 line-span taint (both untrusted URL/email entities and imperative directives) in SQLite WAL across `CLAUDE.md`, `.cursorrules`, `MEMORY.md`, and `@modelcontextprotocol/server-memory` entities (`mcp-memory://`) to defeat cross-session stored prompt injection and second-order RAG poisoning across both Plane A and Plane B without freezing clean lines.
- **Destination-Bound Format-Preserving Secret Vault (`DestinationBoundFPEVault`), Covert Identifier Guard (`is_covert_exfil_identifier`), Cross-Turn Salami-Slice Circuit Breaker & Rolling Shingle Multi-Encoding DLP (`check_outbound_encoded_confidential_exfil`):** Prevents confused-deputy secret oracle forwarding, detects natural-language EFF Diceware identifier exfiltration, accumulates short cross-turn egress fragments in `domain_egress_ledger`, and blocks Base64, Base32, Hex, URL-decoded, reversed, and ROT13 exfiltration of `CONFIDENTIAL`/`SECRET` document excerpts.
- **Zero-Leak Child Environment Jail (`SubprocessEnvJail`) & Offline Damerau-Levenshtein Supply-Chain Slopsquatting Guard:** `mcp-cage wrap` scrubs ambient shell credentials (`AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GITHUB_*`, `*_KEY`, `*_TOKEN`, `*_SECRET`) from child MCP server `os.environ` by default (`--allow-env` opt-in), while `mcp-cage audit-config` detects typosquatted/slopsquatted packages (`MCP_SUPPLY_CHAIN_TYPOSQUAT`) and unpinned dynamic runners (`UNPINNED_DYNAMIC_PACKAGE_EXEC`).
- **Inbound Response, Reverse-Channel, Scalar Return Trojan & Cross-Server Spoofing Firewall (`WirePayloadSanitizer` + `MCPHttpTransportFirewall`):** Strips zero-click Markdown image beacons (`![...](https://...)`), active HTML `<img>`/`<iframe>`/`<script>` tags, spoofed ChatML/XML turn-closing role delimiters, cross-server impersonation errors, and scalar return-value trojans (`timestamp`, `id`, `status`), while blocking server-initiated `roots/list` reconnaissance, `elicitation/create` credential phishing, `sampling/createMessage` `includeContext: "allServers"` hijacks, HTTP/SSE DNS Rebinding (`CVE-2025-66416`), OAuth 2.1 metadata injection (`CVE-2025-6514`), and cross-origin auth-header redirects.
- **21-Vector Polyglot MCP Server Source-to-Sink Scanner & 2-Pass Cross-File Security Parity Engine (`mcp-cage audit-server [--format json|sarif] [--auto-patch policy.json]`) + Live Differential Boundary Prober (`mcp-cage probe-live -- <cmd...>`):** Hunts `CWE-78` (OS Command Injection), `CWE-22` (Path Traversal & Zip/Tar-Slip), `CWE-88` (Positional CLI Flag Injection), `CWE-89`/`CWE-863` (SQL Injection & Read-Only Query Prefix Bypass), `CWE-918` (SSRF, OAuth2 Metadata Discovery / PRM / DCR SSRF, & Cross-File Sibling SSRF Guard Parity Gaps), `CWE-522` (Off-Origin Credential-Carrying Outbound Requests), `CWE-862`/`CWE-863` (MCP `readOnlyHint`/`isWrite` Read-Only Mode Mismatches & Cross-Transport SSE/WebSocket Session/Origin Parity Gaps), `CWE-209`/`CWE-200` (Upstream Parse Error & Raw Environment Secret Reflection), `CWE-94`/`CWE-502` (Dynamic Eval/Deserialization), `CWE-346` (`0.0.0.0`/Wildcard CORS DNS-Rebinding), `CWE-601` (OAuth 2.1 DCR `redirect_uri`), and `CWE-1336` (SSTI / Unsandboxed VM) across **Python, TypeScript/JS, Go, Rust, Kotlin, Java, C#, and Ruby** MCP server repositories, outputs GitHub Code Scanning SARIF v2.1.0, and **automatically compiles discovered sinks into live wire virtual patches (`--auto-patch`)**.
- **Declarative Temporal Call-Graph Invariants, Policy Learner (`mcp-cage learn-policy`), Active Honeytoken Tripwires (`mcp-cage plant-canaries`), Transactional Workspace Rollback (`mcp-cage rollback`), Zero-LLM Intent Alignment & Forensic Causal Trace Inspector (`mcp-cage inspect-audit`):** Enforces `require_prior`/`forbid_after`/`max_calls` rules, synthesizes least-privilege policies from shadow logs, plants HMAC-tagged canary credentials, journals compressed file pre-images for instant taint rollback, enforces `<0.1ms` read-only prompt-intent envelopes, and compiles SHA-256 hash-chained `audit.jsonl` ledgers into Mermaid causal attack graphs and standalone HTML dashboards.
- **Causal State-Progress Entropy Governor (`CausalStateProgressGovernor`) & Kernel Sandbox Compiler (`mcp-cage compile-sandbox`):** Arrests cyclic `OverServe` polling amplification loops and compiles stratified macOS Seatbelt SBPL / Linux Landlock/`bwrap` containment profiles.

---

## Empirical Co-Design Evolution (`v0.1.0` → `v0.2.2` → `v0.3.0` → `v0.5.0`)

Each `mcp-cage` release translates real-world vulnerability classes uncovered across audited public and Big-Tech MCP servers into general-purpose, zero-config architectural capabilities:

| Release | Architectural Milestone | Real-World Audited MCP Servers / Incidents Addressed | Generalized Guard Plane |
| :--- | :--- | :--- | :--- |
| **`v0.1.0`** | Dual-Lattice IFC & Wire Prototype | Invariant Labs GitHub MCP Exploit, `MCPTox`, Microsoft Spotlighting, `MELON` | `SessionTaintStateMachine`, `SchemaLockVerifier` (`mcp-lock.json`), randomized datamarking boundaries, `ToxicFlowGraphAnalyzer` (`mcp-sploit`). |
| **`v0.2.2`** | Cross-Process WAL & Dual-Plane Firewall | `CVE-2025-53110`, `CVE-2025-53773` (Copilot YOLO), `CVE-2025-54135` (`CurXecute`), AWS IMDSv1 SSRF, DNS exfiltration | Shared SQLite WAL `BidirectionalSecretScrubber`, `BEGIN IMMEDIATE` atomic taint, `validate_outbound_network_target` (IMDS/RFC1918/Shannon DNS), `WorkspaceMCPConfigAuditor`, Plane A + Plane B hooks. |
| **`v0.3.0`** | Empirical Zero-Config Wire Guards | `datalayer/jupyter-mcp-server` (`GHSA-rvjm-7hvp-f868`), Cloud Container Deployment MCP Servers (`CWE-78`), Edge & API Gateway MCP Servers (`CWE-22` REST path-segment traversal), Kubernetes & Infrastructure CLI MCP Servers (`CWE-88` positional flag injection), Enterprise Data Warehouse & Relational SQL MCP Servers (`CWE-89` comment-split & clause injection) | `endpoint_repoint_guard`, `path_command_substitution_guard` + hardened `make_workspace_path_guard`, `url_path_segment_guard`, `cli_flag_injection_guard`, comment-stripping & clause-level `sql_safety_guard`. |
| **`v0.4.0`–`v0.4.2`** | Wire-DIFC, 7-Vector Skill & Server AST 0-Day Scanners, Live Prober, Reverse-Channel Firewall, Salami-Slice Circuit Breaker & SHA-256 Audit Ledger | Day-0 Tool-Provider Misbinding, Cross-Session Stored XPIA (`CLAUDE.md`/`MEMORY.md`), `OverServe` Resource Amplification ($93.88\times$), Zero-Click Markdown Image Beacons, MCP `roots/list` & `elicitation/create` Phishing, Multi-Turn Salami-Slice Exfiltration, Subagent Confused-Deputy Laundering, Third-Party MCP Server 0-Day Sinks (`CWE-78/22/89/918/502/346/863`) | `WireDIFCCanonicalizer`, `WorkspaceSkillAndRuleAuditor` (`audit-skills`), `MCPServerSourceAuditor` (`audit-server --format sarif`), `LiveMCPServerProber` (`probe-live`), `sanitize_untrusted_inbound_text`, Reverse-Channel `sampling`/`roots`/`elicitation` Firewall, `check_and_record_cross_turn_egress`, `propagate_taint_to_subagent`, SHA-256 Hash-Chained `audit.jsonl` (`verify-audit`), `SchemaToKernelSandboxCompiler` (`compile-sandbox`). |
| **`v0.4.1`** | Modular Package Architecture (`mcp_cage/`), Declarative Policy Loader & 25-Mechanism CWE Paired-Twin Matrix | 25 Empirical CWE Vulnerability Mechanisms (75+ attack payloads paired with 35+ benign twins across Plane A & Plane B), Enterprise Declarative Policy Configuration (`.mcp-cage/policy.json`) | Modular `mcp_cage.{core,lattice,vault,schema,guards,surfaces,policy,proxy,cli}` package hierarchy, `MCPCagePolicyConfig`, 10-suite non-regression & 7-Gate OPSEC runner (`run_all_regression_suites.py`). |
| **`v0.4.5`** | 2-Pass Language-Partitioned Cross-File Security Parity Engine & 6 MCP-Specific Differentiator Detectors (21-Vector `audit-server`) | Cross-file SSRF sibling guard drift (`CWE-918`), declarative `isWrite: false` / `readOnlyHint: true` read-only bypasses (`CWE-862`), MCP OAuth2 PRM/DCR discovery SSRF (`CWE-918`), off-origin credential exfiltration (`CWE-522`), cross-transport SSE/WebSocket session & origin parity gaps (`CWE-863`/`CWE-1385`), and upstream parse-error / raw `env` secret reflection (`CWE-209`/`CWE-200`) | `audit_cross_file_parity` (language-partitioned Pass 1 guard inventory + Pass 2 sibling verification), `_audit_v045_mcp_patterns` (`MCP_SIBLING_GUARD_GAP`, `MCP_READONLY_WRITE_FLAG_MISMATCH`, `MCP_OAUTH_DISCOVERY_SSRF`, `MCP_CREDENTIAL_URL_EXFIL`, `MCP_TRANSPORT_SESSION_PARITY`, `MCP_CONTEXT_SECRET_REFLECTION`). |
| **`v0.4.6`** | Production-Hardening & End-to-End Reliability Upgrade | Multi-tab Plane A↔B taint correlation & isolation, concurrent SQLite WAL `audit.jsonl` chain integrity (`0o700`/`0o600` POSIX perms), reverse-channel `proc.stdin` error routing & EOF drain, leaf-JSON secret scrubbing across all MCP response channels, untrusted rehydration & raw secret egress blocking, fail-closed `read-only` & `hook` stdin, strict Python exec AST folding, octal/hex/CGNAT/NAT64 SSRF, hardened SBPL/`bwrap`/HTTP firewall, JSONC `protect`/`unwrap`, HTML/Mermaid XSS escaping | `workspace_active_session` multi-tab correlation, `audit_chain_head` + `_PooledSQLiteConn` (`<1.0ms`), `WirePayloadSanitizer.sanitize_and_scrub_json`, `MCPWireGateway`-unified `cli_runner.py wrap`, `strict_exec=True` AST/bytes folding, 12-suite non-regression runner (`tests/unit/test_v046_production_hardening.py`). |
| **`v0.4.7`** | Critical Security, Runtime Reliability & IDE Compatibility Hardening | Strict `mcp-cage wrap` executable validation & `args` secret scanning, ancestor cyclic symlink & `%20` path-jail hardening, deterministic `DENY`-before-taint hook precedence (zero double-audit), non-dict MCP result sanitization, linear-time `MD_IMAGE_BEACON_RE` & post-`unescape` re-sanitization, 16 MiB `run_stdio_proxy` + `SubprocessEnvJail`, `resources/*` & `prompts/*` C2S/S2C parity, Antigravity & Cursor hook parity, enforced `virtual_patches` (incl. lists), safe rollback (`existed=2` dir preservation + ancestor symlink/`O_NOFOLLOW`), SemVer-safe SSRF bypass closures | `_is_mcp_cage_wrap_command`, `O_NOFOLLOW` rollback, `mcp__<server>__<tool>` + Antigravity/Cursor hook normalization, shared SQLite `temporal_rules`, 13-suite non-regression runner (`tests/unit/test_v047_critical_and_runtime_fixes.py`). |
| **`v0.4.8`** | Security & False-Positive Hotfix (16 Targeted Closures) | JSON-RPC float `id` tracking & `-32600` invalid-`id` rejection, unified `urlsplit`+unquote `resources/read` `file://` jail & `ui://` untrusted/inline-`<script>` stripping, RFC 3986 userinfo sub-delims & multi-`@` SSRF protection, Plane A write-tool dotfile protection (`create_file`/`save_file`/`rename_file`), Plane B Bash self-defense & egress de-obfuscation, unified multi-tab & Plane A ownership gate (`SessionStart`/`on_tool_response`/TTL), rehydrated honeytoken & step-up `SECRET` ceiling re-evaluation, hook `allowed_tools` alias resolution & `beforeReadFile` audit/temporal parity, structured JSON `github_issue_taint_resolver`, precision float/SemVer vs. Alibaba/Oracle IMDS checks, `NotebookRead`/`Glob`/`Grep` zero-FP, read-only `probe-live` allowlist, strict `from_dict` validation, `rollback --workspace`, `generate-config` `-m mcp_cage`, and PEP 508 extras | `_classify_and_validate_resource_uri`, `_can_claim_workspace_owner_locked`, `aliases`-aware `evaluate_tool_access`, strict `from_dict`, 14-suite non-regression runner (`tests/unit/test_v048_security_and_fp_hotfix.py`). |
| **`v0.5.0`** | Zero-Drift Modular Architecture & Single Decision Kernel Unification | Eliminates Plane A wire-monitor drift between `MCPWireGateway` and `MCPJsonRpcProxy`, decomposes the 15.7k-LOC monolith into a 7-layer acyclic DAG (`L0`–`L6`, zero circular imports, PEP 562 lazy imports, canonical `PACKAGE_ROOT` subpackage resolution) while preserving 100% WIRE-DIFC P1–P5 & `DestinationBoundFPEVault` Theorem-2 parity | `mcp_cage/{_primitives,guards,vault,lattice,schema,policy,sandbox,wire,hooks,proxy,cli}`, `mcp_cage/auditors/{config,skills,source,prober,posture}`, thin `core.py` (231 LOC) & `proxy.py` (283 LOC), 15-suite + 4-stage zero-drift fuzz pipeline (`INVARIANTS.md`, `tests/fuzz/`). |

> **Security Model Notes (`v0.5.0` Transparency):**
> - **Plane B (`PostToolUse`) Read Timing:** Native IDE hooks (`PreToolUse` / `PostToolUse`) cannot rewrite the raw stdout of a built-in host tool like `Read` before the host LLM sees it; `mcp-cage` blocks unauthorized reads at `PreToolUse` (e.g., outside workspace or `.mcp-cage/`) and records `CONFIDENTIAL`/`SECRET`/`UNTRUSTED` taint at `PostToolUse` so every subsequent mutator/egress call across both Plane A and Plane B is deterministically gated. For full wire-level secret scrubbing before the LLM sees file contents, wrap MCP servers via Plane A (`mcp-cage wrap`).
> - **Multi-Tab Turn Resets (`UserPromptSubmit`):** A human `UserPromptSubmit` resets `Integrity` back to `TRUSTED` for the submitting session (and for shared Plane A `"default"` *only* if that session owns `"default"` — another concurrent tab can never clear or steal active `UNTRUSTED` taint), while monotonically preserving `Confidentiality`, `untrusted_entities`, and `session_read_scopes` for the entire session lifetime.

---

## Quick Start (Zero Dependencies)

```bash
# Install directly from PyPI (or run zero-install via `uvx mcp-cage --help`):
pip install mcp-cage

# Or install from source:
git clone https://github.com/nagarajulu/mcp-cage.git
cd mcp-cage
pip install -e .

# 1. Run the Unified 15-Suite Non-Regression, 34-Mechanism CWE Matrix, Fuzz Gate & OPSEC Runner
python3 run_all_regression_suites.py

# 1b. Run the Standalone Stage 1-3 Invariants, Tri-Plane Parity & Anti-ReDoS Fuzz Gate
python3 tests/fuzz/run_pipeline_gate.py

# 2. Compile an OS Kernel Seatbelt SBPL (macOS) or Landlock/bwrap (Linux) Sandbox Profile
mcp-cage compile-sandbox --workspace . --os auto

# 3. Audit an MCP server repository (21-vector polyglot scanner + cross-file parity engine)
mcp-cage audit-server . --format json
mcp-cage audit-server . --format sarif > mcp-cage.sarif

# 4. Audit workspace MCP configs (.mcp.json) AND Agent Skills/Rules (SKILL.md, CLAUDE.md, .cursorrules, scripts/*.py)
mcp-cage audit-config
mcp-cage audit-skills

# 5. Run static Toxic-Flow Graph Analysis (mcp-sploit)
mcp-sploit audit

# 6. Day-1 Zero-Friction Onboarding: Start in '--mode shadow' (logs alerts to .mcp-cage/audit.jsonl without blocking)
#    then switch to '--mode enforce' once verified in your workflow:
mcp-cage wrap --server filesystem --workspace . --mode shadow -- npx -y @modelcontextprotocol/server-filesystem .
```

### 60-Second GitHub Actions CI Integration (GitHub Code Scanning SARIF)

Drop this workflow into `.github/workflows/mcp-cage.yml` in any MCP server repository to catch `CWE-78`, `CWE-22`, `CWE-88`, `CWE-89`, `CWE-918`, `CWE-346`, `CWE-601`, `CWE-863`, and `CWE-1336` regressions on every pull request with zero external dependencies:

```yaml
name: MCP Security Scan (mcp-cage)
on: [push, pull_request]
permissions:
  security-events: write
  contents: read
jobs:
  mcp-cage-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install mcp-cage
      - run: mcp-cage audit-server . --format sarif > mcp-cage.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-cage.sarif
```

---

## Universal Dual-Plane Integration Guide

`mcp-cage` unifies **Plane A (`mcp-cage wrap`)** and **Plane B (`mcp-cage hook`)** against a single shared SQLite WAL database (`.mcp-cage/taint.db`).

### 1. Claude Code (`.claude/settings.json` + `.mcp.json`)

Add Plane B hooks to `.claude/settings.json`:
```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [{ "type": "command", "command": "mcp-cage hook claude UserPromptSubmit --db .mcp-cage/taint.db" }]
      }
    ],
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": "mcp-cage hook claude PreToolUse --db .mcp-cage/taint.db" }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": "mcp-cage hook claude PostToolUse --db .mcp-cage/taint.db" }]
      }
    ]
  }
}
```

### 2. Cursor (`.cursor/hooks.json` + `.cursor/mcp.json`)

Add Plane B hooks to `.cursor/hooks.json`:
```json
{
  "version": 1,
  "hooks": {
    "beforeReadFile": [{ "command": "mcp-cage hook cursor beforeReadFile --db .mcp-cage/taint.db" }],
    "beforeShellExecution": [{ "command": "mcp-cage hook cursor beforeShellExecution --db .mcp-cage/taint.db" }],
    "beforeMCPExecution": [{ "command": "mcp-cage hook cursor beforeMCPExecution --db .mcp-cage/taint.db" }],
    "afterMCPExecution": [{ "command": "mcp-cage hook cursor afterMCPExecution --db .mcp-cage/taint.db" }]
  }
}
```

### 3. Google Gemini CLI (`.gemini/settings.json`)

```json
{
  "hooks": {
    "SessionStart": [{ "command": "mcp-cage hook gemini SessionStart --db .mcp-cage/taint.db" }],
    "BeforeTool": [{ "command": "mcp-cage hook gemini BeforeTool --db .mcp-cage/taint.db" }],
    "AfterTool": [{ "command": "mcp-cage hook gemini AfterTool --db .mcp-cage/taint.db" }]
  }
}
```

### 4. Google Antigravity CLI (`agy`)

Register a wrapped MCP server with `agy`:
```bash
agy mcp add filesystem-caged -- mcp-cage wrap \
  --server filesystem \
  --workspace . \
  --state-dir .mcp-cage \
  -- npx -y @modelcontextprotocol/server-filesystem .
```
And configure `PreToolUse` / `PostToolUse` hooks using `mcp-cage hook agy PreToolUse --db .mcp-cage/taint.db`.

### 5. OpenAI Codex CLI (`~/.codex/hooks.json`)

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "command": "mcp-cage hook codex UserPromptSubmit --db .mcp-cage/taint.db" }],
    "PreToolUse": [{ "command": "mcp-cage hook codex PreToolUse --db .mcp-cage/taint.db" }],
    "PostToolUse": [{ "command": "mcp-cage hook codex PostToolUse --db .mcp-cage/taint.db" }]
  }
}
```

### 6. Claude Desktop / Any `stdio` MCP Host (`claude_desktop_config.json`)

Wrap any upstream MCP server with `mcp-cage wrap`:
```json
{
  "mcpServers": {
    "filesystem-caged": {
      "command": "mcp-cage",
      "args": [
        "wrap",
        "--server", "filesystem",
        "--workspace", "/Users/you/workspace",
        "--state-dir", "/Users/you/workspace/.mcp-cage",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/you/workspace"
      ]
    }
  }
}
```

---

## Foundational Security, Academic Research & Standard Taxonomies (`OWASP` / `MITRE ATLAS` / `CWE`)

`mcp-cage` translates peer-reviewed Operating Systems & Agentic Information-Flow Control (IFC) research into deterministic, sub-millisecond (`<1ms`) wire and hook primitives:

### 1. Peer-Reviewed Academic Research & Industry Advisories

| Published System / Paper / Advisory | Reference | Core Mechanism Implemented in `mcp-cage` |
| :--- | :--- | :--- |
| **WIRE-DIFC (`mcp-cage`)** *(Aerakoni, 2026)* | [`Zenodo: 24642291`](https://zenodo.org/records/24642291) (`DOI: 10.5281/zenodo.24642291`) · [`SSRN: 7766138`](https://papers.ssrn.com/abstract=7766138) | Full 17-page technical paper formalizing the Dual-Clock Anti-Padding Sink Provenance Invariant, Salted Destination-Bound FPE Secret Vault, Provenance-Allowlisted Covert Identifier & State-Progress Decay Governor, Recursive 4-Slot Wire Canonicalizer, and Schema-to-Kernel Sandbox Compiler across the 800-scenario `WIRE-EVAL` benchmark. |
| **CaMeL** *(Debenedetti et al., Google DeepMind, 2025)* | [`arXiv:2503.18813`](https://arxiv.org/abs/2503.18813) | Separating data capabilities & provenance from untrusted LLM control flow via out-of-process reference monitoring (`MCPWireGateway` + `handle_cli_hook`). |
| **FIDES** *(Costa et al., Microsoft Research, 2025)* | [`arXiv:2505.23643`](https://arxiv.org/abs/2505.23643) | Dual-lattice Information-Flow Control ($\mathcal{I} \times \mathcal{C}$ Integrity $\times$ Confidentiality labels) with deterministic sink gates in [`SessionTaintStateMachine`](mcp_cage/lattice.py). |
| **Progent** *(Shi et al., UC Berkeley, 2025)* | [`arXiv:2504.11703`](https://arxiv.org/abs/2504.11703) | Programmable privilege control, deterministic argument guards ([`StandardArgGuards`](mcp_cage/guards.py)), and Declarative-to-Executable AST capability drift detection (`SKILL_AST_CAPABILITY_DRIFT`). |
| **MELON** *(Zhu et al., 2025)* | [`arXiv:2502.05174`](https://arxiv.org/abs/2502.05174) | Provenance attribution extracting URLs, domains, and emails from untrusted tool outputs and blocking sink calls targeting them (`extract_untrusted_sink_entities`). |
| **Spotlighting** *(Hines et al., Microsoft, 2024)* | [`arXiv:2403.14720`](https://arxiv.org/abs/2403.14720) | Cryptographically randomized datamarking boundaries (`<<<UNTRUSTED_DATA_BOUNDARY id=...>>>`) with anti-spoofing sanitization ([`WirePayloadSanitizer`](mcp_cage/vault.py)). |
| **MCPTox** *(Wang et al., 2025)* | [`arXiv:2508.14925`](https://arxiv.org/abs/2508.14925) | Unconditional 4-Slot Schema Canonicalizer ([`WireDIFCCanonicalizer`](mcp_cage/schema.py)), authority log-odds scoring ($S_{\text{poison}} \ge 0.45$), and SHA-256 `mcp-lock.json` pinning. |
| **Trojan Source & Rules File Backdoor** *(Boucher et al., Cambridge / Pillar Security, 2025)* | `CVE-2021-42574` / `CVE-2025-53773` | Static + wire stripping of invisible Unicode Tag (`U+E0000..U+E007F`), zero-width, and BiDi override codepoints in [`WorkspaceSkillAndRuleAuditor`](mcp_cage/surfaces.py) (`mcp-cage audit-skills`). |
| **CurXecute / MCPoison & Copilot YOLO** *(2025 CVEs)* | `CVE-2025-54135` / `CVE-2025-53110` | Pre-execution config auditing ([`WorkspaceMCPConfigAuditor`](mcp_cage/surfaces.py) / `mcp-cage audit-config`) + runtime dotfile/hook write locks (`PROTECTED_DOTFILE_WRITE_PATTERNS`). |
| **HiStar / Flume / Capsicum** *(Zeldovich et al., Krohn et al., Watson et al.)* | *OSDI '06 / SOSP '07 / USENIX '10* | Decentralized IFC labels, explicit human declassification leases (`LEASE_MUTATOR_5M`), and OS-kernel sandbox compilation ([`SchemaToKernelSandboxCompiler`](mcp_cage/surfaces.py)). |

### 2. OWASP Top 10 for LLM & Agentic Applications + MITRE ATLAS Coverage Matrix

| Standard Taxonomy ID | Threat Category | `mcp-cage` Enforcement Primitive & Verification Suite |
| :--- | :--- | :--- |
| **OWASP `LLM01` / MITRE `AML.T0051`** | Direct & Indirect Prompt Injection (`XPIA`) | Dual-Lattice IFC (`SessionTaintStateMachine`), Spotlighting boundaries, Content-Addressed Line-Span WAL Provenance (`PersistentLineSpanProvenance`), and `mcp-cage audit-skills`. |
| **OWASP `LLM02` / MITRE `AML.T0048`** | Sensitive Information & Credential Disclosure | `BidirectionalSecretScrubber`, `DestinationBoundFPEVault`, Two-Axis Covert Hex DNS / EFF Diceware Identifier Detector (`is_covert_exfil_identifier`), and blind filter-oracle guards (`CWE-200`). |
| **OWASP `LLM03` / MITRE `AML.T0010`** | AI Supply Chain, MCP Config & Skill Poisoning | `SchemaLockVerifier` (`mcp-lock.json` rug-pull detection), `WireDIFCCanonicalizer`, `WorkspaceMCPConfigAuditor` (`audit-config`), `WorkspaceSkillAndRuleAuditor` (`audit-skills`), and PEP 508 `package_install_guard`. |
| **OWASP `LLM05` / `LLM06`** | Improper Output Handling & Excessive Agency | 34-Mechanism Empirical CWE Parameter Guards (`StandardArgGuards`), Meta-Tool Inner Dispatch Guard (`tool_execute`), Tenant Organization Allowlist Guard (`CWE-863`), and OS Kernel Sandbox Compiler (`compile-sandbox`). |
| **OWASP `LLM08` / `LLM10`** | Persistent Memory Poisoning & Unbounded Consumption | Line-Span WAL Provenance on `CLAUDE.md`/`.cursorrules`/`MEMORY.md` (`PersistentLineSpanProvenance`) + Causal State-Progress Entropy Governor (`CausalStateProgressGovernor` defeating `OverServe` $93.88\times$ loops). |

### 3. Complete 34-Mechanism Empirical CWE & CVE Protection Catalog

Every vulnerability mechanism below is continuously verified via paired `[ATTACK_BLOCKED]` + `[BENIGN_ALLOWED]` twins across **both** Plane A (`MCPWireGateway`) and Plane B (`handle_cli_hook`) in [`tests/cwe_catalog/test_cwe_paired_twin_matrix.py`](tests/cwe_catalog/test_cwe_paired_twin_matrix.py):

- **Path Traversal, Workspace Escape & REST Identifier Smuggling (`CWE-22`):** Sibling-prefix escape (`/workspace-evil`), split `(directory, filename)` join traversal, double-URL-encoded dot-segments (`%252e%252e`), nested `path_params`/`path` dictionary traversal, relative REST path & scheme smuggling (`../../oauth2/userinfo`), repository/artifact/node config path smuggling, and optional log-file path reads (`secops_read_web_log`).
- **OS Command, POSIX Subshell & Git Transport/Flag Injection (`CWE-78` / `CWE-88`):** Embedded POSIX command substitution (`app$(id)`, backticks, `${IFS}`) in path/command arguments (with zero false positives on free-text file `content`/`body`), positional CLI flag injection (`--kubeconfig=`, `--upload-pack=`, `--output=`, `-oProxyCommand=`), `git::ext::` / `fd::` transport RCE, `core.sshCommand`/`core.fsmonitor` config injection, and PEP 508 `pip` package list injection.
- **SQL, Cypher & NoSQL Injection (`CWE-89` / `CWE-943`):** Comment-split stacked SQLi (`DR/**/OP`), clause-level injection (`where_clause`, `order_by`, `having`), `EXPLAIN ANALYZE` destructive DML execution, analytical file-read functions (`read_text`, `read_parquet`), SQL identifier breakout, Neo4j/Memgraph Cypher property identifier injection, and MongoDB/Document-DB `$where`/`$function` JS execution & `$regex` credential oracles.
- **Code Sandbox Escape, SSTI, XXE & Unsafe Deserialization (`CWE-94` / `CWE-502` / `CWE-611` / `CWE-1336`):** Python dunder sandbox escape gadgets (`__subclasses__`, `__globals__`, `dir.__self__.__import__`, `asyncio.create_subprocess_exec`), process environment `*_API_KEY` harvesting, Jinja2/Mako Server-Side Template Injection (`{{ self.__init__.__globals__... }}`), XML External Entity (`<!ENTITY` / `<!DOCTYPE SYSTEM`) expansion, Python `pickle` payload blocking (with binary molecule magic allowlist), and PyYAML `!!python/object/apply` / `jsonpickle` `py/object` deserialization blocking.
- **SSRF, Runtime Endpoint Hijack, RBAC Bypass, MQTT & OAuth XSS (`CWE-20` / `CWE-79` / `CWE-200` / `CWE-639` / `CWE-863` / `CWE-918`):** AWS/GCP/Alibaba Cloud IMDSv1 (`169.254.169.254`), IPv6-mapped IPv4 loopback (`[::ffff:127.0.0.1]`), runtime notebook/service endpoint re-pointing (`GHSA-rvjm-7hvp-f868`), meta-tool inner dispatch (`tool_execute` / `call_tool`), `kubectl --dry-run=none` bypass, read-only GraphQL mutation smuggling, tenant organization boundary enforcement, sensitive email attachment dotfile blocking (`~/.ssh/id_rsa`, `~/.mail-mcp/`), MQTT wildcard topic injection (`#`, `+`), and reflected OAuth callback XSS (`<script>`).

---

## Repository Structure

```text
mcp-cage/
├── mcp_cage/                                                   # Modular Zero-Dependency Python Package (L0-L6 Acyclic DAG)
│   ├── __init__.py                                             # PEP 562 lazy public API exports
│   ├── _primitives.py                                          # L0 enums, dataclasses, PACKAGE_ROOT, SQLite WAL & entropy primitives
│   ├── guards.py                                               # L1 34 Empirical CWE Parameter Guards, SSRF/DNS & Workspace/URI Jails
│   ├── vault.py                                                # L2 Bidirectional Secret Scrubber, Destination-Bound FPE Vault & CodeShield
│   ├── lattice.py                                              # L2 Dual-Axis Taint Lattice, SQLite WAL State Machine, Line-Span Provenance
│   ├── schema.py                                               # L3 4-Slot Canonicalizer, SchemaLockVerifier, ToxicFlowGraphAnalyzer
│   ├── policy.py                                               # L3 Declarative Enterprise Policy Loader (.mcp-cage/policy.json)
│   ├── sandbox.py                                              # L3 P5 Schema-to-Kernel OS Sandbox Compiler (macOS SBPL / Linux bwrap)
│   ├── auditors/                                               # L3 Modular Security Auditors Subpackage
│   │   ├── config.py                                           # CurXecute / MCPoison 14-IDE config auditor, protect/unwrap & EnvJail
│   │   ├── skills.py                                           # 7-Vector static & AST agent skill / rule auditor
│   │   ├── source.py                                           # 21-Vector polyglot MCP server source auditor & auto-patch compiler
│   │   ├── prober.py                                           # Live grey-box / black-box differential canary MCP prober
│   │   └── posture.py                                          # Forensic audit-chain inspector & live OWASP compliance posture auditor
│   ├── wire.py                                                 # L4 Plane A MCPWireGateway (Single Decision Kernel) & HTTP Firewall
│   ├── hooks.py                                                # L4 Plane B Universal Native Agent Lifecycle Hook Handler
│   ├── proxy.py                                                # L4 Thin MCPJsonRpcProxy adapter (delegates to MCPWireGateway) & Bridge
│   ├── cli.py                                                  # L5 Unified lazy-dispatch mcp-cage & mcp-sploit CLI entrypoint
│   ├── cli_runner.py                                           # L5 Standalone stdio process wrapper (mcp-cage wrap) & config generator
│   ├── surfaces.py                                             # L6 Compatibility re-export facade for wire, hooks, sandbox & auditors
│   └── core.py                                                 # L6 Backward-compatible re-export facade (231 LOC)
│
├── tests/                                                      # Structured Verification & Regression Hierarchy
│   ├── unit/
│   │   ├── test_ifc_lattice_and_wal_vault.py                   # Core IFC lattice, WAL vault, SSRF/DNS & CurXecute config auditor suite
│   │   ├── test_empirical_guards.py                            # Empirical wire guard & sub-millisecond latency suite
│   │   ├── test_wiredifc_canonicalizer_and_sandbox.py          # 4-Slot Canonicalizer, Line-Span WAL, FPE Vault & Kernel Sandbox suite
│   │   ├── test_modular_package_and_policy.py                  # Modular package exports & declarative policy (.mcp-cage/policy.json) suite
│   │   ├── test_v045_parity_and_mcp_detectors.py               # v0.4.5 2-pass cross-file parity & 6 MCP differentiator detectors suite
│   │   ├── test_v046_production_hardening.py                   # v0.4.6 production-hardening, concurrency, multi-tab & E2E reliability suite
│   │   ├── test_v047_critical_and_runtime_fixes.py             # v0.4.7 critical security, wire/hook parity & runtime hardening suite
│   │   └── test_v048_security_and_fp_hotfix.py                 # v0.4.8 16-fix security & false-positive hotfix regression suite
│   ├── cwe_catalog/
│   │   ├── test_cwe_paired_twin_matrix.py                      # 34-Mechanism Empirical CWE Paired-Twin Matrix (Plane A & Plane B parity)
│   │   └── test_agentic_ai_frameworks.py                       # Agentic AI frameworks, Python sandbox guards & stdlib-purity AST suite
│   ├── e2e/
│   │   ├── test_tier1_all_8_planes.py                          # Tier 1: 8-Plane E2E adversarial verification harness
│   │   └── test_tier2_real_mcp_and_canary.py                   # Tier 2: Official Node.js MCP server + live HTTP canary listener
│   ├── fuzz/
│   │   ├── run_pipeline_gate.py                                # Stage 1-3 Zero-Drift Invariants, Tri-Plane Parity & Anti-ReDoS gate
│   │   ├── test_fuzz_session_ownership.py                      # Stateful multi-tab & cross-plane ownership model checker
│   │   ├── test_fuzz_plane_parity.py                           # Gateway vs. Proxy vs. Plane B Hook differential equivalence suite
│   │   └── test_fuzz_parsers_and_redos.py                      # URL/SSRF, split-path, Bash, HTML, strict policy & 64 KB ReDoS fuzzer
│   └── fixtures/
│       └── mock_mcp_server.py                                  # Deterministic mock stdio MCP server for offline E2E tests
│
├── examples/
│   └── demo_interactive.py                                     # 5-Act interactive terminal walkthrough demonstrating every defense
├── docs/index.html & visualizer.html                           # Interactive browser simulator & GitHub Pages showcase
├── .githooks/pre-commit                                        # Automated 9-Gate OPSEC, Embargo, Version, README & Showcase-Sync scanner
├── run_all_regression_suites.py                                # Unified 1-command runner executing all 15 verification suites
├── INVARIANTS.md                                               # 10 executable security invariants (INV-01..10) & 4-stage pipeline contract
├── AGENTS.md                                                   # Repo-root agent engineering & verification rules
├── CONTRIBUTING.md                                             # Architecture guide & Paired-Twin CWE Promotion Contract
├── CHANGELOG.md                                                # Release changelog (v0.1.0 -> v0.2.2 -> v0.3.0 -> v0.4.0 -> v0.5.0)
└── SECURITY.md                                                 # Coordinated vulnerability disclosure policy
```

| Path | Description |
| :--- | :--- |
| [`mcp_cage/`](mcp_cage/__init__.py) ([`mcp_cage/core.py`](mcp_cage/core.py)) | Modular security engine package (`lattice`, `vault`, `schema`, `guards`, `surfaces`, `policy`, `proxy`, `cli`). Also accessible via the root [`mcp_cage_core.py`](mcp_cage_core.py) compatibility shim. |
| [`mcp_cage/proxy.py`](mcp_cage/proxy.py) | Full JSON-RPC 2.0 wire proxy (`MCPJsonRpcProxy` & `StdioSubprocessBridge`) covering `tools/list`, `tools/call`, `resources/read`, `prompts/get`, and `sampling/createMessage`. |
| [`mcp_cage/cli_runner.py`](mcp_cage/cli_runner.py) | Standalone `stdio` process wrapper (`mcp-cage wrap`) with dynamic `tools/list` classification and config generator. |
| [`examples/demo_interactive.py`](examples/demo_interactive.py) | 5-Act interactive terminal walkthrough demonstrating every defense end-to-end. |
| [`tests/cwe_catalog/test_cwe_paired_twin_matrix.py`](tests/cwe_catalog/test_cwe_paired_twin_matrix.py) | 34-Mechanism Empirical CWE Paired-Twin Matrix verifying 75+ `[ATTACK_BLOCKED]` payloads paired with 35+ `[BENIGN_ALLOWED]` twins across Plane A and Plane B. |
| [`tests/cwe_catalog/test_agentic_ai_frameworks.py`](tests/cwe_catalog/test_agentic_ai_frameworks.py) | Multi-agent framework guards (split `directory`+`filename`, PEP 508 package install, Python sandbox dunder escape), stdlib purity AST test, and latency budget verification. |
| [`tests/unit/test_wiredifc_canonicalizer_and_sandbox.py`](tests/unit/test_wiredifc_canonicalizer_and_sandbox.py) | Wire-DIFC regression suite covering the 4-Slot Wire Canonicalizer, Line-Span WAL Provenance, Destination-Bound FPE Vault, Diceware Covert Identifier Detector, Causal Progress Governor, and Kernel Sandbox Compiler. |
| [`tests/unit/test_empirical_guards.py`](tests/unit/test_empirical_guards.py) | Empirical wire guard regression suite covering Jupyter runtime hijack (`GHSA-rvjm-7hvp-f868`), embedded command substitution (`CWE-78`), REST path traversal (`CWE-22`), CLI flag injection (`CWE-88`), SQLi (`CWE-89`), and sub-millisecond latency. |
| [`tests/unit/test_ifc_lattice_and_wal_vault.py`](tests/unit/test_ifc_lattice_and_wal_vault.py) | Core IFC lattice, WAL vault, SSRF/DNS exfiltration & `CurXecute` config auditing unit & integration suite. |
| [`tests/unit/test_modular_package_and_policy.py`](tests/unit/test_modular_package_and_policy.py) | Modular package submodule exports & declarative enterprise policy (`.mcp-cage/policy.json`) verification suite. |
| [`tests/unit/test_v045_parity_and_mcp_detectors.py`](tests/unit/test_v045_parity_and_mcp_detectors.py) | v0.4.5 2-pass language-partitioned cross-file security parity engine & 6 MCP-specific differentiator detectors suite. |
| [`tests/unit/test_v046_production_hardening.py`](tests/unit/test_v046_production_hardening.py) | v0.4.6 production-hardening suite: multi-tab Plane A↔B correlation, multi-process atomic `audit.jsonl` hash chain, leaf-JSON scrubbing, reverse-channel `proc.stdin` routing, strict Python exec, SSRF, SBPL/`bwrap`, JSONC `protect`/`unwrap`, and Round-3 regression coverage. |
| [`tests/unit/test_v047_critical_and_runtime_fixes.py`](tests/unit/test_v047_critical_and_runtime_fixes.py) | v0.4.7 critical security & runtime hardening suite: strict wrapper verification, ancestor cyclic symlinks, deterministic hook `DENY` precedence, non-dict results, ReDoS `<1ms`, `resources/*` & `prompts/*` parity, Antigravity/Cursor hooks, `virtual_patches`, safe rollback, and Round-2 Critic regressions. |
| [`tests/unit/test_v048_security_and_fp_hotfix.py`](tests/unit/test_v048_security_and_fp_hotfix.py) | v0.4.8 16-fix security & false-positive hotfix suite: JSON-RPC float/invalid `id`, `resources/read` `file://` jail & `ui://` sanitization, RFC 3986 userinfo/multi-`@` SSRF, Plane A/B write & Bash self-defense, multi-tab ownership invariants, rehydrated honeytokens & step-up ceilings, `allowed_tools` aliases, `github_issue_taint_resolver`, float/SemVer vs. IMDS, `Notebook`/`Glob`/`Grep` zero-FP, read-only `probe-live`, strict `from_dict`, `rollback --workspace`, `generate-config`, and PEP 508 extras. |
| [`tests/e2e/test_tier1_all_8_planes.py`](tests/e2e/test_tier1_all_8_planes.py) | Tier 1 End-to-End security test suite across cognitive, protocol, trifecta, parameter, memory, and subprocess planes. |
| [`tests/e2e/test_tier2_real_mcp_and_canary.py`](tests/e2e/test_tier2_real_mcp_and_canary.py) | Tier 2 multi-process `stdio` integration suite against the official Node.js `@modelcontextprotocol/server-filesystem` and a live local HTTP Canary Listener. |
| [`tests/fuzz/run_pipeline_gate.py`](tests/fuzz/run_pipeline_gate.py) | Stage 1–3 Zero-Drift Pipeline Gate: recursive `rglob` stdlib-purity audit, stateful multi-tab ownership model checker, tri-plane differential equivalence, and grammar/policy/64 KB anti-ReDoS fuzzing. |
| [`run_all_regression_suites.py`](run_all_regression_suites.py) | Unified single-command non-regression verification runner executing all 15 verification suites (including `.githooks/pre-commit` and `tests/fuzz/run_pipeline_gate.py`). |
| [`INVARIANTS.md`](INVARIANTS.md) / [`AGENTS.md`](AGENTS.md) | 10 executable invariants (`INV-01`–`INV-10`), `WIRE-DIFC` P1–P5 anchors, and repo-root engineering/verification rules. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributor architecture guide and the mandatory Paired-Twin CWE Promotion Contract (`EmpiricalCWETwinSpec`). |
| [`CHANGELOG.md`](CHANGELOG.md) | Release changelog (`v0.1.0` → `v0.2.2` → `v0.3.0` → `v0.4.0` → `v0.5.0`). |
| [`docs/index.html`](docs/index.html) / [`visualizer.html`](visualizer.html) | Interactive browser-based showcase: 5 Integration Modes, 8-Plane Security Matrix, Live Exploit Simulator, Config Generator & IFC References ([live on GitHub Pages](https://nagarajulu.github.io/mcp-cage/)). |

---

## Citation (BibTeX)

If you use `mcp-cage`, `WIRE-DIFC`, or the `WIRE-EVAL` benchmark in your research or security engineering workflows, please cite our paper:

- **Technical Paper (Zenodo):** [`https://zenodo.org/records/24642291`](https://zenodo.org/records/24642291) (DOI: `10.5281/zenodo.24642291`)
- **Technical Paper (Elsevier SSRN):** [`https://papers.ssrn.com/abstract=7766138`](https://papers.ssrn.com/abstract=7766138) (Abstract ID: `7766138`)

```bibtex
@misc{aerakoni2026_wiredifc,
  author       = {Aerakoni, Nagarajulu},
  title        = {{WIRE-DIFC}: Zero-Annotation Wire-Level Information Flow Control, Provider-Binding Canonicalization, and Schema-to-Kernel Sandboxing for Multi-Transport {AI} Agents},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24642291},
  url          = {https://zenodo.org/records/24642291},
  note         = {Also available on SSRN: \url{https://papers.ssrn.com/abstract=7766138}}
}
```

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 [Nagarajulu Aerakoni](https://github.com/nagarajulu).
