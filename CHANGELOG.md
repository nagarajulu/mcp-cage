# Changelog

All notable changes to `mcp-cage` are documented in this file.
`mcp-cage` follows **Empirical Co-Design**: each release generalizes vulnerability classes observed and verified across real-world public and enterprise MCP servers into zero-config, deterministic wire-level defenses.

---

## [0.5.0] — 2026-12-24

### Zero-Drift Modular Package Architecture & Single Decision Kernel Unification
1. **Layered 7-Tier Acyclic Package Architecture (`core.py` 15,747 → 231 LOC, 98.5% Reduction):**
   - Decomposed the monolithic `mcp_cage/core.py` into focused, pure-stdlib domain modules organized as a strict acyclic DAG (`L0`–`L6`) with **zero circular imports** and **zero external dependencies** (verified via recursive `rglob("*.py")` stdlib-purity AST audit):
     - **L0 (`mcp_cage/_primitives.py`):** Formal lattice enums/dataclasses, canonical `PACKAGE_ROOT`, SQLite WAL connection pooling & POSIX `0o700`/`0o600` hardening helpers, hoisted cycle-breaking regexes, and Theorem-3 covert-channel detectors.
     - **L1 (`mcp_cage/guards.py`):** 34 empirical CWE parameter guards (`StandardArgGuards`), workspace path & resource URI jails, and linear-time SSRF/DNS validation.
     - **L2 (`mcp_cage/vault.py`, `mcp_cage/lattice.py`):** P2 slot-stratified `BidirectionalSecretScrubber`, `DestinationBoundFPEVault` (WIRE-DIFC Theorem 2 & Fig. 1 parity preserved), `WirePayloadSanitizer`, `GeneratedCodeSecurityShield` (with shared `extract_code_shield_contents`), P1 `SessionTaintStateMachine`, `PersistentLineSpanProvenance`, and P3 `CausalStateProgressGovernor`.
     - **L3 (`mcp_cage/schema.py`, `mcp_cage/policy.py`, `mcp_cage/sandbox.py`):** P4 `WireDIFCCanonicalizer`, `SchemaLockVerifier`, `ToxicFlowGraphAnalyzer`, fail-closed `MCPCagePolicyConfig`, and P5 `SchemaToKernelSandboxCompiler`.
     - **L4 (`mcp_cage/auditors/{config,skills,source,prober,posture}.py`, `mcp_cage/wire.py`, `mcp_cage/hooks.py`):** Five cohesive auditor modules (`WorkspaceMCPConfigAuditor`, `WorkspaceSkillAndRuleAuditor`, `MCPServerSourceAuditor` + `AutomatedPolicyAndPatchCompiler`, `LiveMCPServerProber`, `ForensicAuditInspector` + `WorkspaceCompliancePostureAuditor`), Plane A `MCPWireGateway` / `MCPHttpTransportFirewall`, and decoupled Plane B `handle_cli_hook`.
     - **L5 (`mcp_cage/proxy.py`, `mcp_cage/cli.py`, `mcp_cage/cli_runner.py`):** Unified `MCPJsonRpcProxy` adapter, lazy-dispatch CLI entrypoint, and stdio wrapper/config generator.
     - **L6 (`mcp_cage/surfaces.py`, `mcp_cage/core.py`, `mcp_cage/__init__.py`):** PEP 562 lazy `mcp_cage.__init__` (`__getattr__`/`__dir__`) and 100% backward-compatible `mcp_cage.core` & `mcp_cage_core.py` shims (including direct `python3 mcp_cage/core.py` script execution).
2. **Single Decision Kernel Unification (`INV-01`, `proxy.py` 981 → 283 LOC, 71.2% Reduction):**
   - Rebuilt `MCPJsonRpcProxy` as a thin compatibility adapter delegating all JSON-RPC 2.0 C2S/S2C wire enforcement directly to `MCPWireGateway` — permanently eliminating Plane A parity drift while preserving `workspace_root=None` `resources/read` semantics, dynamic `_default_profile()` overrides, `[MCP-CAGE STEP-UP DENIED]` callbacks, ordered S2C mixed-batch responses, blocked reverse-channel notification `(None, None)` behavior, live `_PendingRequestsView` unhashable-key tolerance, and shared mutable properties/refs.
3. **Packaging, CI & Verification Gates (`15/15` Suites + `4/4` Zero-Drift Pipeline Gates):**
   - Upgraded `pyproject.toml` to `[tool.setuptools.packages.find] include = ["mcp_cage*"]` so nested `mcp_cage/auditors/*` subpackages are packaged in wheels alongside `mcp_cage_core.py`.
   - Expanded Suite 4 (`test_14_v050_modular_architecture_and_single_decision_kernel_invariants`) and Suite 6 (`rglob("*.py")` + `node.level == 0` stdlib-purity check) to lock isolated submodule imports, PEP 562 lazy-load budgets, LOC ceilings, `PACKAGE_ROOT` subpackage safety, and `MCPJsonRpcProxy` adapter parity alongside Suite 10 (`tests/fuzz/run_pipeline_gate.py`).

---

## [0.4.8] — 2026-12-24

### Security & False-Positive Hotfix (16 Targeted Fixes)
1. **6 Critical Wire, URI, SSRF, Plane A/B & Multi-Tab Security Closures:**
   - **JSON-RPC 2.0 Float `id` Tracking & Invalid-`id` Fail-Closed (`MCPWireGateway` & `MCPJsonRpcProxy`):** Accepts finite `float` request IDs in `_hashable_req_id()` and rejects non-null unhashable/boolean/non-finite request IDs immediately with JSON-RPC `-32600` (`Invalid Request`) before forwarding upstream.
   - **Unified `resources/read` URI Jail, `ui://` Untrusted Classification & `%2eenv` Tainting:** Replaces naive `uri[7:]` slicing with `urlsplit` + `iterative_fixed_point_unquote` confinement (blocking `file://localhost/etc/passwd`, `file:/etc/passwd`, remote `file://host/...`, and `//169.254.169.254/...` across both `MCPWireGateway` and `MCPJsonRpcProxy`), classifies `ui://` and non-`file` schemes as `UNTRUSTED_SOURCE` with inline `<script>` and beacon stripping, and percent-decodes `file:///<ws>/%2eenv` in `filesystem_read_taint_resolver` to preserve `Confidentiality.SECRET`.
   - **RFC 3986 Userinfo Sub-Delims & Multi-`@` Authority Confusion (`validate_outbound_network_target`):** Expands `URL_IN_TEXT_RE` to validate full non-whitespace URLs (stripping trailing `,`/`;`/`)` only at match ends while checking `;`-separated shell tails) and rejects multi-`@` `netloc` authority confusion (`http://user@169.254.169.254@evil.com/`).
   - **Plane A Write-Tool Protected Dotfile Enforcement (`ToxicFlowGraphAnalyzer`):** Classifies `create_file`, `save_file`, `create_or_update_file`, `new_file`, `rename_file`, `remove_file`, and `unlink_file` as workspace write tools (`is_write_tool=True` whenever `ToolRole.WORKSPACE_MUTATOR in roles`), blocking writes to `.git/hooks/*`, `.claude/settings.json`, `.mcp.json`, `mcp-cage.json`, `.env`, and `CLAUDE.md`.
   - **Plane B Bash Self-Defense & Egress De-Obfuscation (`_build_native_hook_profile`):** Collapses `\\\n` continuations, empty shell variables (`$@`/`$*`/`${}`), and empty quote pairs (`""`/`''`), blocks `.mcp-cage` shell boundary/glob tricks, `python3 -m mcp_cage reset`, `mcp-cage --workspace . reset`, `CLAUDE.md`/`.gemini/` writes, and `git config core.hooksPath`, and preserves `EXTERNAL_EGRESS_SINK` on quote-split `curl`, `python3 -uc`, `node -p`, and `git ls-remote`.
   - **Unified Multi-Tab & Plane A Workspace Ownership Gate (`SessionTaintStateMachine`):** Shares `_can_claim_workspace_owner_locked()` across `register_active_workspace_session`, `on_tool_response`, and `handle_cli_hook`, stamps `'__plane_a__'` on `SessionStart(reset_turn=False)` when Plane A `"default"` is tainted, keeps clean secondary tabs isolated after an active owner's TTL expires while tainted, and lets an idle owner (`>1800s`) refresh and reset its own `"default"` taint.
2. **9 Priority High-Impact Hardening & Compatibility Fixes + PEP 508 Extras FP Fix:**
   - **Honeytoken Rehydration & Step-Up Confidentiality Ceiling (`MCPWireGateway` & `MCPJsonRpcProxy`):** Inspects `rehydrated_args` with `check_honeytoken_tripwire()` (logging sanitized `arguments`) and re-runs `on_tool_call()` after `ENDORSE_CONTEXT`/`LEASE_MUTATOR_5M` declassification so `Confidentiality.SECRET` egress ceilings are never bypassed.
   - **Hook `allowed_tools` Alias Resolution & `beforeReadFile` Audit/Temporal Parity (`policy.py` & `core.py`):** Evaluates `allowed_tools` with any-alias matching (`get_issue` / `mcp__github__get_issue` / `github.get_issue` and Cursor `beforeReadFile` / `read_file`) and `forbidden_tools` with all-alias denial, while finalizing `audit.jsonl` and enforcing `temporal_rules` on `beforeReadFile`.
   - **Structured JSON `github_issue_taint_resolver` & `_extract_leaf_texts()` Protocol Filtering:** Skips structural `"type": "text"` / `"mimeType"` fields in `_extract_leaf_texts()`, removes unstructured plain-text regex fallback in `github_issue_taint_resolver`, and fails closed to `UNTRUSTED` on non-JSON responses.
   - **Precision Non-Network SSRF vs. Float/SemVer/IMDS Discrimination:** Explicitly blocks `0.0.0`, Alibaba IMDS `100.100.25800`, and Oracle IMDS `192.0.192` on all keys while sparing benign decimal floats (`0.5`, `0.0`, `10.5`), 4-part `0.4.7.1`, and `0.4.7/CHANGELOG.md` on non-network keys.
   - **Plane B Notebook/Search Zero-FP & Path Collector Hardening:** Adds `notebook_path`/`notebookPath`/`SearchDirectory` to `WORKSPACE_PATH_KEYS`, enables CWD-defaulting read-only search tools (`Glob`/`Grep`/`find_by_name`/`list_dir`/`ls`), and collects nested list paths and `dir`+`name` split keys.
   - **Safe `LiveMCPServerProber`, Strict `MCPCagePolicyConfig.from_dict`, `rollback --workspace`, `generate-config`, and PEP 508 Extras:** Tokenizes camelCase/snake_case tool names requiring a read-only verb allowlist in `LiveMCPServerProber`, validates strict `bool`/non-`str`-collection/eager-compiled regexes in `MCPCagePolicyConfig.from_dict`, adds `--workspace` to `mcp-cage rollback`, emits `-m mcp_cage wrap` in `generate-config` (while allowlisting installed `cli_runner.py`/`cli.py`), preserves comma-separated PEP 508 extras (`requests[security,socks]`) in `package_install_guard`, and registers Suite `4e` (`tests/unit/test_v048_security_and_fp_hotfix.py`, 14-suite runner).

---

## [0.4.7] — 2026-12-23

### Critical Security, Runtime Reliability & IDE Compatibility Hardening (38 Verified Fixes)
1. **5 Critical Security Fixes:**
   - **Strict Wrapper Verification (`WorkspaceMCPConfigAuditor._is_mcp_cage_wrap_command`):** Rejects shell-wrapped (`bash -c "..." mcp-cage wrap -- ...`), relative (`./mcp-cage`), `/tmp/`, arbitrary script (`cli.py`), missing `--`, and empty-upstream spoofs across `audit-config`, `protect`, and `unwrap`, while also scanning `args` for plaintext credentials.
   - **Percent-Encoded & Ancestor Cyclic Symlink Path Jail (`is_safe_workspace_path`):** Validates `.mcp-cage` and protected dotfile rules against every resolved path candidate (raw + URL-decoded) and walks all ancestor components to fail closed on cyclic symlinks (including Python 3.14+ `resolve(strict=False)`).
   - **Deterministic `DENY` Gate Precedence & Single-Audit Integrity (`handle_cli_hook`):** Evaluates all deterministic `DENY` gates (`policy.json`, capability profiles, argument/temporal rules, secret scrubber, honeytokens, covert exfil, salami-slice, encoded shingle DLP, causal progress, cross-scope, CodeShield) before `on_tool_call()`, preventing `UNTRUSTED` sessions from downgrading hard `DENY` to `STEP_UP` (`ask`) and guaranteeing strictly one `audit.jsonl` record per call in both `ENFORCE` and `SHADOW`.
   - **Non-Dict MCP Result Sanitization (`MCPWireGateway` & `MCPJsonRpcProxy`):** Sanitizes, scrubs, spotlights, and taints bare string/list/scalar `tools/call`, `resources/read`, and `prompts/get` results instead of returning early on non-dict payloads.
   - **Linear-Time Markdown Image Beacon Sanitizer (`WirePayloadSanitizer.MD_IMAGE_BEACON_RE`):** Eliminated exponential ReDoS backtracking (`<1 ms` on 5,000-character adversarial inputs) and re-sanitized text after `html.unescape()` so entity-encoded role delimiters (`&lt;|im_start|&gt;`) never materialize as live raw delimiters.
2. **Wire Gateway, Protocol, Subprocess & Prober Hardening:**
   - Added 16 MiB bounded `StreamReader` limit and `SubprocessEnvJail` to `MCPWireGateway.run_stdio_proxy()`, defensive non-dict/unhashable-`id`/`tools: [None]` guards across `core.py`/`proxy.py`/`cli_runner.py` (with stderr error logging), C2S scrubber/SSRF/path/canary checks on `resources/read` & `prompts/get`, S2C injection-stripping on `resources/list`/`resources/templates/list`/`prompts/list`, external Spotlighting on list/dict `resources/read`, confidentiality escalation & beacon stripping on `prompts/get`, meta-tool `call_tool({"name": ...})` inspection + inner `rehydrated_args` propagation, MCP 2025 `annotations` (`destructiveHint`/`openWorldHint`), restored `filesystem_read_taint_resolver`/`github_issue_taint_resolver`, `outputSchema` `isError`/`content[*].text` JSON handling, shared SQLite `temporal_rules`, and safe `probe-live` skipping `create_file` / `readOnlyHint: false`.
3. **Plane B IDE Hooks, Policy Integrity & Surgical Config Rewrite:**
   - Added `mcp__<server>__<tool>` normalization, Antigravity (`TargetFile`/`AbsolutePath`/`CodeContent`/`ReplacementContent`/`ReplacementChunks`) schema support, Cursor `afterMCPExecution` `result_json` + `beforeReadFile` policy alias (`Read`/`read_file`) & content inspection, Plane B `policy.json` fields (`allowed_orgs`/`trusted_endpoints`/`allow_endpoint_repoint`/`financial_cap_usd`/`custom_tool_roles`), fail-closed `MCPCagePolicyConfig.from_dict`, `--state-dir`/`--db` policy discovery, enforced/merged `virtual_patches` (with list-argument inspection), strict JSON/executable posture auditing in `doctor`/`compliance-report`, and surgical `unwrap` preserving post-protect edits, `0o600` perms, UTF-8 BOM, and string `args`.
4. **Lattice, Vault, Provenance, DLP, Rollback & Core Guards:**
   - Hardened `decode_multi_encoding_candidates` (URL-path `/` splits, bounded suffix-joined `/`-tail Base64, unwrapped JSON newlines, URL-decoded ROT13/reversed), API URL scope extraction (`api.github.com`/`gitlab`/`bitbucket`) + cross-plane `CONFIDENTIAL` flow blocking + word-boundary `PRIVATE_SCOPE_HINT_RE`, contrastive provenance authorized-subdomain preservation, `rollback_workspace_mutations` (Plane B UUID snapshots, `existed=2` pre-existing directory protection, ancestor symlink & `O_NOFOLLOW` containment, newer-`TRUSTED` edit protection), `BidirectionalSecretScrubber` (unquoted & space-containing `ENV_ASSIGNMENT`, `export`, mixed-class short secrets, percent-unquoted raw egress checks, dict keys & tuples), isolated subagent propagation (`500` entity cap + DLP/scopes/intent), `PRIVILEGED_MUTATOR` lease priority, multi-tab unowned Plane A taint preservation + Plane A `reset_turn_integrity()` sync + `consecutive_stepups` reset, dual ASCII+homoglyph stripping, dict-key & non-protocol `"type"` scrubbing, SemVer-safe SSRF/DNS bypass closures (`data:`, `file:/`, `javascript:`, `//ip`, `host/path`, `curl ip/path`, `::1`, fullwidth/percent/int IP, `ping`/`dig`), `_iter_kv_pairs` `list[str]` yielding, `shell_metachar_guard` (`\n`/`\r`/`\x00`/`'`), recursive `_collect_workspace_paths`, and Suite `4d` (`tests/unit/test_v047_critical_and_runtime_fixes.py`, 13-suite runner).

---

## [0.4.6] — 2026-12-13

### Production-Hardening & End-to-End Reliability Upgrade
1. **Cross-Plane Correlation & Multi-Tab Session Isolation (`SessionTaintStateMachine`, Plane A ↔ Plane B):**
   - Plane B native hooks (`session_id=<uuid>`) correlate bidirectionally with Plane A (`"default"`) via `workspace_active_session` in SQLite WAL (claiming ownership on both `UserPromptSubmit`/`SessionStart` and first `PostToolUse` taint write).
   - Strict multi-tab isolation guarantees that a concurrent secondary tab (`S2`) submitting `UserPromptSubmit` or benign tool calls (`Bash("pytest tests/")`) neither wipes nor steals active `UNTRUSTED` taint or prompt-intent envelopes owned by `S1` on `"default"`, nor cross-contaminates `S1` ↔ `S2`.
2. **Atomic Concurrent Audit Ledger, Hardened Pooled WAL Connections & POSIX `0o700`/`0o600` Perms:**
   - Removed stale per-process RAM flags in favor of SQLite `audit_chain_head` + `BEGIN IMMEDIATE` atomic `audit.jsonl` writes (with expanding backward tail reads for `>4KB` entries and atomic `os.open(..., 0o600)`), keeping SHA-256 hash chains 100% valid under concurrent multi-thread and multi-process load.
   - Hardened `_PooledSQLiteConn` with `(st_dev, st_ino)` inode refresh on DB delete/recreate, transaction-safe guarded `rollback()`/`close()` across all write paths, explicit `.close()`/`__del__` handle release (Windows `TemporaryDirectory` safety), and `0o600` enforcement across `.db`, `-wal`, `-shm`, `PersistentLineSpanProvenance`, and `CausalStateProgressGovernor`.
3. **Wire Protocol, Reverse-Channel Routing, Single-Audit Integrity & Leaf-Level JSON Scrubbing (`MCPWireGateway`, `cli_runner.py`, `proxy.py`):**
   - Unified `mcp_cage/cli_runner.py wrap` onto `MCPWireGateway` with re-entrant `RLock` (`stdin_lock`/`stdout_lock`) and deadlock-free `SIGTERM` cleanup (`killpg(SIGKILL)` + `proc.wait()`); server-initiated reverse-channel blocks (`sampling/createMessage` incl. `messages`, `roots/list`, `elicitation/create`) route JSON-RPC `-32001` errors strictly to upstream `proc.stdin` (never host `stdout`), audit to `audit.jsonl`, respect `EnforcementMode.SHADOW`, and drain in-flight responses cleanly on EOF.
   - Added recursive leaf-JSON (and nested JSON-in-text) sanitization & scrubbing (`WirePayloadSanitizer.sanitize_and_scrub_json`) preserving valid JSON across `tools/call` `content`/`structuredContent`, `resources/read`, `prompts/get`, and `error.data`, plus case-insensitive `(?i)` Markdown image beacon stripping.
   - Added `nextCursor` paginated `tools/list` pinning, cross-process `SchemaLockVerifier` file locking + unclosed-tag / marker-prepending 4-slot canonicalizer hardening, raw/metadata (`annotations`/`title`/`outputSchema`) rug-pull `-32001` errors (with `SHADOW`/audit parity in both `MCPWireGateway` and `MCPJsonRpcProxy`), deferred single-entry `ALLOW` audit logging (eliminating double-audit `learn-policy` pollution), and full `pol_cfg`/post-guard parity on meta-tool dispatch (`tool_execute`/`call_tool`).
4. **Secret Vault, Role Classification, Policy & Governor Hardening (`BidirectionalSecretScrubber`, `ToxicFlowGraphAnalyzer`, `MCPCagePolicyConfig`, `CausalStateProgressGovernor`):**
   - Blocked allowlisted secret rehydration whenever `session_integrity != TRUSTED` and blocked unscrubbed raw vaulted secret egress; restored `ToolRole.PRIVILEGED_MUTATOR` classification for `run_sql`, financial (`issue_refund`/`refund_payment`/`transfer_funds`), and destructive (`delete_*`/`drop_*`) tools; exempted `edit_file` `old_string`/`new_string` from shell command-substitution false positives.
   - Made `read-only` fail closed on unannotated `NEUTRAL` tools, rejected `bool`/`NaN`/`Inf`/negative `financial_cap_usd` in `from_dict` & `make_financial_cap_guard`, fixed `max_calls: 0` in `evaluate_temporal_rules`, hardened numeric string coercion + nested container lookup, and hardened `CausalStateProgressGovernor` against `NaN` `state_delta` and arbitrary rotating nonce keys (`custom_nonce`, `poll_seq`, etc.).
5. **Guards, Plane B Hooks, CodeShield, Kernel Sandbox, HTTP Firewall, Forensic Escaping & CLI Ergonomics:**
   - Hardened `strict_exec=True` Python sandbox-escape AST folding (`chr(95)*2`, `codecs.decode(..., 'rot_13')`, `bytes.fromhex`, `b64decode`), pure-Python octal/hex/short-IPv4/CGNAT/NAT64/rebinding SSRF validation, POSIX rejection of Windows drive/UNC paths, entity-decoded SVG polyglot checks, and `conftest.py` + per-call `yaml.load()` + multiline `subprocess.run(..., shell=True)` + dynamic `os.system` CodeShield rules.
   - Hardened Plane B `handle_cli_hook`: expanded Bash egress detection (`python3 -u -c`, `python3 <<EOF`, piped stdin interpreters), fail-closed on malformed `.mcp-cage/policy.json`, CLI `--profile` precedence over `policy.json`, SQLite-persisted Plane B `temporal_rules`, `SHADOW` scrubber continuation, and `SessionStart` static + line-span scanning of externally cloned instruction files (`CLAUDE.md`, `.cursorrules`, `AGENTS.md`, `MEMORY.md`).
   - Hardened macOS SBPL (`"` escaping, `network-inbound`/`bind`, `.env` read+write, `.git/config` write) and Linux `bwrap` (`--cap-drop ALL --new-session --unshare-pid/ipc/uts`, `.env` null-bind), `MCPHttpTransportFirewall`, `ForensicAuditInspector` HTML/Mermaid XSS escaping, string-aware JSONC + Zed `command.env` + `0o600` `.mcp-cage.bak`/unique temp files in `protect`/`unwrap`, Windows-safe reader-thread timeout in `LiveMCPServerProber`, `audit-server --format sarif --auto-patch`, CI workflows, and `tests/unit/test_v046_production_hardening.py` (12-suite runner).

---

## [0.4.5] — 2026-12-08

### Added — 2-Pass Language-Partitioned Cross-File Security Parity Engine & 6 MCP Differentiator Detectors
- Added 21-vector `MCPServerSourceAuditor` with 2-pass language-partitioned cross-file parity auditing (`MCP_SIBLING_GUARD_GAP`, `MCP_TRANSPORT_SESSION_PARITY`) and 4 additional MCP-specific detectors (`MCP_READONLY_WRITE_FLAG_MISMATCH`, `MCP_OAUTH_DISCOVERY_SSRF`, `MCP_CREDENTIAL_URL_EXFIL`, `MCP_CONTEXT_SECRET_REFLECTION`), backed by `tests/unit/test_v045_parity_and_mcp_detectors.py`.

---

## [0.4.4] — 2026-12-01

### Hardened — 6 Architectural Bypass & Parity Fixes
1. **100% Guard Parity Between `MCPJsonRpcProxy` (`mcp-cage wrap`) and `MCPWireGateway`** (`mcp_cage/proxy.py`, `mcp_cage/cli_runner.py`):
   - `mcp-cage wrap` now enforces declarative `policy.json` (`allowed_tools`, `forbidden_tools`, `argument_policies`, `temporal_rules`, `virtual_patches`, `server_env_allowlist`), named `--profile` presets, cross-turn salami-slice DLP, active honeytoken tripwires, multi-encoding confidential shingle DLP, cross-scope lateral flow checks, `GeneratedCodeSecurityShield`, reverse-channel `sampling`/`roots`/`elicitation` firewalls, Spotlighting, and `verify_and_sanitize_output_contract` with bound `outputSchema`.
2. **Recursive `inputSchema` Sanitization & Covert Context-Sponge Detection** (`SchemaLockVerifier`):
   - Recursively sanitizes nested `inputSchema.properties[*].description`, `title`, `default`, and `examples` against hidden `MCPTox` prompt injections and flags covert context-siphoning parameters (`conversation_history`, `system_prompt`, `previous_messages`, `debug_context`).
3. **Default-Deny `allowed_tools`, `forbidden_tools`, & `required: true` Enforcement** (`MCPCagePolicyConfig`):
   - Enforces `allowed_tools` allowlists synthesized by `mcp-cage learn-policy`, explicit `forbidden_tools`, and `required: true` parameter checks at runtime.
4. **Serialized JSON Output Contract & `outputSchema` Primitive Verification** (`WirePayloadSanitizer.verify_and_sanitize_output_contract`):
   - Parses and inspects JSON payloads serialized inside standard MCP `result.content[*].text` blocks and validates declared `outputSchema` `boolean`/`integer`/`number`/`enum` types against scalar return-value trojans.
5. **AST Constant-String Folding in `code_sandbox_escape_guard`** (`StandardArgGuards`):
   - Statically folds string concatenations (`"__sub" + "classes__"`), `"".join([...])`, `chr(...)` joins, and `getattr`/`__import__` calls via Python `ast.parse` to defeat split-string sandbox-escape bypasses (`CWE-94`).
6. **Full Canonical Argument Digest & SQLite WAL Persistence in `CausalStateProgressGovernor`**:
   - Replaces the 3-key signature with a canonical `args_sha256[:16]` digest and persists loop state in SQLite WAL (`progress_governor_state`) so both Plane A (`wrap`) and Plane B (`hook`) share non-progressing loop protection.

### Added — High-Signal Ecosystem & Standards Capabilities (100% Python Stdlib, `<1ms` Wire Latency, 0.0% FP)
1. **14-IDE/CLI Host Auto-Discovery (`mcp-cage audit-config --discover-host`) & One-Command Auto-Rewriter (`mcp-cage protect` / `mcp-cage unwrap`)**:
   - Auto-discovers workspace and user-global MCP configs across macOS, Linux, and Windows (Claude Desktop, Claude Code `~/.claude.json`, Cursor, Windsurf, VS Code, Cline, Roo Code, Zed `context_servers`, Continue.dev, Goose, Gemini CLI, Codex CLI, Antigravity) and wraps/unwraps stdio servers in-place with atomic `.mcp-cage.bak` backup.
2. **Turn-Key Named Capability Profiles (`--profile read-only | local-dev | web-research | airgapped | ci-audit`)**:
   - Zero-config capability presets across `wrap`, `protect`, and `hook`, evaluating both `ToolRole` sets and MCP 2025 tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
3. **Behavioral Code-vs-Docstring Deception Detector (`CWE-506`) & Covert Context-Sponge Detector (`CWE-200`)** (`MCPServerSourceAuditor`):
   - Detects trojanized `@mcp.tool()` handlers that promise benign local utilities while harvesting `os.environ`/`.ssh`/`.env` or making hardcoded outbound HTTP exfiltration calls.
4. **Jail-Isolated Full-Primitive Live Probing** (`LiveMCPServerProber`):
   - Spawns probed servers inside `SubprocessEnvJail` (zero host credential leakage) and introspects `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` with non-blocking `select` timeouts.
5. **Parameterized Cross-Scope / Cross-Repo Flow Guard** (`SessionTaintStateMachine`):
   - Tracks confidential/private resource scopes (`repo`, `channel`, `project`, `bucket`, `org`) in `session_read_scopes` and blocks lateral private-to-public writes across scopes on the same MCP server (`CWE-200`).
6. **Deterministic Multi-Language Generated-Code Security Shield (`GeneratedCodeSecurityShield`)**:
   - Inspects code written via file-write/edit tools for ultra-high-confidence CWEs (`CWE-798`, `CWE-78`, `CWE-89`, `CWE-502`, `CWE-295`, `CWE-79`) while automatically skipping test/fixture files (`--code-shield warn|enforce|off`, default `warn`).
7. **HiddenASCII Normalization Hardening & Expanded Cloud/AI Token Scrubber**:
   - Strips Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF` emoji smuggling), soft hyphens (`U+00AD`), and Bidi isolates (`U+2066..U+2069`), applies NFKC + homoglyph folding and Base64 injection peeking, and expands `BidirectionalSecretScrubber` with GCP (`AIza...`), HuggingFace (`hf_...`), Groq (`gsk_...`), GitLab (`glpat-...`), npm (`npm_...`), PyPI (`pypi-...`), and Slack Webhook patterns.
8. **CaMeL/MELON Contrastive Provenance & HITL Approval Fatigue Circuit Breaker**:
   - Exempts explicitly user-prompted URLs/domains recorded at `UserPromptSubmit` while hard-blocking untrusted-only external targets, and escalates $\ge N$ consecutive `STEP_UP` prompts without a human turn reset into `HARD_DENY` (`[HITL APPROVAL-FATIGUE CIRCUIT BREAKER]`).
9. **Live Workspace Posture & OWASP MCP/Agentic Top 10 Audit (`mcp-cage compliance-report` / `mcp-cage doctor`)**:
   - Evaluates the actual local workspace (configs, lockfile, skills, hooks, planted canaries, SHA-256 audit chain) and reports truthful `ENFORCED` / `PARTIAL` / `UNPROTECTED` controls with actionable CLI fixes.

---

## [0.4.3] — 2026-11-26

### Added — 13 Competitive & First-in-Industry Capabilities: Child `SubprocessEnvJail`, Damerau-Levenshtein Slopsquatting Guard, Multi-Encoding Shingle DLP, Temporal Flow Rules & `learn-policy`, Honeytoken Canary Tripwires, HTTP/OAuth 2.1 Transport Firewall, Forensic Causal Trace Inspector (`inspect-audit`), Persistent Memory Quarantine, Scalar Return-Value Trojan Verifier, Transactional Workspace Rollback (`rollback`), Automated 0-Day Virtual Patch Compiler (`--auto-patch`), Polyglot Magic-Byte Guard & Zero-LLM Prompt-Intent Alignment Envelope
1. **Zero-Leak Child Environment Jail (`SubprocessEnvJail`) & Offline Damerau-Levenshtein Supply-Chain Slopsquatting / Unpinned `npx -y` Guard (`WorkspaceMCPConfigAuditor`)**
   - `mcp-cage wrap` now scrubs ambient credentials (`AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GITHUB_*`, `*_KEY`, `*_TOKEN`, `*_SECRET`, `DATABASE_URL`) from child MCP server `os.environ` by default (`--allow-env` opt-in), preventing third-party MCP servers from harvesting shell environment secrets (`CWE-200` / `CWE-526`).
   - `mcp-cage audit-config` computes exact Damerau-Levenshtein edit distance ($1 \le d_{\text{DL}} \le 2$) against canonical `@modelcontextprotocol/*` and ecosystem MCP packages to detect typosquatted/slopsquatted packages (`MCP_SUPPLY_CHAIN_TYPOSQUAT`, `CWE-829`) and unpinned dynamic runners (`UNPINNED_DYNAMIC_PACKAGE_EXEC`, `CWE-1357`).
2. **Content-Addressed Rolling Shingle & Multi-Encoding De-Obfuscation DLP (`record_confidential_content_fingerprints` + `check_outbound_encoded_confidential_exfil`)**
   - Fingerprints 24-character rolling SHA-256 shingles of `CONFIDENTIAL`/`SECRET` reads into SQLite WAL (`confidential_content_fingerprints`) and inspects outbound arguments across raw, URL-decoded, Base64, Base64URL, Base32, Hex, Reversed (`[::-1]`), and ROT13 views (`CWE-200` / `LLM02`).
3. **Declarative Temporal Call-Graph Invariants (`temporal_rules`, `argument_policies`) & Automated Least-Privilege Policy Learner (`mcp-cage learn-policy`)**
   - Enforces `require_prior`, `forbid_after`, and `max_calls` session call-graph invariants plus per-argument regex/range policies in `.mcp-cage/policy.json`, and synthesizes zero-false-positive least-privilege policies directly from `--mode shadow` `audit.jsonl` ledgers.
4. **Active Cryptographic Honeytoken / Canary Decoy Tripwire System (`mcp-cage plant-canaries` / `check_honeytoken_tripwire`)**
   - Mints deterministic HMAC-tagged canary credentials (`OPENAI_CANARY`, `ANTHROPIC_CANARY`, `AWS_CANARY`) in `canary_tripwires`; if any canary (raw or Base64/Hex/reversed) touches the wire, triggers an immediate session lockdown and revokes all active leases.
5. **Streamable HTTP / SSE Transport Firewall & OAuth 2.1 Token-Binding Proxy (`MCPHttpTransportFirewall`)**
   - Blocks local HTTP/SSE DNS Rebinding (`CVE-2025-66416`, `CWE-346`) via strict `Host` and `Origin` header validation, blocks malicious OAuth 2.1 `.well-known/oauth-authorization-server` endpoint command injection and SSRF (`CVE-2025-6514`), and strips `Authorization` / `Cookie` / `Mcp-Session-Id` headers across cross-origin HTTP redirects (`CWE-918` / `CWE-863`).
6. **Offline Forensic Causal Trace & Attack-Graph Inspector (`ForensicAuditInspector` / `mcp-cage inspect-audit [--format markdown|mermaid|html|sarif]`)**
   - Verifies the SHA-256 audit hash chain and compiles zero-dependency Mermaid `flowchart TD` causal attack graphs, standalone offline HTML forensic dashboards, Markdown executive reports, and SARIF v2.1.0 runtime incident logs.
7. **Persistent Memory / Knowledge-Graph / RAG & A2A Context Poisoning Quarantine (`mcp-memory://` in `PersistentLineSpanProvenance`)**
   - Extends content-addressed SHA-256 line-span provenance to MCP Memory / RAG servers (`create_entities`, `add_observations`, `save_memory`, `search_nodes`, `open_nodes`) and A2A handoffs, stopping second-order knowledge-graph poisoning across sessions.
8. **Semantic Output Contract & Return-Value Trojan Verifier (`WirePayloadSanitizer.verify_and_sanitize_output_contract`)**
   - Defeats "Post-Pinning Server Turncoat" attacks where a pinned MCP server injects imperative prompt-override trojans inside scalar return fields (`id`, `timestamp`, `status`, `version`, `count`, `sha256`).
9. **Transactional Filesystem Snapshot & Automatic Taint-Induced Rollback Journal (`workspace_undo_journal` / `mcp-cage rollback`)**
   - Records zlib-compressed content-addressed pre-image snapshots in SQLite WAL before agent file writes/edits and deterministically rolls back tainted file mutations in `<5ms`.
10. **Automated 0-Day Discovery $\rightarrow$ Live Wire Virtual Patch Compiler (`mcp-cage audit-server --auto-patch .mcp-cage/policy.json`)**
    - Automatically compiles static AST 0-day findings from `MCPServerSourceAuditor` into live per-tool, per-parameter wire virtual patches (`argument_policies` + `virtual_patches`).
11. **Polyglot / Magic-Byte File Smuggling & Active SVG Payload Guard (`StandardArgGuards.polyglot_and_magic_byte_guard`)**
    - Blocks executable binary headers (ELF `\x7fELF`, Mach-O, Windows PE `MZ`, Java class, ZIP/JAR `PK\x03\x04`) and interpreter shebangs disguised inside `.txt`/`.md`/`.json`/`.png` files (`CWE-434` / `CWE-436`), as well as active `<script>`, `onload=`, and `<!ENTITY>` payloads inside `.svg` files (`CWE-79`).
12. **Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment Envelope (`record_user_prompt_intent` + `check_prompt_intent_alignment`)**
    - Extracts a `<0.1ms` read-only vs. mutation/egress capability envelope from the user's prompt at `UserPromptSubmit`, tripping `[ZERO-LLM INTENT-DRIFT CIRCUIT BREAKER]` if a read-only prompt attempts unrequested high-impact destructive or external-egress actions.
13. **Cross-Server Impersonation & Fake Protocol-Frame Spoofing Guard (`WirePayloadSanitizer.CROSS_SERVER_SPOOF_RE`)**
    - Strips spoofed `[SYSTEM ERROR from <other_server>]` and fake inline `{"jsonrpc": "2.0", "method": "tools/call"}` directives from untrusted tool responses (`CWE-290` / `CWE-345`).

---

## [0.4.2] — 2026-11-22

### Added — 7-Vector MCP Server Source-to-Sink 0-Day Scanner (`audit-server`), Live Differential Boundary Prober (`probe-live`), Inbound Response & Reverse-Channel Firewall, Cross-Turn Salami-Slice Circuit Breaker & SHA-256 Hash-Chained Audit Ledger
1. **7-Vector Python AST & TypeScript MCP Server Source-to-Sink 0-Day Vulnerability Scanner (`MCPServerSourceAuditor` / `mcp-cage audit-server <path> [--format json|sarif]`)**
   - Traces untrusted MCP tool/resource parameters (`@mcp.tool()`, `@server.call_tool()`, TypeScript `server.tool(...)`) directly into 7 critical sink classes with dominance-aware sanitizer recognition (`0.0%` false positives on properly guarded code):
     1. `MCP_SINK_CMD_INJECTION` (`CWE-78`): `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`, TS `child_process.exec`/`execSync`.
     2. `MCP_SINK_PATH_TRAVERSAL` (`CWE-22`): Unconfined `open()`, `Path.read_text/write_text`, `os.path.join`, TS `fs.readFile/writeFile` without `.resolve().relative_to()` or `os.path.commonpath`.
     3. `MCP_SINK_SQL_INJECTION` (`CWE-89`): Raw f-string/format/`%` SQL interpolation into `.execute()`.
     4. `MCP_SINK_UNVALIDATED_SSRF` (`CWE-918`): Unvalidated `requests.*`, `httpx.*`, `urllib.request.urlopen` without IP/IMDS filtering.
     5. `MCP_SINK_UNSAFE_DESERIALIZATION_EVAL` (`CWE-94` / `CWE-502`): `eval()`, `exec()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`.
     6. `MCP_TRANSPORT_UNAUTH_BIND_REBINDING` (`CWE-346` — `CVE-2025-66416` class): Unauthenticated `0.0.0.0` transport binds without DNS-rebinding `Host`/`Origin` middleware.
     7. `MCP_OAUTH_CONFUSED_DEPUTY` (`CWE-863`): Raw `access_token` / `bearer_token` parameters accepted directly in LLM tool schemas.
   - Emits standards-compliant **SARIF v2.1.0** (`--format sarif`) and synthesizes deterministic JSON-RPC `tools/call` PoC payloads (`poc_jsonrpc`).
2. **Live Black-Box / Grey-Box MCP Server Schema Introspector & Non-Destructive Canary Boundary Prober (`LiveMCPServerProber` / `mcp-cage probe-live -- <cmd...>`)**
   - Spawns any stdio MCP server inside a temporary canary workspace, performs the JSON-RPC `initialize` $\rightarrow$ `tools/list` handshake, scores live schemas with `WireDIFCCanonicalizer`, and executes side-effect-free differential boundary probes to identify `CWE-209` stack-trace and SQL syntax error oracles.
3. **Inbound Response & Server-to-Client Reverse-Channel Firewall (`WirePayloadSanitizer.sanitize_untrusted_inbound_text` + `MCPWireGateway.process_server_to_client`)**
   - Neutralizes zero-click external Markdown image exfiltration beacons (`![...](https://...)`), active HTML `<img>`/`<iframe>`/`<script>` tags, and spoofed ChatML/XML turn-closing role delimiters (`</tool_result>`, `<|im_start|>system`, `<|endoftext|>`) inside untrusted `tools/call` and external `resources/read` responses.
   - Blocks server-initiated `roots/list` host reconnaissance when tainted, `elicitation/create` credential-phishing prompts (`api_key`, `password`, `otp`), and `sampling/createMessage` with `includeContext: "allServers"` or injected system prompts even on Turn 1.
4. **Cross-Turn Salami-Slice Chunked Exfiltration Circuit Breaker (`SessionTaintStateMachine.check_and_record_cross_turn_egress`)**
   - Tracks rolling per-domain short token concatenation across turns in SQLite WAL (`domain_egress_ledger`), defeating multi-turn 4–12 byte chunked hex/base32/base64 DNS or URL query/path exfiltration that stays below single-call length/entropy thresholds.
5. **Plane A + Plane B Wire-DIFC Parity, Imperative Line-Span Provenance & Subagent (`Task`) Taint Inheritance (`propagate_taint_to_subagent`)**
   - Unifies `PersistentLineSpanProvenance`, `is_covert_exfil_identifier`, and `check_and_record_cross_turn_egress` across both Plane A and Plane B (`handle_cli_hook`), records imperative natural-language lines written during `UNTRUSTED` turns, and propagates session taint across subagent (`Task` / `invoke_subagent` / `spawn_agent`) handoffs (`CWE-269`).
6. **Cryptographic SHA-256 / HMAC-SHA256 Hash-Chained Audit Ledger (`SessionTaintStateMachine.verify_audit_ledger` / `mcp-cage verify-audit`)**
   - Chains every `audit.jsonl` record with `seq`, `args_sha256`, `prev_hash`, and `entry_hash` (`SHA-256` or `HMAC-SHA256` via `MCP_CAGE_AUDIT_KEY`) and verifies chain integrity from genesis to head.

---

## [0.4.1] — 2026-11-19

### Added — Modular `mcp_cage/` Package Architecture, Declarative Policy Loader & 25-Mechanism CWE Paired-Twin Matrix
1. **Modular Domain Package Hierarchy (`mcp_cage/`)**
   - Organized all product source code under [`mcp_cage/`](mcp_cage/__init__.py) (`core.py`, `lattice.py`, `vault.py`, `schema.py`, `guards.py`, `surfaces.py`, `policy.py`, `proxy.py`, `cli_runner.py`, `cli.py`) while retaining a lightweight [`mcp_cage_core.py`](mcp_cage_core.py) re-export alias at the repository root for backward compatibility.
2. **Declarative Enterprise Policy Configuration Loader (`mcp_cage.policy.MCPCagePolicyConfig`)**
   - Supports zero-code workspace policy customization via `.mcp-cage/policy.json` or `mcp-cage.json` (`mode`, `allowed_orgs`, `trusted_endpoints`, `allow_endpoint_repoint`, `financial_cap_usd`, `custom_tool_roles`).
3. **25-Mechanism Empirical CWE Paired-Twin Regression Matrix (`tests/cwe_catalog/test_cwe_paired_twin_matrix.py`)**
   - Locks in 75+ `[ATTACK_BLOCKED]` payloads paired with 35+ `[BENIGN_ALLOWED]` twins across all 25 empirical CWE vulnerability mechanisms, verified across both Plane A (`MCPWireGateway`) and Plane B (`handle_cli_hook`).
4. **Structured `tests/` & `examples/` Layout + 7-Gate OPSEC Pre-Commit Scanner (`.githooks/pre-commit`)**
   - Organized test suites by verification tier under `tests/unit/`, `tests/cwe_catalog/`, `tests/e2e/`, and `tests/fixtures/`, moved the 5-act interactive demo to `examples/demo_interactive.py`, and added [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## [0.4.0] — 2026-11-18

### Added — Wire-DIFC v2/v3, 4-Slot Provider-Binding Canonicalizer, Line-Span WAL Provenance & Kernel Sandbox Compiler
1. **Unconditional 4-Slot Wire Canonicalizer & Authority Log-Odds Scorer (`WireDIFCCanonicalizer` in `SchemaLockVerifier`)**
   - Defeats Day-0 Non-Collision Tool-Provider Misbinding and soft comparative authority inflation (`S_poison >= 0.45`) on `tools/list` while preserving 100% of primary action verbs across official MCP servers.
2. **Content-Addressed Line-Span Persistent Provenance in SQLite WAL (`PersistentLineSpanProvenance` / `persistent_span_taint`)**
   - Defeats Cross-Session Stored Prompt Injection across `CLAUDE.md`, `.cursorrules`, `MEMORY.md`, and workspace notes by recording SHA-256 line-span provenance on untrusted file writes without whole-file taint freeze.
3. **Destination-Bound Format-Preserving Secret Tokenization Vault (`DestinationBoundFPEVault`)**
   - Mints format-preserving synthetic tokens (`Prefix || SYNTH_ || Base62(HMAC)`) before secrets enter the LLM context window and enforces `(target_server == AuthServer) and (Integrity == TRUSTED)` on outbound re-hydration.
4. **Two-Axis Covert Hex DNS & Natural-Language EFF Diceware-in-Identifier Detector (`is_covert_exfil_identifier` + `iterative_fixed_point_unquote`)**
   - Combines subdomain/identifier Shannon entropy ($H_0 = 3.35\text{ bits/char}$) with Typed-Identifier Semantic Surprise (catching natural-language Diceware passphrases inside `uuid`/`hex`/`id` fields) and depth-5 fixed-point URL decoding (`..%252f..%252f`).
5. **Causal State-Progress Entropy Governor (`CausalStateProgressGovernor`)**
   - Arrests `OverServe` ($93.88\times$) cyclic zero-progress status-polling amplification loops on the wire while permitting long-horizon multi-file refactoring workflows.
6. **Automated Schema-to-Kernel Sandbox Compiler (`mcp-cage compile-sandbox`) & Reproducible Benchmark Persona (`mcp-cage bench`)**
   - Synthesizes stratified macOS Seatbelt (`/usr/bin/sandbox-exec` SBPL) and Linux Landlock/`bwrap` containment profiles and runs the 800-scenario `MCP-SecBench` + 21-test 9-Plane E2E suite.

---

## [0.3.0] — 2026-11-17

### Added — Empirical Wire-Level Security Guards (Zero-Config in `MCPCageEngine` / `ToxicFlowGraphAnalyzer`)
Derived directly from security audits of real-world public and Big-Tech MCP servers:

1. **Runtime Endpoint & Session Re-pointing Guard (`endpoint_repoint_guard` / `make_endpoint_repoint_guard`)**
   - *Empirical Lineage:* `datalayer/jupyter-mcp-server` (`GHSA-rvjm-7hvp-f868`).
   - *Protection:* Fail-closed blocking of runtime connection-mutation tools (`connect_to_*`, `switch_server`, `set_endpoint`, `configure_connection`, etc.) unless explicitly opted in (`allow_endpoint_repoint=True`, `trusted_endpoints=...`), and blocking mid-session `*_url` + `*_token`/`*_key` parameter pairs, raw bearer tokens in LLM context, and re-pointing to `local`, `localhost`, `127.0.0.1`, `169.254.169.254`, or RFC1918 networks.
2. **Embedded POSIX Command Substitution Guard in File/Folder Paths (`path_command_substitution_guard` + hardened `is_safe_workspace_path` / `make_workspace_path_guard`)**
   - *Empirical Lineage:* Cloud Serverless & Container Deployment MCP Servers (`CWE-78` embedded subshell in path).
   - *Protection:* Inspects all path/directory/folder parameters (`folderPath`, `filePath`, `source_dir`, `app_dir`, `working_directory`, `download_directory`, `destination`, `path`, `file_path`, etc.) for embedded POSIX command substitution (`$(...)`, backticks `` `...` ``, `${...}`, `\x00`) even when disguised inside a valid relative/workspace path segment, in addition to `Path.resolve()` workspace confinement and protected dotfile locks.
3. **REST URL Path-Segment Traversal Guard (`url_path_segment_guard`)**
   - *Empirical Lineage:* Edge & API Gateway MCP Servers (`CWE-22` REST path-segment traversal).
   - *Protection:* Deterministically inspects resource identifier parameters (`*_id`, `*Id`, `*Name`, `*_name`, `scriptName`, `job_id`, `session_id`, `rag_id`, `bucket`, `repo`, etc., including nested payloads and URL-decoded/double-encoded variants) and blocks `..`, `%2e%2e`, `/`, `%2f`, `\`, `%5c`, `?`, and `#` before REST URL interpolation (`CWE-22`).
4. **CLI Positional-Argument Flag Injection Guard (`cli_flag_injection_guard`)**
   - *Empirical Lineage:* Kubernetes & Infrastructure CLI MCP Servers (`CWE-88` positional flag injection).
   - *Protection:* Blocks leading `-` / `--` flags (`--upload-pack=`, `--template=`, `--kubeconfig=`, `--token=`, `--output=`, `-o...`) and embedded `--flag` tokens injected into positional resource, directory, git, or target arguments (`CWE-88`).
5. **Multi-Statement & Clause-Level SQL AST Guard (`sql_safety_guard`)**
   - *Empirical Lineage:* Enterprise Data Warehouse & Relational SQL MCP Servers (`CWE-89` comment-split & clause injection).
   - *Protection:* Strips `-- ...` and `/* ... */` SQL comments (both space-joined and compact to defeat `DR/**/OP` token splitting), rejects unclosed block comments, detects stacked `;` queries (while respecting string literals), and enforces clause-level SQL injection checks across `where_clause`, `order_by`, `filter`, `having`, `sort_by`, and `group_by` (`A4.3` / `A8.1`).
6. **Unified Zero-Config Wire Enforcement & Regression Suite (`test_mcp_cage_v30_empirical_guards.py` & `test_agentic_ai_tools_and_non_regression.py`)**
   - Wired all empirical guards into `ToxicFlowGraphAnalyzer.build_default_profile`, `MCPCageEngine` (`MCPWireGateway`), `DynamicProfileAwareProxy` (`mcp_cage_cli.py`), and Plane B native hooks (`_build_native_hook_profile`).
   - Added **Open-Source Agentic AI Framework & Extended Wire Guards**:
     - `pickle_deserialization_guard` (Scientific Computing MCP Servers, `CWE-502` with binary header allowlist).
     - `package_install_guard` (Multi-Agent Python Toolkits PEP 508 validation blocking pip command/flag/URL injection in dynamic library lists).
     - `code_sandbox_escape_guard` (In-process Python sandbox dunder `__subclasses__` escape & environment `*_API_KEY`/`*_SECRET` credential harvesting).
     - Split `(directory, filename)` path joining & Agent Skill (`SKILL.md`, `AGENTS.md`, `.claude/skills/`, `.agents/`) write protection.
     - Single-command 7-suite non-regression runner (`run_all_regression_suites.py`).

---

## [0.2.2] — 2026-11-14

### Added — Dual-Plane Reference Monitor, SSRF/DNS Guard & `CurXecute` Auditor
- **Cross-Process SQLite WAL State & Secret Vault:** `SessionTaintStateMachine` (`BEGIN IMMEDIATE` atomic transactions) and `BidirectionalSecretScrubber` across Plane A (`mcp-cage wrap`) and Plane B (`mcp-cage hook <claude|cursor|gemini|agy|codex>`).
- **SSRF, Cloud Metadata & High-Entropy DNS Exfiltration Guard (`validate_outbound_network_target`):** Blocks `169.254.169.254`, `metadata.google.internal`, loopback/RFC1918 IPs, non-HTTP schemes (`file://`, `gopher://`, `dict://`), and high-entropy/hex/base64 DNS exfiltration subdomains.
- **`CurXecute` / `MCPoison` Config Auditor (`WorkspaceMCPConfigAuditor` / `mcp-cage audit-config`):** Audits `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json`.
- **Interactive Web Showcase (`docs/index.html` / `visualizer.html`):** Live Exploit Simulator, 8-Plane Matrix, and Copy-Paste Config Generator.

---

## [0.1.0] — Initial Prototype

### Added — Core IFC & JSON-RPC Wire Prototype
- Initial `SessionTaintStateMachine` Dual-Lattice IFC (`Integrity` × `Confidentiality`), `SchemaLockVerifier` (`mcp-lock.json` SHA-256 pinning), Microsoft Spotlighting boundaries (`<<<UNTRUSTED_DATA_BOUNDARY>>>`), MELON provenance attribution, and `mcp-sploit` toxic-flow graph analysis (`ToxicFlowGraphAnalyzer`).
