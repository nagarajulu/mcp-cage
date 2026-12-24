# `mcp-cage` Executable Invariants & 4-Stage Quality Pipeline (`INVARIANTS.md`)

This document defines the **10 non-negotiable security & engineering invariants** for `mcp-cage` and the **4-stage zero-drift engineering pipeline** that protects the core goals of `mcp-cage` and the 5 formal foundations of the `WIRE-DIFC` paper (`DOI: 10.5281/zenodo.24642291` · `SSRN: 7766138`).

Every PR, bug fix, modularization refactor, and Critic audit MUST preserve these invariants.

---

## Core Foundations (Never Drift From These)

1. **P1 — Dual-Lattice & Dual-Clock (Theorem 1):** Provenance-parameterized join-semilattice `L = (I, C, E_U, tau_H, Z_k)` in atomic SQLite WAL (`BEGIN IMMEDIATE`), zero autonomous-turn decay on untrusted sink provenance (`lambda_entity = 0`), human leases strictly bound to authenticated human turns (`tau_H`).
2. **P2 — Slot-Stratified Vault & Auth-Slot Re-Hydration (Theorem 2):** Raw secrets scrubbed prior to LLM context entry; re-hydration restricted strictly to authorized slots/servers; `Confidentiality.SECRET` egress ceilings hold across `ENDORSE_CONTEXT` and `LEASE_MUTATOR_5M`.
3. **P3 — Covert Identifier & OverServe Bounds (Theorem 3):** Covert exfiltration detection with `0%` false positives on benign workspace artifacts plus causal progress loop arrest.
4. **P4 — Recursive 4-Slot Wire Canonicalization & `SessionStart` Line-Span Provenance:** Unconditional `tools/list` canonicalization (top-level + nested `inputSchema`) and cross-session stored-XPIA tracking (`persistent_span_taint`).
5. **P5 — Automated Schema-to-Kernel Sandbox Compilation:** `mcp-lock.json` -> macOS Seatbelt SBPL and Linux Landlock/Bubblewrap profiles enforcing OS-level confinement.
6. **Product Constraints:** Zero external runtime dependencies (Python 3.11+ stdlib only), `<1.5 ms` median wire overhead, `0%` CWE paired-twin false-positive drift.

---

## The 10 Executable Invariants (`INV-01` – `INV-10`)

| ID | Invariant | Automated Gate |
| :--- | :--- | :--- |
| **`INV-01`** | **Single Decision Kernel (Zero Tri-Plane Drift):** `MCPWireGateway`, `MCPJsonRpcProxy`, and `handle_cli_hook` MUST enforce identical security decisions (`ALLOW` / `STEP_UP` / `DENY`) and lattice transitions for equivalent inputs. | `tests/fuzz/test_fuzz_plane_parity.py` |
| **`INV-02`** | **Deterministic Deny Precedence:** Hard `DENY` gates (`forbidden_tools`, profile ceilings, `SECRET` egress, protected dotfiles, `argument_policies`, honeytokens) MUST evaluate *before* `STEP_UP` / lease / declassification paths and NEVER downgrade to `ASK` or `ALLOW`. | `test_fuzz_session_ownership.py` + `test_fuzz_plane_parity.py` |
| **`INV-03`** | **Fail-Closed Typed Protocol & Policy Parsing:** JSON-RPC `id` tracking MUST prevent `1 == 1.0` collisions, reject duplicate in-flight keys and explicit `id: None` requests with `-32600`, and survive malformed frames without crashing threads. `MCPCagePolicyConfig.from_dict` MUST reject wrong types, unknown modes, string-iterated sets, and invalid regexes with `ValueError`. | `test_fuzz_parsers_and_redos.py` + `test_fuzz_plane_parity.py` |
| **`INV-04`** | **Canonicalize-Once Identifiers & Paths:** Tool names MUST normalize `camelCase -> snake_case` and parse `mcp__<server>__<tool>` once at ingress. All path inputs (`path`, `uri`, `file`, `notebook_path`, `TargetFile`, split `dir+file`/`output_dir+file`) MUST collapse repeated slashes, decode safely, resolve `realpath` with symlink-loop rejection, and check every candidate against workspace/dotfile rules. | `test_fuzz_parsers_and_redos.py` + `test_fuzz_plane_parity.py` |
| **`INV-05`** | **Monotonic Multi-Tab Ownership:** Unowned tainted Plane A `"default"` MUST remain protected (`__plane_a__`); a secondary tab MUST NEVER steal ownership or reset another tab/plane's taint via `PreToolUse` or `UserPromptSubmit`. | `test_fuzz_session_ownership.py` |
| **`INV-06`** | **Zero Raw Secret Leak Across Boundaries:** Secrets MUST scrub across dicts, keys, lists, nested JSON, and multiline `.env` before context entry. Honeytoken checks MUST inspect post-rehydration args while audit logs record only redacted args. | `test_fuzz_session_ownership.py` + `test_fuzz_plane_parity.py` |
| **`INV-07`** | **OS-Kernel Primacy Over Shell Regexes:** Plane B Bash regex normalization is defense-in-depth; Seatbelt/Landlock (`Pi_secret-DENY` + tainted `network-outbound` deny) is the authoritative confinement floor. | `test_wiredifc_canonicalizer_and_sandbox.py` |
| **`INV-08`** | **Linear-Time Parsing Ceiling (Anti-ReDoS):** Every sanitizer/guard regex and parser in the hot path MUST complete in `<5 ms` (CI-safe `<25 ms`) on 64 KB adversarial inputs. | `test_fuzz_parsers_and_redos.py` |
| **`INV-09`** | **Paper-Code Parity:** Changes affecting P1–P5 semantics MUST stay consistent with `WIRE-DIFC` theorems and evaluation suites (or log an explicit versioned delta). | `tests/unit/test_wiredifc_canonicalizer_and_sandbox.py` |
| **`INV-10`** | **Stdlib Purity & Core Scope Discipline:** Zero third-party imports across `mcp_cage/**/*.py` (`rglob`). No net-new non-core subsystems until modularization + fuzz gates are green. | `tests/fuzz/run_pipeline_gate.py` |

---

## The 4-Stage Engineering & Verification Pipeline

### Stage 1 — Pre-Code Invariant Design Gate
Before editing code, state which `INV-01..10` invariants the change touches and confirm zero violation of P1–P5.

### Stage 2 — Isolated Builder -> Zero-Trust Reproducer-Only Breaker
- **Builder:** Implements scoped changes in an isolated worktree (`workspace: "share"`), runs `run_all_regression_suites.py` + `tests/fuzz/run_pipeline_gate.py`.
- **Breaker (Critic):** Audits in a fresh, read-only context with *only* `git diff` + `INVARIANTS.md`.
- **Reproducer-Only Rule:** A finding is `P0`/`P1` **only** if backed by a deterministic, runnable reproducer violating `INV-01..10` or a real security bypass.
- **Round-2 Circuit Breaker:** If the same PR fails Critic twice (`R2 NO-GO`), stop patching symptoms and escalate to **Stage 4**.

### Stage 3 — Bug-Class Fuzz & Property Ratchet
Every Critic-confirmed bug MUST add:
1. Its exact regression test in `tests/unit/`, **AND**
2. A generalized mutation/case in `tests/fuzz/` so the entire *bug class* stays permanently closed.

### Stage 4 — Structural Convergence Gate
Track confirmed findings by `INV-XX`. If any invariant triggers `>= 2` `P0`/`P1` findings across consecutive releases, freeze features and refactor that boundary structurally (e.g., splitting `core.py` into focused submodules and unifying `MCPJsonRpcProxy` directly onto `MCPWireGateway`).
