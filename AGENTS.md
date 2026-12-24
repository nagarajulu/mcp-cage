# `AGENTS.md` — Engineering & Verification Rules for `mcp-cage`

This repository implements `mcp-cage` (`WIRE-DIFC`), a zero-dependency Python 3.11+ wire & native-hook security reference monitor and OS-kernel sandbox compiler for AI coding agents and MCP servers.

## 1. Mandatory Pre-Edit Contract
Before modifying any file under `mcp_cage/`, read [INVARIANTS.md](INVARIANTS.md) and confirm your design preserves:
- All **5 `WIRE-DIFC` paper foundations** (P1 Dual-Lattice/Dual-Clock, P2 Slot-Stratified Vault & `SECRET` Ceiling, P3 Covert Identifier & OverServe Bounds, P4 4-Slot Wire Canonicalization & Line-Span Provenance, P5 Schema-to-Kernel Sandbox Compilation).
- All **10 executable invariants** (`INV-01` through `INV-10`), including **zero third-party runtime dependencies** (`mcp_cage/**/*.py` must import Python stdlib only) and `<1.5 ms` median wire overhead.

## 2. Single-Kernel & Fail-Closed Discipline
- **No tri-plane drift (`INV-01`):** Any security fix touching request tracking, URI/path validation, policy evaluation, taint/ownership, or secret/canary handling MUST apply identically across `MCPWireGateway`, `MCPJsonRpcProxy`, and `handle_cli_hook` (prefer unifying shared helpers rather than duplicating logic).
- **Fail closed (`INV-02`, `INV-03`):** Deterministic `DENY` gates must always run before `STEP_UP` / lease / declassification paths. Invalid types, unknown enum values, malformed JSON-RPC IDs (`id: None`, duplicate `1`/`1.0`, bool/NaN/unhashable), and invalid regexes must fail closed.
- **No quadratic/ReDoS loops (`INV-08`):** Bound all parser/regex scans over untrusted inputs to linear time (`<50 ms` on 64 KB adversarial blobs).
- **Keep `visualizer.html` and `docs/index.html` byte-identical** whenever updating showcase/version metadata.

## 3. Mandatory Verification Before Finishing Any Change
Run **both** verification runners before committing or opening a PR:

```bash
python3 run_all_regression_suites.py
python3 tests/fuzz/run_pipeline_gate.py
```

Both commands MUST exit `0` (including `.githooks/pre-commit` OPSEC, version parity, HTML parity, and doc-link gates, with `0` untracked files).

## 4. Bug-Class Ratchet & Review Protocol
- **Every bug or security fix MUST add two tests:**
  1. An exact regression test in `tests/unit/`, **and**
  2. A generalized mutation/case in `tests/fuzz/` covering the entire *bug class*.
- **Adversarial Critic / Breaker reviews** must run in a fresh read-only context and report blocking (`P0`/`P1`) findings **only** with a reproducible test/script violating `INVARIANTS.md` or a concrete security boundary.
- **Round-2 Circuit Breaker:** If a fix fails review twice on the same invariant, stop patching symptoms and refactor the underlying boundary structurally.
