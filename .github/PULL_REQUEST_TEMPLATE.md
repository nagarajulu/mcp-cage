## Summary

<!-- Describe what this change does and why. -->

## Invariants & Foundations Checked (`INVARIANTS.md`)

- **Affected Invariants:** <!-- e.g., INV-01, INV-03, INV-04 -->
- **WIRE-DIFC Foundations Impacted (P1–P5):** <!-- None / list P1–P5 & parity notes -->

## Required Verification Checklist

- [ ] Read [INVARIANTS.md](../INVARIANTS.md) and verified zero violation of `INV-01`–`INV-10`
- [ ] Preserved zero third-party runtime dependencies across `mcp_cage/**/*.py`
- [ ] Added exact unit regression test(s) in `tests/unit/`
- [ ] Added generalized bug-class case in `tests/fuzz/` (for security/bug fixes)
- [ ] `python3 run_all_regression_suites.py` passes locally (0 untracked files)
- [ ] `python3 tests/fuzz/run_pipeline_gate.py` passes locally
- [ ] If touching version or showcase UI: synced `visualizer.html` == `docs/index.html`
