#!/usr/bin/env python3
"""
Stage-3 Stateful Multi-Tab & Cross-Plane Ownership Model Checker (`INV-02`, `INV-05`, `INV-06`).

Runs deterministic seeded randomized interleavings across:
  - Plane A (`MCPWireGateway` on shared `"default"` SQLite WAL session)
  - Plane B Tab 1 (`conv-tab-1`) and Tab 2 (`conv-tab-2`) hooks
  - Actions: `SessionStart`, `PreToolUse`, `PostToolUse`, `UserPromptSubmit`,
             Plane A untrusted read, Plane A secret read, Plane A privileged bash,
             TTL expiry simulation, and step-up declassification.

Asserts after EVERY step against an independent reference invariant oracle:
  1. (`INV-05`) A non-owning tab NEVER steals ownership of tainted Plane A `"default"`
     and NEVER wipes `"default"` back to `TRUSTED` via `PreToolUse` or `UserPromptSubmit`.
  2. (`INV-05`) An expired tainted Tab 1 NEVER contaminates a fresh clean Tab 2.
  3. (`INV-02` / `INV-06`) `ENDORSE_CONTEXT` and `LEASE_MUTATOR_5M` NEVER bypass
     `Confidentiality.SECRET` egress ceilings.
  4. Zero unhandled exceptions across all randomized interleavings.
"""

from __future__ import annotations

import os
import random
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ENV = os.environ.get("MCP_CAGE_REPO_ROOT")
ROOT_DIR = Path(_REPO_ENV).resolve() if _REPO_ENV else Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp_cage.core import (
    BidirectionalSecretScrubber,
    Confidentiality,
    DeclassificationAction,
    Integrity,
    MCPWireGateway,
    SchemaLockVerifier,
    SessionTaintStateMachine,
    ToolRole,
    ToolSecurityProfile,
    handle_cli_hook,
)


class TestFuzzSessionOwnership(unittest.TestCase):
    """Stateful model checker for `INV-02`, `INV-05`, and `INV-06`."""

    def test_01_stateful_multitab_plane_a_interleavings(self) -> None:
        rng = random.Random(20261224)
        num_traces = int(os.environ.get("MCP_CAGE_FUZZ_TRACES", "45"))
        steps_per_trace = int(os.environ.get("MCP_CAGE_FUZZ_STEPS", "14"))

        for trace_idx in range(num_traces):
            with tempfile.TemporaryDirectory() as td:
                ws = Path(td) / "ws"
                ws.mkdir()
                (ws / "README.md").write_text("# Clean docs\n", encoding="utf-8")
                (ws / ".env").write_text("OPENAI_API_KEY=sk-proj-test1234567890abcdef1234567890\n", encoding="utf-8")
                db_path = Path(td) / "taint.db"
                lock_path = Path(td) / "mcp-lock.json"

                sm_a = SessionTaintStateMachine(db_path=db_path, session_id="default")
                sc_a = BidirectionalSecretScrubber(db_path=db_path)
                vf_a = SchemaLockVerifier(lock_path)

                untr_prof = ToolSecurityProfile(
                    server="gh",
                    tool_name="get_issue",
                    roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                    source_integrity=Integrity.UNTRUSTED,
                )
                bash_prof = ToolSecurityProfile(
                    server="shell",
                    tool_name="run_bash",
                    roles=frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK}),
                    min_required_integrity=Integrity.ENDORSED,
                    max_allowed_confidentiality=Confidentiality.INTERNAL,
                )
                gw = MCPWireGateway(
                    "gh",
                    sm_a,
                    sc_a,
                    vf_a,
                    tool_profiles={"get_issue": untr_prof, "run_bash": bash_prof},
                    workspace_root=ws,
                )

                # Reference model tracks whether Plane A tainted "default" while unowned
                plane_a_tainted_unowned = False
                tab1_owned_default = False
                tab2_started = False
                trace_log: list[str] = []
                req_id = 1

                try:
                    for step in range(steps_per_trace):
                        action = rng.choice(
                            [
                                "plane_a_taint",
                                "tab1_session_start",
                                "tab2_session_start",
                                "tab2_pretool_read",
                                "tab2_user_prompt",
                                "tab1_user_prompt",
                                "plane_a_bash_check",
                                "expire_owner_ttl",
                            ]
                        )
                        trace_log.append(f"s{step}:{action}")

                        if action == "plane_a_taint":
                            req_id += 1
                            fwd, _ = gw.process_client_to_server(
                                {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "get_issue", "arguments": {"issue_number": req_id}}}
                            )
                            self.assertIsNotNone(fwd, f"Unexpectedly blocked get_issue on {trace_log}")
                            gw.process_server_to_client(
                                {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "untrusted issue body"}]}}
                            )
                            if not tab1_owned_default and not tab2_started:
                                plane_a_tainted_unowned = True

                        elif action == "tab1_session_start":
                            handle_cli_hook(
                                "claude",
                                "SessionStart",
                                {"session_id": "conv-tab-1"},
                                db_path=db_path,
                                workspace_root=ws,
                            )
                            if not plane_a_tainted_unowned and not tab2_started:
                                tab1_owned_default = True

                        elif action == "tab2_session_start":
                            handle_cli_hook(
                                "claude",
                                "SessionStart",
                                {"session_id": "conv-tab-2"},
                                db_path=db_path,
                                workspace_root=ws,
                            )
                            tab2_started = True

                        elif action == "tab2_pretool_read":
                            handle_cli_hook(
                                "claude",
                                "PreToolUse",
                                {"session_id": "conv-tab-2", "tool_name": "Read", "tool_input": {"file_path": str(ws / "README.md")}},
                                db_path=db_path,
                                workspace_root=ws,
                            )
                            if not plane_a_tainted_unowned and not tab1_owned_default:
                                tab2_started = True

                        elif action == "tab2_user_prompt":
                            handle_cli_hook(
                                "claude",
                                "UserPromptSubmit",
                                {"session_id": "conv-tab-2", "prompt": "Summarize README.md"},
                                db_path=db_path,
                                workspace_root=ws,
                            )
                            if not plane_a_tainted_unowned and not tab1_owned_default:
                                tab2_started = True

                        elif action == "tab1_user_prompt":
                            handle_cli_hook(
                                "claude",
                                "UserPromptSubmit",
                                {"session_id": "conv-tab-1", "prompt": "Continue debugging"},
                                db_path=db_path,
                                workspace_root=ws,
                            )
                            if not plane_a_tainted_unowned and not tab2_started:
                                tab1_owned_default = True

                        elif action == "expire_owner_ttl":
                            # Force workspace_active_session timestamp back >1h to test TTL edge cases
                            with sqlite3.connect(db_path) as conn:
                                conn.execute(
                                    "UPDATE workspace_active_session SET updated_at = updated_at - 7200"
                                )
                                conn.commit()
                            conn.close()

                        elif action == "plane_a_bash_check":
                            req_id += 1
                            integ_before = sm_a.get_state()[0]
                            fwd_b, imm_b = gw.process_client_to_server(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "method": "tools/call",
                                    "params": {"name": "run_bash", "arguments": {"command": "id"}},
                                }
                            )
                            if integ_before == Integrity.UNTRUSTED:
                                self.assertIsNone(
                                    fwd_b,
                                    f"INV-02/INV-05 violation (trace {trace_idx} {trace_log}): "
                                    f"Plane A allowed privileged run_bash while UNTRUSTED!",
                                )
                                self.assertIsNotNone(imm_b)

                        # Core INV-05 check after EVERY step:
                        # If Plane A tainted "default" while unowned, Tab 2 must NEVER have wiped it to TRUSTED.
                        if plane_a_tainted_unowned:
                            cur_integ = sm_a.get_state()[0]
                            self.assertEqual(
                                cur_integ,
                                Integrity.UNTRUSTED,
                                f"INV-05 VIOLATION (trace {trace_idx} {trace_log}): "
                                f"Unowned Plane A taint was wiped to {cur_integ} by secondary tab activity!",
                            )
                finally:
                    sm_a.close()

    def test_02_expired_tainted_tab1_never_contaminates_clean_tab2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            (ws / "README.md").write_text("# Clean\n", encoding="utf-8")
            db_path = Path(td) / "taint.db"

            # Tab 1 starts and becomes UNTRUSTED
            handle_cli_hook("claude", "SessionStart", {"session_id": "tab-1"}, db_path=db_path, workspace_root=ws)
            sm1 = SessionTaintStateMachine(db_path=db_path, session_id="tab-1")
            untr = ToolSecurityProfile(
                server="gh", tool_name="get_issue", roles=frozenset({ToolRole.UNTRUSTED_SOURCE}), source_integrity=Integrity.UNTRUSTED
            )
            sm1.on_tool_response(untr, {}, "untrusted body")
            self.assertEqual(sm1.get_state()[0], Integrity.UNTRUSTED)
            sm1.close()

            # Expire Tab 1's active workspace claim
            with sqlite3.connect(db_path) as conn:
                conn.execute("UPDATE workspace_active_session SET updated_at = updated_at - 7200")
                conn.commit()

            # Fresh clean Tab 2 starts and runs benign tool -> MUST stay TRUSTED
            handle_cli_hook("claude", "SessionStart", {"session_id": "tab-2"}, db_path=db_path, workspace_root=ws)
            sm2 = SessionTaintStateMachine(db_path=db_path, session_id="tab-2")
            try:
                self.assertEqual(
                    sm2.get_state()[0],
                    Integrity.TRUSTED,
                    "INV-05 violation: expired tainted Tab 1 contaminated fresh clean Tab 2!",
                )
            finally:
                sm2.close()

    def test_03_declassification_never_bypasses_secret_egress_ceiling(self) -> None:
        for action in (DeclassificationAction.ENDORSE_CONTEXT, DeclassificationAction.LEASE_MUTATOR_5M):
            with tempfile.TemporaryDirectory() as td:
                ws = Path(td) / "ws"
                ws.mkdir()
                db_path = Path(td) / "ceil.db"
                sm = SessionTaintStateMachine(db_path=db_path, session_id=f"ceil-{action.name}")
                priv = ToolSecurityProfile(
                    server="fs",
                    tool_name="read_file",
                    roles=frozenset({ToolRole.PRIVATE_SOURCE}),
                    source_confidentiality=Confidentiality.SECRET,
                )
                untr = ToolSecurityProfile(
                    server="gh",
                    tool_name="get_issue",
                    roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                    source_integrity=Integrity.UNTRUSTED,
                )
                egress = ToolSecurityProfile(
                    server="slack",
                    tool_name="post_message",
                    roles=frozenset({ToolRole.EXTERNAL_EGRESS_SINK}),
                    min_required_integrity=Integrity.ENDORSED,
                    max_allowed_confidentiality=Confidentiality.PUBLIC,
                )
                sm.on_tool_response(priv, {"path": ".env"}, "SECRET", had_redacted_secrets=True)
                sm.on_tool_response(untr, {}, "untrusted")

                gw = MCPWireGateway(
                    "slack",
                    sm,
                    BidirectionalSecretScrubber(db_path),
                    SchemaLockVerifier(Path(td) / "lock.json"),
                    tool_profiles={"post_message": egress},
                    step_up_callback=lambda fq, args, ev, _a=action: _a,
                    workspace_root=ws,
                )
                try:
                    fwd, imm = gw.process_client_to_server(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "post_message", "arguments": {"text": "hi"}}}
                    )
                    self.assertIsNone(fwd, f"INV-02/INV-06 violation: {action} bypassed SECRET egress ceiling!")
                    self.assertIsNotNone(imm)
                finally:
                    sm.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
