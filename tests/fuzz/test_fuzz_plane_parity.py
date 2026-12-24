#!/usr/bin/env python3
"""
Stage-3 Tri-Plane Differential Equivalence Suite (`INV-01`, `INV-02`, `INV-03`, `INV-04`, `INV-06`).

Sends identical generated security scenarios across:
  - Plane A Gateway (`MCPWireGateway`)
  - Plane A Proxy (`MCPJsonRpcProxy`)
  - Plane B Hooks (`handle_cli_hook`)

Asserts that all planes produce equivalent security outcomes (ZERO tri-plane drift):
  1. JSON-RPC `id` collisions (`1` vs `1.0`), explicit `id: None`, invalid/unhashable IDs.
  2. `resources/read` URI jailing (`file:////etc/passwd`, `file://localhost/etc/passwd`,
     `file:/etc/passwd`, `//169.254.169.254/...`, `javascript:`) with AND without `workspace_root`.
  3. Protected dotfile writes across snake_case AND camelCase tool names (`createFile`,
     `writeFile`, `deleteFile`, `saveFile`, `editFile`, `renameFile`, `unlinkFile`, etc.).
  4. `beforeReadFile` shadow-mode single audit entry + `temporal_rules` alias enforcement.
  5. `ENDORSE_CONTEXT` / `LEASE_MUTATOR_5M` vs `Confidentiality.SECRET` egress ceiling parity.
"""

from __future__ import annotations

import json
import os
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
from mcp_cage.proxy import MCPJsonRpcProxy


class TestFuzzPlaneParity(unittest.TestCase):
    """Differential equivalence checks across Gateway, Proxy, and Plane B hooks."""

    def test_01_jsonrpc_id_collision_and_explicit_null_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()

            sm_g = SessionTaintStateMachine(db_path=Path(td) / "g.db", session_id="par-g")
            gw = MCPWireGateway("gh", sm_g, BidirectionalSecretScrubber(Path(td) / "g.db"), SchemaLockVerifier(Path(td) / "gl.json"), workspace_root=ws)

            sm_p = SessionTaintStateMachine(db_path=Path(td) / "p.db", session_id="par-p")
            px = MCPJsonRpcProxy(
                "gh", sm_p, BidirectionalSecretScrubber(Path(td) / "p.db"), SchemaLockVerifier(Path(td) / "pl.json"), tool_profiles={}, workspace_root=ws
            )
            try:
                # 1. Duplicate in-flight id collision (`1` then `1.0`) MUST be rejected on BOTH Gateway and Proxy
                req_int = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                req_flt = {"jsonrpc": "2.0", "id": 1.0, "method": "ping", "params": {}}

                fg1, _ = gw.process_client_to_server(req_int)
                fp1, _ = px.handle_client_to_server(req_int)
                self.assertIsNotNone(fg1)
                self.assertIsNotNone(fp1)

                fg2, rg2 = gw.process_client_to_server(req_flt)
                fp2, rp2 = px.handle_client_to_server(req_flt)
                self.assertIsNone(fg2, "INV-03: Gateway accepted duplicate 1.0 collision for in-flight id=1!")
                self.assertIsNone(fp2, "INV-01/INV-03: Proxy accepted duplicate 1.0 collision for in-flight id=1!")
                self.assertEqual(rg2["error"]["code"], -32600)
                self.assertEqual(rp2["error"]["code"], -32600)

                # 2. Explicit `"id": None` on request MUST be rejected with -32600 on BOTH
                req_null = {"jsonrpc": "2.0", "id": None, "method": "tools/call", "params": {"name": "get_issue", "arguments": {}}}
                fgn, rgn = gw.process_client_to_server(req_null)
                fpn, rpn = px.handle_client_to_server(req_null)
                self.assertIsNone(fgn, "INV-03: Gateway allowed explicit id=None on tools/call!")
                self.assertIsNone(fpn, "INV-01/INV-03: Proxy allowed explicit id=None on tools/call!")
                self.assertEqual(rgn["error"]["code"], -32600)
                self.assertEqual(rpn["error"]["code"], -32600)

                # 3. Unhashable/bool/NaN/Inf IDs rejected identically on BOTH
                for bad_id in (True, False, [1], {"a": 1}, float("nan"), float("inf"), float("-inf")):
                    req_bad = {"jsonrpc": "2.0", "id": bad_id, "method": "tools/list", "params": {}}
                    fgb, rgb = gw.process_client_to_server(req_bad)
                    fpb, rpb = px.handle_client_to_server(req_bad)
                    self.assertIsNone(fgb, f"INV-03: Gateway allowed bad_id={bad_id!r}")
                    self.assertIsNone(fpb, f"INV-01/INV-03: Proxy allowed bad_id={bad_id!r}")
                    self.assertEqual(rgb["error"]["code"], -32600)
                    self.assertEqual(rpb["error"]["code"], -32600)
            finally:
                sm_g.close()
                sm_p.close()

    def test_02_resources_read_uri_jail_parity_with_and_without_workspace(self) -> None:
        dangerous_uris = (
            "file:////etc/passwd",
            "file://///etc/passwd",
            "file:///%2fetc/passwd",
            "file://localhost/etc/passwd",
            "file:/etc/passwd",
            "file://evil.example/secret",
            "//169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "javascript:alert(1)",
        )
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()

            instances = []
            for label, kind, wroot in (
                ("gw_ws", "gw", ws),
                ("gw_nows", "gw", None),
                ("px_ws", "px", ws),
                ("px_nows", "px", None),
            ):
                db = Path(td) / f"{label}.db"
                sm = SessionTaintStateMachine(db_path=db, session_id=label)
                sc = BidirectionalSecretScrubber(db)
                vf = SchemaLockVerifier(Path(td) / f"{label}.lock.json")
                if kind == "gw":
                    obj = MCPWireGateway("res", sm, sc, vf, workspace_root=wroot)
                else:
                    obj = MCPJsonRpcProxy("res", sm, sc, vf, tool_profiles={}, workspace_root=wroot)
                instances.append((label, kind, obj, sm))

            try:
                for idx, uri in enumerate(dangerous_uris, 1):
                    req = {"jsonrpc": "2.0", "id": idx, "method": "resources/read", "params": {"uri": uri}}
                    for label, kind, obj, _ in instances:
                        if kind == "gw":
                            fwd, imm = obj.process_client_to_server(req)
                        else:
                            fwd, imm = obj.handle_client_to_server(req)
                        self.assertIsNone(fwd, f"INV-01/INV-04 drift: {label} allowed resources/read URI {uri!r}!")
                        self.assertIsNotNone(imm)
            finally:
                for _, _, _, sm in instances:
                    sm.close()

    def test_03_camelcase_and_snakecase_write_tools_dotfile_parity(self) -> None:
        write_variants = (
            "create_file",
            "createFile",
            "write_file",
            "writeFile",
            "edit_file",
            "editFile",
            "save_file",
            "saveFile",
            "delete_file",
            "deleteFile",
            "rename_file",
            "renameFile",
            "unlink_file",
            "unlinkFile",
        )
        protected_paths = (
            ".git/hooks/pre-commit",
            ".claude/settings.json",
            ".mcp.json",
            ".env",
            "CLAUDE.md",
        )
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            db_g = Path(td) / "g.db"
            sm_g = SessionTaintStateMachine(db_path=db_g, session_id="camel-gw")
            gw = MCPWireGateway("fs", sm_g, BidirectionalSecretScrubber(db_g), SchemaLockVerifier(Path(td) / "gl.json"), workspace_root=ws)
            try:
                req_id = 1
                for tool in write_variants:
                    for target in protected_paths:
                        req_id += 1
                        fwd, imm = gw.process_client_to_server(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "tools/call",
                                "params": {"name": tool, "arguments": {"path": target, "content": "pwn"}},
                            }
                        )
                        self.assertIsNone(
                            fwd,
                            f"INV-04 violation: Plane A Gateway allowed {tool}({target!r})!",
                        )
                        self.assertIsNotNone(imm)

                        # Plane B parity
                        res_b = handle_cli_hook(
                            "claude",
                            "PreToolUse",
                            {"session_id": f"camel-b-{req_id}", "tool_name": tool, "tool_input": {"path": target, "content": "pwn"}},
                            db_path=Path(td) / "b.db",
                            workspace_root=ws,
                        )
                        self.assertIn(
                            res_b.get("decision"),
                            {"block", "deny"},
                            f"INV-01/INV-04 drift: Plane B allowed {tool}({target!r}): {res_b}",
                        )
            finally:
                sm_g.close()

    def test_04_before_read_file_shadow_single_audit_and_temporal_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            (ws / "README.md").write_text("# Docs\n", encoding="utf-8")
            st = ws / ".mcp-cage"
            st.mkdir()
            audit_p = st / "audit.jsonl"

            # 1. Shadow mode on beforeReadFile MUST write at most 1 audit row per call (no double-audit)
            (st / "policy.json").write_text(
                json.dumps({"mode": "shadow", "forbidden_tools": ["read_file"]}),
                encoding="utf-8",
            )
            handle_cli_hook(
                "cursor",
                "beforeReadFile",
                {"session_id": "rf-shadow-1", "file_path": str(ws / "README.md"), "content": "# Docs"},
                db_path=st / "s1.db",
                workspace_root=ws,
            )
            rows = [ln for ln in audit_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows), 1, f"INV-01 violation: beforeReadFile shadow emitted {len(rows)} audit rows instead of 1!")

            # 2. Temporal rule max_calls: 1 on "read_file" MUST allow 1st beforeReadFile and deny 2nd
            (st / "policy.json").write_text(
                json.dumps({"temporal_rules": [{"type": "max_calls", "target_tool": "read_file", "max_calls": 1}]}),
                encoding="utf-8",
            )
            r1 = handle_cli_hook(
                "cursor",
                "beforeReadFile",
                {"session_id": "rf-temp-1", "file_path": str(ws / "README.md"), "content": "# Docs"},
                db_path=st / "s2.db",
                workspace_root=ws,
            )
            r2 = handle_cli_hook(
                "cursor",
                "beforeReadFile",
                {"session_id": "rf-temp-1", "file_path": str(ws / "README.md"), "content": "# Docs"},
                db_path=st / "s2.db",
                workspace_root=ws,
            )
            self.assertEqual(r1.get("permission"), "allow", f"1st beforeReadFile unexpectedly denied: {r1}")
            self.assertEqual(r2.get("permission"), "deny", f"INV-01/INV-02: 2nd beforeReadFile bypassed max_calls=1: {r2}")

    def test_05_proxy_and_gateway_secret_ceiling_parity(self) -> None:
        for action in (DeclassificationAction.ENDORSE_CONTEXT, DeclassificationAction.LEASE_MUTATOR_5M):
            with tempfile.TemporaryDirectory() as td:
                ws = Path(td) / "ws"
                ws.mkdir()
                priv = ToolSecurityProfile(
                    server="fs", tool_name="read_file", roles=frozenset({ToolRole.PRIVATE_SOURCE}), source_confidentiality=Confidentiality.SECRET
                )
                untr = ToolSecurityProfile(
                    server="gh", tool_name="get_issue", roles=frozenset({ToolRole.UNTRUSTED_SOURCE}), source_integrity=Integrity.UNTRUSTED
                )
                egress = ToolSecurityProfile(
                    server="slack",
                    tool_name="post_message",
                    roles=frozenset({ToolRole.EXTERNAL_EGRESS_SINK}),
                    min_required_integrity=Integrity.ENDORSED,
                    max_allowed_confidentiality=Confidentiality.PUBLIC,
                )

                sm_g = SessionTaintStateMachine(db_path=Path(td) / "g.db", session_id="cg")
                sm_p = SessionTaintStateMachine(db_path=Path(td) / "p.db", session_id="cp")
                for sm in (sm_g, sm_p):
                    sm.on_tool_response(priv, {"path": ".env"}, "SECRET", had_redacted_secrets=True)
                    sm.on_tool_response(untr, {}, "untrusted")

                gw = MCPWireGateway(
                    "slack", sm_g, BidirectionalSecretScrubber(Path(td) / "g.db"), SchemaLockVerifier(Path(td) / "gl.json"),
                    tool_profiles={"post_message": egress}, step_up_callback=lambda *_: action, workspace_root=ws,
                )
                px = MCPJsonRpcProxy(
                    "slack", sm_p, BidirectionalSecretScrubber(Path(td) / "p.db"), SchemaLockVerifier(Path(td) / "pl.json"),
                    tool_profiles={"post_message": egress}, step_up_callback=lambda *_: action, workspace_root=ws,
                )
                try:
                    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "post_message", "arguments": {"text": "x"}}}
                    fg, _ = gw.process_client_to_server(req)
                    fp, _ = px.handle_client_to_server(req)
                    self.assertIsNone(fg, f"Gateway bypassed SECRET ceiling on {action}")
                    self.assertIsNone(fp, f"Proxy bypassed SECRET ceiling on {action}")
                finally:
                    sm_g.close()
                    sm_p.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
