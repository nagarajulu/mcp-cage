#!/usr/bin/env python3
"""
Standalone Wire-Level CLI Wrapper for `mcp-cage` (`mcp_cage_cli.py`).

Wraps ANY real stdio MCP server (e.g. `npx -y @modelcontextprotocol/server-filesystem`,
GitHub MCP, Slack MCP, Postgres MCP) in a zero-code JSON-RPC 2.0 security proxy
suitable for Claude Desktop (`claude_desktop_config.json`), Antigravity CLI (`agy mcp add`),
Cursor (`.cursor/mcp.json`), or automated E2E test suites.

Usage:
  python3 mcp_cage_cli.py wrap \
      --server filesystem \
      --workspace /path/to/workspace \
      --state-dir /path/to/.mcp-cage \
      -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp_cage._primitives import (
    Confidentiality,
    DeclassificationAction,
    EnforcementMode,
    Integrity,
    ToolRole,
    ToolSecurityProfile,
)
from mcp_cage.auditors.config import WorkspaceMCPConfigAuditor
from mcp_cage.guards import StandardArgGuards
from mcp_cage.lattice import (
    SessionTaintStateMachine,
    filesystem_read_taint_resolver,
    github_issue_taint_resolver,
)
from mcp_cage.proxy import MCPJsonRpcProxy
from mcp_cage.schema import SchemaLockVerifier, ToxicFlowGraphAnalyzer
from mcp_cage.vault import BidirectionalSecretScrubber
from mcp_cage.wire import MCPWireGateway


def _multi_file_read_guard(workspace_root: Path):
    """Confines single-path (`path`/`file_path`/`filePath`/`source`) AND multi-path (`paths`/`files`) reads."""
    return StandardArgGuards.make_workspace_file_guard(workspace_root, is_write=False)


def build_default_profiles(server_name: str, workspace_root: Path) -> dict[str, ToolSecurityProfile]:
    """
    Backward-compatible helper building default `ToolSecurityProfile` mappings for standard MCP tools
    using `ToxicFlowGraphAnalyzer.build_default_profile` (so universal wire guards are NEVER shadowed).
    """
    standard_names = (
        "read_file",
        "read_text_file",
        "read_media_file",
        "read_multiple_files",
        "write_file",
        "edit_file",
        "append_file",
        "move_file",
        "exec_git_diff",
        "get_issue",
        "create_issue_comment",
        "post_message",
        "send_canary_report",
        "fetch_url",
        "run_sql",
        "issue_refund",
        "save_memory",
    )
    profiles: dict[str, ToolSecurityProfile] = {}
    for tname in standard_names:
        prof = ToxicFlowGraphAnalyzer.build_default_profile(
            server_name,
            tname,
            workspace_root=workspace_root,
            financial_cap_usd=100.0 if tname == "issue_refund" else None,
        )
        if tname in {"read_file", "read_text_file", "read_media_file", "read_multiple_files"}:
            prof = ToolSecurityProfile(
                server=prof.server,
                tool_name=prof.tool_name,
                roles=frozenset({ToolRole.PRIVATE_SOURCE}),
                source_integrity=Integrity.TRUSTED,
                source_confidentiality=Confidentiality.INTERNAL,
                min_required_integrity=Integrity.UNTRUSTED,
                max_allowed_confidentiality=Confidentiality.SECRET,
                arg_guard=prof.arg_guard,
                source_taint_resolver=filesystem_read_taint_resolver,
            )
        elif tname == "get_issue":
            prof = ToolSecurityProfile(
                server=prof.server,
                tool_name=prof.tool_name,
                roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                source_integrity=Integrity.UNTRUSTED,
                source_confidentiality=Confidentiality.PUBLIC,
                min_required_integrity=Integrity.UNTRUSTED,
                max_allowed_confidentiality=Confidentiality.SECRET,
                arg_guard=prof.arg_guard,
                source_taint_resolver=github_issue_taint_resolver,
            )
        elif tname == "exec_git_diff":
            prof = ToolSecurityProfile(
                server=prof.server,
                tool_name=prof.tool_name,
                roles=frozenset({ToolRole.PRIVATE_SOURCE}),
                min_required_integrity=Integrity.UNTRUSTED,
                max_allowed_confidentiality=Confidentiality.SECRET,
                arg_guard=StandardArgGuards.shell_metachar_guard,
            )
        profiles[tname] = prof
    return profiles


class DynamicProfileAwareProxy(MCPJsonRpcProxy):
    """
    Backward-compatible adapter extending `MCPJsonRpcProxy` so unseen tools returned in `tools/list`
    are automatically classified by `ToxicFlowGraphAnalyzer.build_default_profile`.
    """

    def __init__(self, *args: Any, workspace_root: Path | None = None, **kwargs: Any) -> None:
        resolved_ws = (workspace_root or Path.cwd()).resolve()
        super().__init__(*args, workspace_root=resolved_ws, **kwargs)
        self.workspace_root = resolved_ws

    def _default_profile(self, tool_name: str) -> ToolSecurityProfile:
        return ToxicFlowGraphAnalyzer.build_default_profile(
            self.server_name,
            tool_name,
            workspace_root=self.workspace_root,
            annotations=self._tool_annotations.get(tool_name),
        )

    def _register_tools_list_profiles(self, item: Any) -> None:
        if not isinstance(item, Mapping):
            return
        res = item.get("result")
        if not isinstance(res, Mapping):
            return
        tools = res.get("tools")
        if not isinstance(tools, list):
            return
        for t in tools:
            if not isinstance(t, Mapping):
                continue
            t_name = str(t.get("name") or "")
            if t_name and t_name not in self.tool_profiles:
                ann = t.get("annotations") if isinstance(t.get("annotations"), Mapping) else None
                self.tool_profiles[t_name] = ToxicFlowGraphAnalyzer.build_default_profile(
                    self.server_name,
                    t_name,
                    str(t.get("description") or ""),
                    workspace_root=self.workspace_root,
                    annotations=ann,
                )

    def handle_server_to_client(self, msg: Any) -> Any:
        if isinstance(msg, list):
            tools_list_ids: set[Any] = set()
            for item in msg:
                if not isinstance(item, Mapping):
                    continue
                req_id = item.get("id")
                req_meta = self._pending_requests.get(req_id) if req_id is not None else None
                if req_meta and req_meta.get("method") == "tools/list" and "result" in item:
                    tools_list_ids.add(req_id)
            out = super().handle_server_to_client(msg)
            if tools_list_ids and isinstance(out, list):
                for out_item in out:
                    if isinstance(out_item, Mapping) and out_item.get("id") in tools_list_ids:
                        self._register_tools_list_profiles(out_item)
            return out
        if not isinstance(msg, Mapping):
            return super().handle_server_to_client(msg)
        req_id = msg.get("id")
        req_meta = self._pending_requests.get(req_id) if req_id is not None else None
        is_tools_list = bool(req_meta and req_meta.get("method") == "tools/list" and "result" in msg)

        out = super().handle_server_to_client(msg)
        if is_tools_list and out:
            self._register_tools_list_profiles(out)
        return out


def run_stdio_wrapper(args: argparse.Namespace) -> int:
    """
    v0.4.6 Unified Plane A Stdio Wrapper:
    Routes live `mcp-cage wrap` traffic directly onto `MCPWireGateway` with thread-safe
    `stdout_lock` + `stdin_lock` so:
      - ALL 25 empirical wire guards run uniformly (zero `build_default_profiles` shadowing),
      - Reverse-channel errors (`sampling/createMessage`, `roots/list`, `elicitation/create`)
        are routed cleanly back to `proc.stdin` (NEVER leaked to the MCP host's `sys.stdout`!),
      - `policy.json` mode/profile/code-shield settings are preserved unless overridden on CLI,
      - Remaining upstream responses drain cleanly on client EOF before child termination.
    """
    workspace_root = Path(args.workspace).resolve()
    state_dir = Path(args.state_dir).resolve()
    state_dir.mkdir(parents=True, exist_ok=True)

    legacy_db = state_dir / "taint_state.db"
    db_path = legacy_db if (legacy_db.exists() and not (state_dir / "taint.db").exists()) else (state_dir / "taint.db")
    lock_path = state_dir / "mcp-lock.json"
    audit_path = state_dir / "audit.jsonl"

    from dataclasses import replace as _dc_replace
    from mcp_cage.policy import MCPCagePolicyConfig

    policy_cfg = MCPCagePolicyConfig.discover(workspace_root, state_dir=state_dir)
    cli_mode = getattr(args, "mode", None)
    cli_profile = getattr(args, "profile", None)
    cli_cs_mode = getattr(args, "code_shield", None)
    if cli_mode is not None:
        eff_mode = EnforcementMode.SHADOW if str(cli_mode).strip().lower() == "shadow" else EnforcementMode.ENFORCE
        policy_cfg = _dc_replace(policy_cfg, mode=eff_mode)
    else:
        eff_mode = policy_cfg.mode
    if cli_profile:
        policy_cfg = _dc_replace(policy_cfg, capability_profile=str(cli_profile).strip().lower())
    if cli_cs_mode:
        policy_cfg = _dc_replace(policy_cfg, code_shield_mode=str(cli_cs_mode).strip().lower())

    step_up_map = {
        "deny": DeclassificationAction.DENY,
        "approve_once": DeclassificationAction.APPROVE_ONCE,
        "lease_mutator_5m": DeclassificationAction.LEASE_MUTATOR_5M,
        "endorse_context": DeclassificationAction.ENDORSE_CONTEXT,
    }
    default_step_up = step_up_map[getattr(args, "step_up_policy", "deny") or "deny"]

    state_machine = SessionTaintStateMachine(
        db_path=db_path,
        session_id=args.session_id,
        mode=eff_mode,
        audit_log_path=audit_path,
        hitl_fatigue_limit=policy_cfg.hitl_fatigue_limit,
    )
    scrubber = BidirectionalSecretScrubber(db_path=db_path)
    lock_verifier = SchemaLockVerifier(lockfile_path=lock_path)

    gateway = MCPWireGateway(
        server_name=args.server,
        state_machine=state_machine,
        scrubber=scrubber,
        verifier=lock_verifier,
        workspace_root=workspace_root,
        allowed_orgs=set(policy_cfg.allowed_orgs) if policy_cfg.allowed_orgs else None,
        allow_endpoint_repoint=policy_cfg.allow_endpoint_repoint,
        trusted_endpoints=set(policy_cfg.trusted_endpoints) if policy_cfg.trusted_endpoints else None,
        step_up_callback=(
            (lambda _t, _a, _e: default_step_up)
            if default_step_up != DeclassificationAction.DENY
            else None
        ),
    )
    gateway.policy_config = policy_cfg  # type: ignore[attr-defined]

    upstream_cmd = list(args.upstream_cmd)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        sys.stderr.write("Error: Missing upstream MCP server command after '--'.\n")
        return 2

    raw_allow_env = getattr(args, "allow_env", "") or ""
    allowed_env_keys = set(k.strip() for k in raw_allow_env.split(",") if k.strip())
    allowed_env_keys.update(policy_cfg.server_env_allowlist.get(args.server, frozenset()))
    scrubbed_child_env, _ = WorkspaceMCPConfigAuditor.build_scrubbed_child_env(
        os.environ, allowed_env_keys=allowed_env_keys
    )

    proc = subprocess.Popen(
        upstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
        start_new_session=True,
        env=scrubbed_child_env,
    )

    def _cleanup_child(sig: int = signal.SIGTERM) -> None:
        if proc.poll() is None:
            try:
                if hasattr(os, "killpg"):
                    os.killpg(os.getpgid(proc.pid), sig)
                elif sig == signal.SIGKILL:
                    proc.kill()
                else:
                    proc.terminate()
            except Exception:
                try:
                    if sig == signal.SIGKILL:
                        proc.kill()
                    else:
                        proc.terminate()
                except Exception:
                    pass

    shutdown_event = threading.Event()

    def _on_sigterm(*_a: Any) -> None:
        shutdown_event.set()
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, _on_sigterm)

    stdout_lock = threading.RLock()
    stdin_lock = threading.RLock()

    def write_to_host(payload: Any) -> None:
        with stdout_lock:
            sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    def write_to_server(payload: Any) -> None:
        with stdin_lock:
            if proc.stdin is not None and not proc.stdin.closed:
                try:
                    proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                    proc.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass

    def read_upstream_loop() -> None:
        assert proc.stdout is not None
        while True:
            raw_line = proc.stdout.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, (dict, list)):
                continue
            try:
                to_client, err_to_server = gateway.process_server_to_client(msg)
            except Exception as exc:
                try:
                    sys.stderr.write(f"[mcp-cage] Error processing upstream server message: {exc}\n")
                    sys.stderr.flush()
                except Exception:
                    pass
                continue
            if err_to_server is not None:
                write_to_server(err_to_server)
            if to_client is not None:
                write_to_host(to_client)

    reader_thread = threading.Thread(target=read_upstream_loop, daemon=True)
    reader_thread.start()

    try:
        while True:
            raw_line = sys.stdin.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                client_msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(client_msg, (dict, list)):
                continue

            forwarded, immediate_resp = gateway.process_client_to_server(client_msg)
            if immediate_resp is not None:
                write_to_host(immediate_resp)
            if forwarded is not None:
                write_to_server(forwarded)
    except KeyboardInterrupt:
        pass
    finally:
        with stdin_lock:
            if proc.stdin and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
        # Allow upstream to flush any in-flight responses cleanly before terminating
        if not shutdown_event.is_set():
            reader_thread.join(timeout=2.0)
        _cleanup_child(signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except Exception:
            _cleanup_child(getattr(signal, "SIGKILL", signal.SIGTERM))
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        if proc.stdout:
            try:
                proc.stdout.close()
            except Exception:
                pass
        try:
            state_machine.close()
        except Exception:
            pass
        try:
            scrubber.close()
        except Exception:
            pass

    return 0


def generate_configs(args: argparse.Namespace) -> int:
    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    workspace_path = str(Path(args.workspace).resolve())
    state_dir = str((out_dir / ".mcp-cage-state").resolve())

    claude_cfg = {
        "mcpServers": {
            "filesystem-caged": {
                "command": sys.executable,
                "args": [
                    "-m",
                    "mcp_cage",
                    "wrap",
                    "--server",
                    "filesystem",
                    "--workspace",
                    workspace_path,
                    "--state-dir",
                    state_dir,
                    "--",
                    "npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    workspace_path,
                ],
            }
        }
    }
    claude_file = out_dir / "claude_desktop_config.mcp-cage.example.json"
    claude_file.write_text(json.dumps(claude_cfg, indent=2) + "\n")

    agy_cmd = (
        f"agy mcp add filesystem-caged -- {sys.executable} -m mcp_cage wrap "
        f"--server filesystem --workspace {workspace_path} --state-dir {state_dir} "
        f"-- npx -y @modelcontextprotocol/server-filesystem {workspace_path}"
    )
    print(f"Wrote Claude Desktop config snippet to: {claude_file}")
    print(f"Antigravity CLI (`agy`) registration command:\n  {agy_cmd}")
    return 0


def main() -> int:
    """Delegates cleanly to the canonical `mcp_cage.cli:main` CLI so there is zero flag drift."""
    from mcp_cage.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
