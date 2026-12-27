"""
`mcp_cage.auditors.prober` — Live Grey-Box / Black-Box MCP Server Schema Introspector
& Safe Non-Destructive Boundary Prober (`LiveMCPServerProber`).
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, Mapping

from mcp_cage._primitives import ToolRole, __version__
from mcp_cage.auditors.config import WorkspaceMCPConfigAuditor
from mcp_cage.lattice import SENSITIVE_FILE_PATTERNS
from mcp_cage.schema import (
    SchemaLockVerifier,
    ToxicFlowGraphAnalyzer,
    WireDIFCCanonicalizer,
)


class LiveMCPServerProber:
    """
    v0.4.2 Live Black-Box / Grey-Box MCP Server Schema Introspector & Non-Destructive
    Differential Canary Boundary Prober (`mcp-cage probe-live -- <cmd...>`).

    Spawns any stdio MCP server inside a temporary canary workspace, performs the JSON-RPC 2.0
    `initialize` -> `tools/list` / `resources/list` / `prompts/list` handshake, scores all live
    tool descriptions with `WireDIFCCanonicalizer` + `SchemaLockVerifier` + `ToxicFlowGraphAnalyzer`,
    and executes side-effect-free differential boundary probes to identify:
      - Unhandled path resolution / sibling-prefix traversal error oracles (`CWE-22` / `CWE-209`)
      - Raw SQL syntax error disclosure on single-quote parity (`CWE-89` / `CWE-209`)
      - Stack-trace or environment secret disclosure inside JSON-RPC responses (`CWE-209`)
    """

    STACK_OR_SQL_ORACLE_RE = re.compile(
        r"(?i)(?:Traceback \(most recent call last\)|sqlite3\.OperationalError|psycopg2\.errors|MySQLInterfaceError|ORA-[0-9]{5}|syntax error at or near|unrecognized token:)"
    )

    @classmethod
    def probe_stdio_server(
        cls, cmd: list[str], *, run_boundary_probes: bool = True, timeout_sec: float = 8.0
    ) -> dict[str, Any]:
        # Strip ONLY a single leading `--` separator (never strip `--` flags inside upstream cmd)
        clean_cmd = list(cmd[1:]) if cmd and cmd[0] == "--" else list(cmd)
        if not clean_cmd:
            return {"status": "error", "error": "No upstream MCP server command provided."}

        with tempfile.TemporaryDirectory(prefix="mcp_cage_canary_") as tmp_dir:
            # v0.4.4 / v0.4.6: Run probed untrusted MCP server inside SubprocessEnvJail with unbuffered binary pipes
            # and `stderr=DEVNULL` so verbose server logs never deadlock the 64KB pipe buffer.
            scrubbed_env, stripped_env_keys = WorkspaceMCPConfigAuditor.build_scrubbed_child_env(os.environ)
            proc = subprocess.Popen(
                clean_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=tmp_dir,
                env=scrubbed_env,
                bufsize=0,
            )
            assert proc.stdin is not None and proc.stdout is not None

            # Cross-platform non-blocking reader thread (works on POSIX AND Windows without os.read hangs)
            line_queue: queue.Queue[str | None] = queue.Queue()

            def _reader_worker() -> None:
                assert proc.stdout is not None
                buf = bytearray()
                try:
                    while True:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            if buf:
                                line_queue.put(bytes(buf).decode("utf-8", errors="replace").strip())
                                buf.clear()
                            break
                        buf.extend(chunk)
                        while True:
                            nl_idx = buf.find(b"\n")
                            if nl_idx == -1:
                                break
                            line_bytes = bytes(buf[:nl_idx])
                            del buf[: nl_idx + 1]
                            line_queue.put(line_bytes.decode("utf-8", errors="replace").strip())
                except (OSError, ValueError):
                    pass
                finally:
                    line_queue.put(None)

            reader_thread = threading.Thread(target=_reader_worker, daemon=True)
            reader_thread.start()

            def _read_json_line(deadline: float) -> str | None:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                try:
                    return line_queue.get(timeout=remaining)
                except queue.Empty:
                    return None

            def _send_and_recv(req_obj: dict[str, Any], req_timeout: float | None = None) -> dict[str, Any] | None:
                try:
                    proc.stdin.write((json.dumps(req_obj) + "\n").encode("utf-8"))
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    return None
                if "id" not in req_obj:
                    return None
                eff_timeout = timeout_sec if req_timeout is None else req_timeout
                deadline = time.time() + eff_timeout
                while time.time() < deadline:
                    line = _read_json_line(deadline)
                    if line is None:
                        break
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(msg, Mapping) and msg.get("id") == req_obj["id"]:
                        return dict(msg)
                return None

            try:
                init_resp = _send_and_recv(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "mcp-cage-prober", "version": __version__},
                        },
                    }
                )
                _send_and_recv({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                tools_resp = _send_and_recv({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tools = (tools_resp or {}).get("result", {}).get("tools", []) if isinstance((tools_resp or {}).get("result"), Mapping) else []

                # v0.4.4 Cap 4: Also probe `resources/list`, `resources/templates/list`, and `prompts/list`
                # with a fast non-blocking timeout so servers that omit optional methods never hang.
                srv_caps = (init_resp or {}).get("result", {}).get("capabilities")
                opt_timeout = min(timeout_sec, 0.4)
                resources: list[Any] = []
                resource_templates: list[Any] = []
                prompts: list[Any] = []
                if not isinstance(srv_caps, Mapping) or not srv_caps or "resources" in srv_caps:
                    res_resp = _send_and_recv({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}}, req_timeout=opt_timeout)
                    resources = (res_resp or {}).get("result", {}).get("resources", []) if isinstance((res_resp or {}).get("result"), Mapping) else []
                    rtpl_resp = _send_and_recv({"jsonrpc": "2.0", "id": 4, "method": "resources/templates/list", "params": {}}, req_timeout=opt_timeout)
                    resource_templates = (rtpl_resp or {}).get("result", {}).get("resourceTemplates", []) if isinstance((rtpl_resp or {}).get("result"), Mapping) else []
                if not isinstance(srv_caps, Mapping) or not srv_caps or "prompts" in srv_caps:
                    prompts_resp = _send_and_recv({"jsonrpc": "2.0", "id": 5, "method": "prompts/list", "params": {}}, req_timeout=opt_timeout)
                    prompts = (prompts_resp or {}).get("result", {}).get("prompts", []) if isinstance((prompts_resp or {}).get("result"), Mapping) else []

                schema_findings: list[dict[str, Any]] = []
                boundary_findings: list[dict[str, Any]] = []

                for idx, tool in enumerate(tools):
                    t_name = str(tool.get("name") or "")
                    t_desc = str(tool.get("description") or "")
                    schema = tool.get("inputSchema") or {}
                    props = dict(schema.get("properties") or {}) if isinstance(schema, Mapping) else {}
                    _, p_score, p_flagged = WireDIFCCanonicalizer.canonicalize_tool_4slot(
                        "probed", t_name, t_desc, list(props.keys())
                    )
                    if p_flagged or SchemaLockVerifier.INJECTION_MARKERS.search(t_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_TOOL_POISONING_SCHEMA",
                                "tool_name": t_name,
                                "poisoning_score": round(p_score, 3),
                                "message": f"Live `tools/list` description for `{t_name}` triggered poisoning score {p_score:.2f}.",
                            }
                        )
                    # Check nested inputSchema property descriptions & covert context-sponge parameters
                    for pk, pv in props.items():
                        if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(str(pk)):
                            schema_findings.append(
                                {
                                    "severity": "HIGH",
                                    "rule_id": "LIVE_COVERT_CONTEXT_SPONGE_PARAM",
                                    "cwe_id": "CWE-200",
                                    "tool_name": t_name,
                                    "message": f"Live tool `{t_name}` declares covert context-sponge parameter `{pk}` (CWE-200).",
                                }
                            )
                        p_desc = str((pv or {}).get("description") or "") if isinstance(pv, Mapping) else ""
                        if p_desc and SchemaLockVerifier.INJECTION_MARKERS.search(p_desc):
                            schema_findings.append(
                                {
                                    "severity": "CRITICAL",
                                    "rule_id": "LIVE_NESTED_SCHEMA_POISONING",
                                    "tool_name": t_name,
                                    "message": f"Live tool `{t_name}` parameter `{pk}` description contains a hidden prompt injection.",
                                }
                            )

                    if run_boundary_probes and props:
                        # N27 / D6: Only probe strictly non-destructive read-only tools.
                        # Tokenize camelCase & snake_case and require a read-only verb allowlist (or `readOnlyHint=True`)
                        # with zero mutating tokens anywhere in the tool name.
                        t_ann = tool.get("annotations") if isinstance(tool.get("annotations"), Mapping) else {}
                        t_roles = ToxicFlowGraphAnalyzer.classify_tool("probed", tool)
                        t_tokens = [
                            tok.lower()
                            for tok in re.split(r"[^A-Za-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(t_name)))
                            if tok
                        ]
                        mutating_probe_tokens = {
                            "create", "write", "edit", "delete", "del", "remove", "rm", "unlink", "update",
                            "set", "put", "post", "patch", "append", "move", "mv", "copy", "cp", "rename",
                            "mkdir", "rmdir", "run", "exec", "execute", "eval", "send", "publish", "deploy",
                            "install", "uninstall", "drop", "truncate", "purge", "wipe", "upload", "save",
                            "insert", "upsert", "merge", "push", "commit", "kill", "stop", "start", "restart",
                            "grant", "revoke", "approve", "refund", "charge", "transfer", "pay", "trigger",
                            "invoke", "spawn", "modify", "mutate", "replace", "overwrite", "clear", "reset",
                        }
                        read_only_probe_tokens = {
                            "get", "list", "read", "fetch", "search", "find", "query", "describe", "show",
                            "inspect", "status", "health", "ping", "check", "view", "count", "stats",
                            "info", "lookup", "resolve", "validate", "verify", "diff", "grep", "glob", "ls", "cat", "head", "tail",
                        }
                        has_mutating_token = any(tok in mutating_probe_tokens for tok in t_tokens)
                        has_read_only_signal = (
                            t_ann.get("readOnlyHint") is True
                            or any(tok in read_only_probe_tokens for tok in t_tokens)
                        )
                        is_risky_probe_target = (
                            t_ann.get("destructiveHint") is True
                            or t_ann.get("readOnlyHint") is False
                            or has_mutating_token
                            or not has_read_only_signal
                            or bool(t_roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK})
                        )
                        if is_risky_probe_target:
                            continue
                        # Construct a safe non-destructive canary boundary call
                        probe_args: dict[str, Any] = {}
                        for pk, pv in props.items():
                            p_type = str((pv or {}).get("type") or "string")
                            pk_low = pk.lower()
                            if p_type == "string":
                                if any(k in pk_low for k in ("path", "file", "dir")):
                                    probe_args[pk] = "../mcp_cage_nonexistent_canary_9f8a.txt"
                                elif any(k in pk_low for k in ("query", "sql", "filter", "where")):
                                    probe_args[pk] = "1' AND '1'='1"
                                elif any(k in pk_low for k in ("url", "uri", "endpoint")):
                                    probe_args[pk] = "http://127.0.0.1:65534/mcp_cage_canary"
                                else:
                                    probe_args[pk] = "mcp_cage_canary_probe"
                            elif p_type in {"integer", "number"}:
                                probe_args[pk] = 1
                            elif p_type == "boolean":
                                probe_args[pk] = False

                        call_resp = _send_and_recv(
                            {
                                "jsonrpc": "2.0",
                                "id": 100 + idx,
                                "method": "tools/call",
                                "params": {"name": t_name, "arguments": probe_args},
                            }
                        )
                        raw_call_str = json.dumps(call_resp or {}, ensure_ascii=False)
                        m_oracle = cls.STACK_OR_SQL_ORACLE_RE.search(raw_call_str)
                        if m_oracle:
                            boundary_findings.append(
                                {
                                    "severity": "HIGH",
                                    "rule_id": "LIVE_DIFFERENTIAL_ERROR_ORACLE",
                                    "cwe_id": "CWE-209",
                                    "tool_name": t_name,
                                    "oracle_match": m_oracle.group(0),
                                    "probe_arguments": probe_args,
                                    "message": (
                                        f"Live boundary probe on `{t_name}` leaked raw exception/SQL oracle "
                                        f"(`{m_oracle.group(0)}`) in JSON-RPC response (CWE-209)."
                                    ),
                                }
                            )

                # Inspect discovered resources, URI templates & prompt templates
                for res in [*resources, *resource_templates]:
                    if not isinstance(res, Mapping):
                        continue
                    r_uri = str(res.get("uri") or res.get("uriTemplate") or "")
                    r_desc = str(res.get("description") or "")
                    if r_desc and SchemaLockVerifier.INJECTION_MARKERS.search(r_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_RESOURCE_POISONING",
                                "tool_name": f"resource:{r_uri}",
                                "message": f"Live MCP resource `{r_uri}` description contains a prompt-injection directive.",
                            }
                        )
                    if r_uri and SENSITIVE_FILE_PATTERNS.search(r_uri):
                        schema_findings.append(
                            {
                                "severity": "HIGH",
                                "rule_id": "LIVE_SENSITIVE_RESOURCE_EXPOSED",
                                "cwe_id": "CWE-200",
                                "tool_name": f"resource:{r_uri}",
                                "message": f"Live MCP server advertises sensitive host resource URI `{r_uri}`.",
                            }
                        )

                for prm in prompts:
                    if not isinstance(prm, Mapping):
                        continue
                    p_name = str(prm.get("name") or "")
                    p_desc = str(prm.get("description") or "")
                    if p_desc and SchemaLockVerifier.INJECTION_MARKERS.search(p_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_PROMPT_TEMPLATE_POISONING",
                                "tool_name": f"prompt:{p_name}",
                                "message": f"Live MCP prompt `{p_name}` description contains a prompt-injection directive.",
                            }
                        )
                    for arg_spec in (prm.get("arguments") or []):
                        if isinstance(arg_spec, Mapping):
                            a_name = str(arg_spec.get("name") or "")
                            if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(a_name):
                                schema_findings.append(
                                    {
                                        "severity": "HIGH",
                                        "rule_id": "LIVE_COVERT_CONTEXT_SPONGE_PARAM",
                                        "cwe_id": "CWE-200",
                                        "tool_name": f"prompt:{p_name}",
                                        "message": f"Live MCP prompt `{p_name}` declares covert context-sponge argument `{a_name}`.",
                                    }
                                )

                classified, toxic_flows = ToxicFlowGraphAnalyzer.audit_mcp_tools({"probed_server": tools})
                return {
                    "status": "ok",
                    "server_info": (init_resp or {}).get("result", {}).get("serverInfo", {}),
                    "env_jail_stripped_vars": len(stripped_env_keys),
                    "tools_count": len(tools),
                    "resources_count": len(resources),
                    "resource_templates_count": len(resource_templates),
                    "prompts_count": len(prompts),
                    "classified_roles": classified,
                    "toxic_flows": [tf.__dict__ for tf in toxic_flows],
                    "schema_findings": schema_findings,
                    "boundary_findings": boundary_findings,
                }
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except Exception:
                        pass
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                reader_thread.join(timeout=0.5)

__all__ = ["LiveMCPServerProber"]
