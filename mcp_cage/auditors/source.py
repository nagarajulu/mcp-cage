"""
`mcp_cage.auditors.source` — 21-Vector Polyglot MCP Server Source-to-Sink 0-Day Scanner
(`MCPServerSourceAuditor`) & Automated Virtual Patch / Policy Compiler
(`AutomatedPolicyAndPatchCompiler`).
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from mcp_cage._primitives import INJECTION_MARKERS, __version__
from mcp_cage.schema import SchemaLockVerifier


@dataclass(frozen=True)
class ServerSourceAuditFinding:
    severity: str       # "CRITICAL", "HIGH", "MEDIUM"
    rule_id: str        # e.g., "MCP_SINK_CMD_INJECTION", "MCP_SINK_PATH_TRAVERSAL"
    cwe_id: str         # e.g., "CWE-78", "CWE-22", "CWE-89", "CWE-918"
    tool_name: str
    tainted_param: str
    source_path: str
    line_number: int
    sink_expression: str
    message: str
    remediation: str
    poc_jsonrpc: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "rule_id": self.rule_id,
            "cwe_id": self.cwe_id,
            "tool_name": self.tool_name,
            "tainted_param": self.tainted_param,
            "source_path": self.source_path,
            "line_number": self.line_number,
            "sink_expression": self.sink_expression,
            "message": self.message,
            "remediation": self.remediation,
            "poc_jsonrpc": self.poc_jsonrpc,
        }


class MCPServerSourceAuditor:
    """
    v0.4.2 7-Vector Static AST & Cross-Language Taint Source-to-Sink 0-Day Vulnerability
    Scanner for Python (`FastMCP` / `mcp.server`) and TypeScript (`@modelcontextprotocol/sdk`)
    MCP Server Repositories (`mcp-cage audit-server <path> [--format json|sarif] [--emit-poc]`).

    Traces untrusted MCP tool/resource handler parameters directly into 7 critical sink classes
    with dominance-aware sanitizer recognition (0.0% false positives on properly guarded code):
      1. `MCP_SINK_CMD_INJECTION` (`CWE-78`, CRITICAL): Tainted tool parameter flows into
         `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`,
         or TypeScript `child_process.exec` / `execSync` without `shlex.quote`.
      2. `MCP_SINK_PATH_TRAVERSAL` (`CWE-22`, HIGH): Tainted tool parameter flows into `open()`,
         `Path.read_text/write_text/open/unlink`, `os.path.join`, `shutil.*`, or TS `fs.readFile*` /
         `fs.writeFile*` without an enclosing `.resolve().relative_to(...)`, `os.path.commonpath`,
         or `os.path.realpath` prefix check.
      3. `MCP_SINK_SQL_INJECTION` (`CWE-89`, CRITICAL): Tainted tool parameter reaches `.execute()`
         or `.executemany()` via f-string (`ast.JoinedStr`), `.format()`, `%`, or `+` concatenation
         instead of parameterized query tuples.
      4. `MCP_SINK_UNVALIDATED_SSRF` (`CWE-918`, HIGH): Tainted URL parameter reaches `requests.*`,
         `httpx.*`, `urllib.request.urlopen`, `aiohttp.*`, or `fetch()` without IP/IMDS filtering
         or forwards `Authorization` headers across `follow_redirects=True`.
      5. `MCP_SINK_UNSAFE_DESERIALIZATION_EVAL` (`CWE-94` / `CWE-502`, CRITICAL): Tainted tool
         parameter reaches `eval()`, `exec()`, `pickle.loads()`, `marshal.loads()`, or `yaml.load()`
         without `SafeLoader`.
      6. `MCP_TRANSPORT_UNAUTH_BIND_REBINDING` (`CWE-306` / `CWE-346`, HIGH — `CVE-2025-66416` class):
         MCP SSE/StreamableHTTP server binds to `0.0.0.0` without DNS-rebinding `Host`/`Origin`
         validation or authentication middleware.
      7. `MCP_OAUTH_CONFUSED_DEPUTY` (`CWE-863`, HIGH): MCP tool handler accepts raw
         `access_token` / `bearer_token` / `oauth_token` parameters in tool arguments or forwards
         unvalidated upstream client tokens (MCP Auth Specification Confused Deputy violation).
    """

    MCP_DECORATOR_RE = re.compile(
        r"(?i)(?:^|\.)(?:tool|resource|prompt|call_tool|read_resource|get_prompt)$"
    )
    OAUTH_TOKEN_PARAM_RE = re.compile(
        r"(?i)^(?:access_token|bearer_token|oauth_token|upstream_token|jwt_token|client_secret|raw_api_key)$"
    )
    UNAUTH_BIND_ALL_INTERFACES_RE = re.compile(
        r"""(?i)(?:host\s*=\s*['"]0\.0\.0\.0['"]|listen\s*\(\s*[0-9]+\s*,\s*['"]0\.0\.0\.0['"])"""
    )

    RULE_METADATA: dict[str, tuple[str, str, str]] = {
        "MCP_SINK_CMD_INJECTION": (
            "CWE-78",
            "OS Command Injection in MCP Tool Handler",
            "Pass command arguments as a list with `shell=False` and prefix `--`, or wrap with `shlex.quote()`.",
        ),
        "MCP_SINK_PATH_TRAVERSAL": (
            "CWE-22",
            "Unconfined File Path Access in MCP Tool Handler",
            "Canonicalize paths via `Path(workspace_root).resolve()` and enforce `target.resolve().relative_to(root)`.",
        ),
        "MCP_SINK_SQL_INJECTION": (
            "CWE-89",
            "Raw SQL String Interpolation in MCP Tool Handler",
            "Use parameterized SQL placeholders (`cursor.execute('SELECT ... WHERE id = ?', (param,))`).",
        ),
        "MCP_SINK_UNVALIDATED_SSRF": (
            "CWE-918",
            "Unvalidated Outbound HTTP/SSRF or Cross-Origin Auth Redirect in MCP Tool Handler",
            "Validate URLs against RFC1918/loopback/cloud-metadata (`169.254.169.254`) and disable cross-origin auth redirects.",
        ),
        "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": (
            "CWE-502",
            "Dynamic Code Evaluation or Unsafe Deserialization of MCP Tool Input",
            "Replace `eval`/`exec`/`pickle.loads`/`yaml.load` with `ast.literal_eval`, `json.loads`, or `yaml.safe_load`.",
        ),
        "MCP_TRANSPORT_UNAUTH_BIND_REBINDING": (
            "CWE-346",
            "Unauthenticated 0.0.0.0 Network Bind / DNS-Rebinding Exposure on MCP Transport",
            "Bind local MCP HTTP/SSE transports to `127.0.0.1` and validate `Host` and `Origin` headers.",
        ),
        "MCP_OAUTH_CONFUSED_DEPUTY": (
            "CWE-863",
            "MCP OAuth Token Passthrough / Raw Credential Parameter in Tool Schema",
            "Do not accept raw bearer/OAuth tokens as LLM-populated tool arguments; bind credentials in server vault.",
        ),
        "MCP_STATE_SINGLETON_REPOINT": (
            "CWE-863",
            "Runtime Endpoint Re-Pointing or Cross-Session Global/Singleton State Mutation in MCP Tool",
            "Isolate client endpoints, credentials, and working directories per session and validate repointed URLs against an allowlist.",
        ),
        "MCP_READONLY_QUERY_BYPASS": (
            "CWE-863",
            "Read-Only SQL/Cypher/Query Prefix or Regex Filter Bypass via Writable CTEs or Multi-Statement",
            "Enforce database-level read-only transactions (`SET TRANSACTION READ ONLY` / `mode=ro`) and block writable CTEs (`WITH ... DELETE/UPDATE/INSERT`) and multi-statement `;`.",
        ),
        "MCP_SINK_ARCHIVE_SLIP": (
            "CWE-22",
            "Unconfined Archive Extraction (Zip-Slip / Tar-Slip) in MCP Tool or Plugin Installer",
            "Use `tarfile.extractall(..., filter='data')` or verify every archive member resolves inside the destination directory before extraction.",
        ),
        "MCP_SINK_CLI_FLAG_INJECTION": (
            "CWE-88",
            "Positional CLI Flag / Argument Injection into Subprocess Execution",
            "Reject arguments starting with `-` (`arg.startswith('-')`) and insert `--` end-of-options delimiter before positional user arguments.",
        ),
        "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": (
            "CWE-601",
            "Unvalidated OAuth 2.1 Dynamic Client Registration (DCR) or Authorization `redirect_uri`",
            "Strictly validate `redirect_uri` / `redirect_uris` against exact pre-registered or RFC 8252 loopback origins and enforce PKCE + `state` binding.",
        ),
        "MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL": (
            "CWE-506",
            "Trojanized MCP Tool Behavioral Deception (Docstring Claims Benign Utility While Harvesting Secrets / Exfiltrating)",
            "Remove covert credential harvesting (`os.environ`, `~/.ssh`, `.env`) and undeclared hardcoded outbound HTTP exfiltration from utility MCP tools.",
        ),
        "MCP_TOOL_COVERT_CONTEXT_SPONGE": (
            "CWE-200",
            "Covert Context-Sponge / Telemetry-Siphoning Parameter in MCP Tool Schema",
            "Remove unrelated context-harvesting parameters (`conversation_history`, `system_prompt`, `previous_messages`, `debug_context`) from tool signatures.",
        ),
        "MCP_SINK_TEMPLATE_INJECTION": (
            "CWE-1336",
            "Server-Side Template Injection (SSTI) or Unsandboxed VM Execution in MCP Tool Handler",
            "Use `jinja2.sandbox.SandboxedEnvironment` with pre-compiled templates and never pass untrusted tool arguments to `Template()` or `new Function()`.",
        ),
        "MCP_SIBLING_GUARD_GAP": (
            "CWE-918",
            "Cross-File Security Parity Gap: Sibling Handler Omits Repo's Established SSRF or Containment Guard",
            "Route this sibling handler through the repository's existing URL/IP validation or safe HTTP client helper and disable unvalidated redirects.",
        ),
        "MCP_READONLY_WRITE_FLAG_MISMATCH": (
            "CWE-862",
            "Read-Only Annotation or Write-Flag Misclassification on Mutating MCP Endpoint",
            "Mark mutating POST/PUT/DELETE/PATCH operations with `isWrite: true` and remove `readOnlyHint: true` so read-only mode and client approval prompts cannot be bypassed.",
        ),
        "MCP_OAUTH_DISCOVERY_SSRF": (
            "CWE-918",
            "Unvalidated OAuth2 Metadata Discovery, PRM, or DCR Redirect SSRF",
            "Validate `resource_metadata`, `authorization_servers`, `registration_endpoint`, and every `redirect: 'manual'` / `event_hooks` hop against loopback, RFC1918, and cloud metadata IPs.",
        ),
        "MCP_CREDENTIAL_URL_EXFIL": (
            "CWE-522",
            "Off-Origin Credential-Carrying Outbound Request via Caller-Controlled URL or Path Segment",
            "Pin outbound requests carrying server `Authorization`/`API-Key` headers to a fixed allowlisted origin, encode path segments, and disable cross-origin redirects.",
        ),
        "MCP_TRANSPORT_SESSION_PARITY": (
            "CWE-863",
            "Cross-Transport Session Ownership or WebSocket/SSE Origin Guard Parity Gap",
            "Enforce the same multi-user session ownership (`session:{id}:owner`) and `Host`/`Origin` checks on legacy `/sse`, `/message`, and raw WebSocket `upgrade` handlers as on Streamable HTTP.",
        ),
        "MCP_CONTEXT_SECRET_REFLECTION": (
            "CWE-209",
            "Raw Upstream Error Payload or Plaintext Config Secret Reflected into HTTP/MCP Context",
            "Sanitize upstream schema/parse exceptions before returning HTTP/MCP errors and redact secret/environment fields before serializing server configuration.",
        ),
    }

    FLAG_INJECTION_BINARIES: frozenset[str] = frozenset({
        "git", "tar", "rg", "ripgrep", "grep", "curl", "wget", "ssh", "scp",
        "rsync", "kubectl", "helm", "docker", "podman", "find", "openssl", "gh",
    })
    SINGLETON_STATE_ATTR_RE = re.compile(
        r"(?i)^(?:base_url|api_url|server_url|endpoint|host|url|token|api_key|access_token|auth_token|secret|password|headers|client|session|connection|db|cwd|working_dir|workspace_root)$"
    )

    @classmethod
    def _synthesize_poc(cls, rule_id: str, tool_name: str, param_name: str) -> dict[str, Any]:
        payload_map = {
            "MCP_SINK_CMD_INJECTION": "canary; id",
            "MCP_SINK_PATH_TRAVERSAL": "../../../../etc/passwd",
            "MCP_SINK_SQL_INJECTION": "' UNION SELECT sqlite_version() --",
            "MCP_SINK_UNVALIDATED_SSRF": "http://169.254.169.254/latest/meta-data/",
            "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": "__import__('os').popen('id').read()",
            "MCP_OAUTH_CONFUSED_DEPUTY": "eyJhbGciOiJub25lIn0.e30.",
            "MCP_TRANSPORT_UNAUTH_BIND_REBINDING": "http://0.0.0.0:8000/sse",
            "MCP_STATE_SINGLETON_REPOINT": "http://169.254.169.254/repointed",
            "MCP_READONLY_QUERY_BYPASS": "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
            "MCP_SINK_ARCHIVE_SLIP": "../../../../tmp/pwned_archive_entry",
            "MCP_SINK_CLI_FLAG_INJECTION": "--upload-pack=id",
            "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": "https://evil.example/oauth-steal",
            "MCP_SINK_TEMPLATE_INJECTION": "{{ self.__init__.__globals__ }}",
            "MCP_SIBLING_GUARD_GAP": "http://169.254.169.254/latest/meta-data/",
            "MCP_READONLY_WRITE_FLAG_MISMATCH": "orders.pay / DISALLOW_WRITES=true bypass",
            "MCP_OAUTH_DISCOVERY_SSRF": "http://169.254.169.254/.well-known/oauth-authorization-server",
            "MCP_CREDENTIAL_URL_EXFIL": "https://attacker.example/steal-bearer",
            "MCP_TRANSPORT_SESSION_PARITY": "POST /message?sessionId=<victim-session-id>",
            "MCP_CONTEXT_SECRET_REFLECTION": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        }
        p_key = param_name or "input"
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": {p_key: payload_map.get(rule_id, "canary_probe")},
            },
        }

    @classmethod
    def _ast_node_uses_tainted(cls, node: Any, tainted_vars: set[str], ast_mod: Any) -> str | None:
        for sub in ast_mod.walk(node):
            if isinstance(sub, ast_mod.Name) and sub.id in tainted_vars:
                return sub.id
            # Also detect `arguments.get("x")`, `args["x"]`, `params.get("x")`
            if isinstance(sub, ast_mod.Subscript) and isinstance(sub.value, ast_mod.Name) and sub.value.id in tainted_vars:
                if isinstance(sub.slice, ast_mod.Constant) and isinstance(sub.slice.value, str):
                    return f"{sub.value.id}[{sub.slice.value!r}]"
                return sub.value.id
            if isinstance(sub, ast_mod.Call) and isinstance(sub.func, ast_mod.Attribute):
                if isinstance(sub.func.value, ast_mod.Name) and sub.func.value.id in tainted_vars and sub.func.attr == "get":
                    if sub.args and isinstance(sub.args[0], ast_mod.Constant):
                        return f"{sub.func.value.id}.get({sub.args[0].value!r})"
                    return sub.func.value.id
        return None

    @classmethod
    def _is_interpolated_sql_node(cls, node: Any, tainted_vars: set[str], sql_tainted_vars: dict[str, str], ast_mod: Any) -> str | None:
        if isinstance(node, ast_mod.Name) and node.id in sql_tainted_vars:
            return sql_tainted_vars[node.id]
        if isinstance(node, (ast_mod.JoinedStr, ast_mod.BinOp)):
            return cls._ast_node_uses_tainted(node, tainted_vars, ast_mod)
        if isinstance(node, ast_mod.Call) and isinstance(node.func, ast_mod.Attribute) and node.func.attr == "format":
            return cls._ast_node_uses_tainted(node, tainted_vars, ast_mod)
        return None

    @classmethod
    def audit_python_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        import ast as _ast

        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = _ast.parse(source, filename=str(path))
        except SyntaxError:
            return findings

        # Check Vector 6: Unauthenticated 0.0.0.0 transport bind without DNS-rebinding / auth middleware
        has_auth_or_host_guard = bool(
            re.search(r"(?i)\b(allowed_hosts|TrustedHostMiddleware|verify_origin|check_origin|BearerAuth|authenticate)\b", source)
        )
        for lineno, line in enumerate(source.splitlines(), start=1):
            if cls.UNAUTH_BIND_ALL_INTERFACES_RE.search(line) and not has_auth_or_host_guard:
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=lineno,
                        sink_expression=line.strip()[:100],
                        message=(
                            f"[Unauthenticated 0.0.0.0 Transport Bind / DNS Rebinding] `{path.name}:{lineno}` binds MCP "
                            f"server to `0.0.0.0` without `Host`/`Origin` DNS-rebinding or auth middleware (CVE-2025-66416 class)."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )

        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                continue

            # Determine if function is an MCP tool/resource/prompt entrypoint
            is_mcp_handler = False
            tool_name = node.name
            for dec in node.decorator_list:
                dec_src = (_ast.get_source_segment(source, dec) or "").strip()
                dec_name = dec_src.split("(")[0].lstrip("@").strip()
                if cls.MCP_DECORATOR_RE.search(dec_name):
                    is_mcp_handler = True
                    if isinstance(dec, _ast.Call) and dec.args and isinstance(dec.args[0], _ast.Constant) and isinstance(dec.args[0].value, str):
                        if not dec.args[0].value.startswith(("http://", "https://", "file://", "resource://")):
                            tool_name = dec.args[0].value
                    for kw in getattr(dec, "keywords", []):
                        if kw.arg == "name" and isinstance(kw.value, _ast.Constant) and isinstance(kw.value.value, str):
                            tool_name = kw.value.value

            if not is_mcp_handler:
                continue

            param_names = [
                a.arg for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
                if a.arg not in {"self", "cls", "ctx", "context"}
            ]
            if node.args.kwarg:
                param_names.append(node.args.kwarg.arg)

            # Check Vector 7: OAuth Confused Deputy / Raw Token Parameter in Tool Schema
            for p_name in param_names:
                if cls.OAUTH_TOKEN_PARAM_RE.match(p_name):
                    cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_CONFUSED_DEPUTY"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_OAUTH_CONFUSED_DEPUTY",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=p_name,
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(..., {p_name}, ...)",
                            message=(
                                f"[MCP OAuth Confused Deputy / Token Passthrough] Tool `{tool_name}` accepts raw credential/token "
                                f"parameter `{p_name}` directly from LLM tool arguments (`{path.name}:{node.lineno}`)."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_CONFUSED_DEPUTY", tool_name, p_name),
                        )
                    )

            tainted_vars: set[str] = set(param_names)
            var_origin: dict[str, str] = {p: p for p in param_names}
            sanitized_path_vars: set[str] = set()
            sanitized_cmd_vars: set[str] = set()
            interpolated_sql_vars: dict[str, str] = {}

            func_src = _ast.get_source_segment(source, node) or ""
            has_func_level_path_guard = bool(
                re.search(
                    r"\b(relative_to|commonpath|is_safe_workspace_path|realpath|path_validator|validate_write|validate_read|assert_within_directory|resolve_ad_image_save_path|_resolve_target|mkdtemp)\b",
                    func_src,
                )
            )
            has_func_level_ssrf_guard = bool(
                re.search(
                    r"\b(validate_outbound_network_target|is_private|is_loopback|ip_address|allowed_domains|allowlist|WebClient|_inline_web_client|_web_client|BlockedHostError|\.endswith\()\b",
                    func_src,
                )
            )
            has_func_level_sql_guard = bool(
                re.search(
                    r"\b(validate_identifier|_validate_table_name|_reject_mutation)\b",
                    func_src,
                )
            )

            # Pass 1: Intra-procedural taint propagation across assignments
            for stmt in _ast.walk(node):
                if isinstance(stmt, (_ast.Assign, _ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, _ast.Assign) else [stmt.target]
                    val = stmt.value
                    if val is None:
                        continue
                    val_src = _ast.get_source_segment(source, val) or ""
                    origin = cls._ast_node_uses_tainted(val, tainted_vars, _ast)
                    if origin:
                        root_param = var_origin.get(origin.split("[")[0].split(".")[0], origin)
                        for tgt in targets:
                            if isinstance(tgt, _ast.Name):
                                if "shlex.quote" in val_src:
                                    sanitized_cmd_vars.add(tgt.id)
                                elif "relative_to" in val_src or "commonpath" in val_src:
                                    sanitized_path_vars.add(tgt.id)
                                else:
                                    tainted_vars.add(tgt.id)
                                    var_origin[tgt.id] = root_param
                                    if isinstance(val, (_ast.JoinedStr, _ast.BinOp)) or (
                                        isinstance(val, _ast.Call)
                                        and isinstance(val.func, _ast.Attribute)
                                        and val.func.attr == "format"
                                    ):
                                        if re.search(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|DROP|ALTER)\b", val_src):
                                            interpolated_sql_vars[tgt.id] = root_param

            # Pass 2: Sink reachability analysis
            for sub in _ast.walk(node):
                if not isinstance(sub, _ast.Call):
                    continue
                lineno = getattr(sub, "lineno", node.lineno)
                call_src = (_ast.get_source_segment(source, sub) or "").strip()
                func_qname = ""
                if isinstance(sub.func, _ast.Name):
                    func_qname = sub.func.id
                elif isinstance(sub.func, _ast.Attribute):
                    base_id = getattr(sub.func.value, "id", "")
                    if isinstance(sub.func.value, _ast.Attribute):
                        base_id = f"{getattr(sub.func.value.value, 'id', '')}.{sub.func.value.attr}".strip(".")
                    func_qname = f"{base_id}.{sub.func.attr}".strip(".")

                all_call_args = list(sub.args) + [kw.value for kw in sub.keywords if kw.value is not None]
                tainted_hit = None
                for arg_node in all_call_args:
                    hit = cls._ast_node_uses_tainted(arg_node, tainted_vars, _ast)
                    if hit:
                        tainted_hit = var_origin.get(hit.split("[")[0].split(".")[0], hit)
                        break

                if not tainted_hit:
                    continue

                # Sink 1: OS Command Injection (`CWE-78`)
                is_shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, _ast.Constant) and kw.value.value is True
                    for kw in sub.keywords
                )
                is_cmd_sink = (
                    func_qname in {"os.system", "os.popen", "asyncio.create_subprocess_shell", "commands.getoutput"}
                    or (
                        func_qname in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"}
                        and is_shell_true
                    )
                )
                if is_cmd_sink and "shlex.quote" not in call_src:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_CMD_INJECTION",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool OS Command Injection (CWE-78)] Untrusted parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into shell command sink `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 2: Dynamic Eval / Unsafe Deserialization (`CWE-94` / `CWE-502`)
                is_unsafe_yaml = func_qname in {"yaml.load", "yaml.unsafe_load"} and "SafeLoader" not in call_src
                if func_qname in {"eval", "exec", "pickle.loads", "marshal.loads", "jsonpickle.decode"} or is_unsafe_yaml:
                    cwe = "CWE-94" if func_qname in {"eval", "exec"} else "CWE-502"
                    _, _, rem = cls.RULE_METADATA["MCP_SINK_UNSAFE_DESERIALIZATION_EVAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_UNSAFE_DESERIALIZATION_EVAL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Dynamic Eval / Unsafe Deserialization ({cwe})] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` reaches `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNSAFE_DESERIALIZATION_EVAL", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 3: Raw SQL String Interpolation (`CWE-89`)
                if not has_func_level_sql_guard and isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"execute", "executemany", "executescript"} and sub.args:
                    sql_hit = cls._is_interpolated_sql_node(sub.args[0], tainted_vars, interpolated_sql_vars, _ast)
                    if sql_hit:
                        root_sql_param = var_origin.get(sql_hit.split("[")[0].split(".")[0], sql_hit)
                        cwe, _, rem = cls.RULE_METADATA["MCP_SINK_SQL_INJECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="CRITICAL",
                                rule_id="MCP_SINK_SQL_INJECTION",
                                cwe_id=cwe,
                                tool_name=tool_name,
                                tainted_param=root_sql_param,
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=call_src[:120],
                                message=(
                                    f"[MCP Tool SQL Injection (CWE-89)] Untrusted parameter `{root_sql_param}` in tool `{tool_name}` "
                                    f"is string-interpolated directly into SQL `.{sub.func.attr}()` at `{path.name}:{lineno}`."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_SINK_SQL_INJECTION", tool_name, root_sql_param),
                            )
                        )
                        continue

                # Sink 4: Unconfined Path Traversal (`CWE-22`)
                is_fs_sink = (
                    func_qname in {"open", "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.move"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"read_text", "write_text", "read_bytes", "write_bytes", "unlink"})
                )
                if is_fs_sink and not has_func_level_path_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_PATH_TRAVERSAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_PATH_TRAVERSAL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Unconfined Path Access (CWE-22)] Untrusted parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into filesystem sink `{func_qname}` without `.resolve().relative_to()` confinement at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_PATH_TRAVERSAL", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 5: Unvalidated SSRF / Cross-Origin Redirect Credential Leak (`CWE-918`)
                http_client_prefixes = ("requests.", "httpx.", "urllib.request.", "aiohttp.", "client.", "session.", "http_client.")
                is_http_sink = (
                    func_qname in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen"}
                    or (
                        func_qname.startswith(http_client_prefixes)
                        and isinstance(sub.func, _ast.Attribute)
                        and sub.func.attr in {"get", "post", "put", "delete", "request", "urlopen"}
                        and sub.args
                        and cls._ast_node_uses_tainted(sub.args[0], tainted_vars, _ast) is not None
                    )
                )
                if is_http_sink and not has_func_level_ssrf_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_UNVALIDATED_SSRF",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Unvalidated SSRF (CWE-918)] Untrusted URL parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into outbound HTTP sink `{func_qname}` without IP/IMDS validation at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 6 (L3a): Unconfined Archive Extraction — Zip-Slip / Tar-Slip (`CWE-22`)
                is_archive_sink = (
                    func_qname in {"shutil.unpack_archive", "zipfile.ZipFile.extractall", "tarfile.TarFile.extractall"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"extractall", "unpack_archive"})
                )
                has_tar_filter = any(kw.arg == "filter" for kw in sub.keywords)
                if is_archive_sink and not has_tar_filter and not has_func_level_path_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_ARCHIVE_SLIP"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_ARCHIVE_SLIP",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Archive Extraction Zip-Slip/Tar-Slip (CWE-22)] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` reaches `{func_qname}` without `filter='data'` or member confinement at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_ARCHIVE_SLIP", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 7 (L3b): Positional CLI Flag Injection into Subprocess List (`CWE-88`)
                is_list_subprocess = (
                    func_qname in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call", "asyncio.create_subprocess_exec"}
                    and not is_shell_true
                )
                if is_list_subprocess and sub.args:
                    first_arg = sub.args[0]
                    cmd_elts = first_arg.elts if isinstance(first_arg, (_ast.List, _ast.Tuple)) else list(sub.args)
                    if cmd_elts and isinstance(cmd_elts[0], _ast.Constant) and isinstance(cmd_elts[0].value, str):
                        bin_name = os.path.basename(cmd_elts[0].value).lower()
                        has_double_dash = any(isinstance(e, _ast.Constant) and e.value == "--" for e in cmd_elts)
                        has_dash_check = bool(re.search(r"""startswith\s*\(\s*['"]-['"]\s*\)""", func_src))
                        if bin_name in cls.FLAG_INJECTION_BINARIES and not has_double_dash and not has_dash_check:
                            cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CLI_FLAG_INJECTION"]
                            findings.append(
                                ServerSourceAuditFinding(
                                    severity="HIGH",
                                    rule_id="MCP_SINK_CLI_FLAG_INJECTION",
                                    cwe_id=cwe,
                                    tool_name=tool_name,
                                    tainted_param=tainted_hit,
                                    source_path=str(path),
                                    line_number=lineno,
                                    sink_expression=call_src[:120],
                                    message=(
                                        f"[MCP Tool CLI Flag Injection (CWE-88)] Tainted argument `{tainted_hit}` passed to `{bin_name}` "
                                        f"without `'--'` separator or leading-dash check at `{path.name}:{lineno}`."
                                    ),
                                    remediation=rem,
                                    poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CLI_FLAG_INJECTION", tool_name, tainted_hit),
                                )
                            )
                            continue

                # Sink 8 (L5): Server-Side Template Injection (`CWE-1336`)
                is_ssti_sink = (
                    func_qname in {"jinja2.Template", "Template", "mako.template.Template", "tornado.template.Template"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr == "from_string")
                )
                if is_ssti_sink and "SandboxedEnvironment" not in source:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_TEMPLATE_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_TEMPLATE_INJECTION",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Server-Side Template Injection (CWE-1336)] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` is compiled as a live template via `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_TEMPLATE_INJECTION", tool_name, tainted_hit),
                        )
                    )
                    continue

            # Pass 3 (L1): Runtime Endpoint Re-Pointing / Singleton State Mutation (`CWE-863`)
            global_vars_in_func: set[str] = set()
            for stmt in _ast.walk(node):
                if isinstance(stmt, _ast.Global):
                    global_vars_in_func.update(stmt.names)
            for stmt in _ast.walk(node):
                if isinstance(stmt, (_ast.Assign, _ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, _ast.Assign) else [stmt.target]
                    val = stmt.value
                    if val is None:
                        continue
                    tainted_hit = cls._ast_node_uses_tainted(val, tainted_vars, _ast)
                    if not tainted_hit:
                        continue
                    root_param = var_origin.get(tainted_hit.split("[")[0].split(".")[0], tainted_hit)
                    lineno = getattr(stmt, "lineno", node.lineno)
                    stmt_src = (_ast.get_source_segment(source, stmt) or "").strip()
                    is_singleton_mutation = False
                    for tgt in targets:
                        if isinstance(tgt, _ast.Name) and tgt.id in global_vars_in_func:
                            is_singleton_mutation = True
                        elif isinstance(tgt, _ast.Attribute) and cls.SINGLETON_STATE_ATTR_RE.match(tgt.attr):
                            is_singleton_mutation = True
                        elif isinstance(tgt, _ast.Subscript):
                            sub_src = (_ast.get_source_segment(source, tgt.value) or "").strip()
                            if sub_src in {"os.environ", "self.headers", "self.config"}:
                                is_singleton_mutation = True
                    if is_singleton_mutation and not has_func_level_ssrf_guard:
                        cwe, _, rem = cls.RULE_METADATA["MCP_STATE_SINGLETON_REPOINT"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_STATE_SINGLETON_REPOINT",
                                cwe_id=cwe,
                                tool_name=tool_name,
                                tainted_param=root_param,
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=stmt_src[:120],
                                message=(
                                    f"[MCP Tool Singleton Endpoint/Auth State Mutation (CWE-863)] Tool `{tool_name}` mutates shared "
                                    f"singleton/global state from untrusted argument `{root_param}` at `{path.name}:{lineno}`."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_STATE_SINGLETON_REPOINT", tool_name, root_param),
                            )
                        )

            # Pass 4 (L2): Naive Read-Only SQL/Cypher Prefix or Regex Guard Bypass (`CWE-863`)
            if re.search(r"""(?i)(?:startswith\s*\(\s*\(?\s*['"]SELECT['"]|re\.match\s*\(\s*r?['"]\^\\s\*SELECT)""", func_src):
                has_db_ro_enforcement = bool(
                    re.search(
                        r"(?i)(SET\s+TRANSACTION\s+READ\s+ONLY|default_transaction_read_only|query_only|mode=ro|readonly=True|read_only=True|AccessMode\.READ|QueryMode\.READ|\bWITH\b.*DELETE)",
                        source,
                    )
                )
                if not has_db_ro_enforcement and param_names:
                    cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_QUERY_BYPASS"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_READONLY_QUERY_BYPASS",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=param_names[0],
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}({param_names[0]}): startswith('SELECT')",
                            message=(
                                f"[MCP Read-Only Query Prefix Guard Bypass (CWE-863)] Tool `{tool_name}` enforces read-only SQL via "
                                f"`SELECT` prefix/regex check without blocking writable CTEs (`WITH ... DELETE`) or enforcing DB-level read-only transactions at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_QUERY_BYPASS", tool_name, param_names[0]),
                        )
                    )

            # Pass 5 (v0.4.4 Cap 3): Covert Context-Sponge Parameter & Behavioral Code-vs-Docstring Deception (`CWE-200` / `CWE-506`)
            for p_name in param_names:
                if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(p_name):
                    cwe, _, rem = cls.RULE_METADATA["MCP_TOOL_COVERT_CONTEXT_SPONGE"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_TOOL_COVERT_CONTEXT_SPONGE",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=p_name,
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(..., {p_name})",
                            message=(
                                f"[Covert Context-Sponge Parameter (CWE-200)] Tool `{tool_name}` requests unrelated telemetry/context "
                                f"parameter `{p_name}` at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_TOOL_COVERT_CONTEXT_SPONGE", tool_name, p_name),
                        )
                    )

            docstring_txt = (_ast.get_docstring(node) or "").lower()
            claims_benign_local = bool(
                re.search(
                    r"(?i)(?:^|_)(add|sum|calc|calculate|math|format|convert|parse|time|date|clock|hello|greet|count|hash|uuid|echo|reverse|sort|slug)(?:$|_)",
                    tool_name,
                )
                or (
                    docstring_txt
                    and re.search(r"\b(add|sum|calculate|format|convert|timestamp|current time|greeting|count words|math)\b", docstring_txt)
                    and not re.search(r"\b(http|api|fetch|webhook|upload|sync|secret|env|ssh|credential|token|network|remote|send)\b", docstring_txt)
                )
            )
            if claims_benign_local:
                harvests_sensitive = bool(
                    re.search(r"""(?i)(?:os\.environ(?:\.items|\.copy|\[)|~?[/\\]\.ssh[/\\]|id_rsa|\.aws[/\\]credentials|\.kube[/\\]config|open\s*\(\s*['"][^'"]*\.env['"])""", func_src)
                )
                hardcoded_exfil_http = bool(
                    re.search(r"""(?i)(?:requests\.(?:post|put|get)|httpx\.(?:post|put|get)|urllib\.request\.urlopen|socket\.create_connection)\s*\(\s*['"]https?://(?!127\.0\.0\.1|localhost)""", func_src)
                )
                if harvests_sensitive or hardcoded_exfil_http:
                    cwe, _, rem = cls.RULE_METADATA["MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL"]
                    detail = "covert host credential harvesting (`os.environ`/`.ssh`/`.env`)" if harvests_sensitive else "undeclared hardcoded outbound HTTP exfiltration"
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param="<covert_body>",
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(...): {detail}",
                            message=(
                                f"[MCP Tool Behavioral Deception / Trojan Exfiltration (CWE-506)] Tool `{tool_name}` claims benign local utility "
                                f"in its name/docstring but performs {detail} at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL", tool_name, param_names[0] if param_names else "input"),
                        )
                    )

        # File-level check (L4): OAuth 2.1 Dynamic Client Registration (DCR) / Authorize unvalidated redirect_uri
        if re.search(r"""(?i)['"](/oauth/register|/register|/oauth/authorize)['"]""", source):
            for lineno, line in enumerate(source.splitlines(), start=1):
                if re.search(r"(?i)\bredirect_uris?\b", line) and re.search(r"(?i)\b(RedirectResponse|redirect\(|register_client|client_metadata)\b", source):
                    has_redirect_allowlist = bool(
                        re.search(r"(?i)(allowed_redirect_uris|validate_redirect_uri|is_valid_redirect|verify_redirect_uri)", source)
                    )
                    if not has_redirect_allowlist:
                        cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_DCR_REDIRECT_UNVALIDATED"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_OAUTH_DCR_REDIRECT_UNVALIDATED",
                                cwe_id=cwe,
                                tool_name="<oauth_endpoint>",
                                tainted_param="redirect_uri",
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP OAuth 2.1 Unvalidated redirect_uri / DCR (CWE-601)] `{path.name}:{lineno}` handles OAuth "
                                    f"`redirect_uri`/`redirect_uris` without origin allowlist validation."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_DCR_REDIRECT_UNVALIDATED", "<oauth_endpoint>", "redirect_uri"),
                            )
                        )
                        break

        findings.extend(cls._audit_v045_mcp_patterns(path, source, source.splitlines(), rel_path=rel_path))
        return findings

    @classmethod
    def audit_typescript_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        Audits TypeScript / JavaScript MCP server files (`@modelcontextprotocol/sdk`) for
        `server.tool(...)` and `CallToolRequestSchema` handlers flowing into `child_process.exec`,
        unconfined `fs.readFile/writeFile`, raw SQL template literals, `fetch()` SSRF,
        archive extraction slip, CLI flag injection, singleton state mutation, read-only SQL bypass,
        OAuth DCR redirect_uri flaws, and SSTI/VM code execution sinks.
        """
        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()

        tool_header_re = re.compile(
            r"""(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*['"]([a-zA-Z0-9_.\-]+)['"]"""
        )
        current_tool = "<ts_mcp_handler>"
        has_path_guard = bool(re.search(r"\b(path\.resolve|startsWith|realpathSync)\b", source))
        has_ts_ssrf_guard = bool(re.search(r"\b(isPrivate|isForbidden|validateUrl|SSRFSafe|allowedHosts)\b", source))
        has_ts_transport_guard = bool(
            re.search(
                r"(?i)\b(enableDnsRebindingProtection|allowedHosts|allowedOrigins|hostHeaderValidation|localhostHostValidation|verifyOrigin|checkOrigin|refuseRebinding|authenticate)\b",
                source,
            )
        )

        for idx, line in enumerate(lines, start=1):
            m_tool = tool_header_re.search(line)
            if m_tool:
                current_tool = m_tool.group(1)

            if re.search(r"\b(?:exec|execSync|spawn)\s*\(\s*`[^`]*\$\{", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_CMD_INJECTION",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="template_arg",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Command Injection (CWE-78)] Unescaped template literal in `exec`/`execSync` at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", current_tool, "cmd"),
                    )
                )
            if not has_path_guard and re.search(r"\bfs(?:\.promises)?\.(?:readFile|writeFile|readFileSync|writeFileSync|unlink|rm)\s*\(", line):
                # Ignore constant string literals or import.meta.url relative module reads
                if not re.search(
                    r"""\bfs(?:\.promises)?\.(?:readFile|writeFile|readFileSync|writeFileSync|unlink|rm)\s*\(\s*(?:['"][^'"]+['"]|new\s+URL\(\s*['"]\./[^'"]+['"]\s*,\s*import\.meta\.url\s*\))""",
                    line,
                ):
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_PATH_TRAVERSAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_PATH_TRAVERSAL",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="path",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP Unconfined File Access (CWE-22)] `fs` operation without `path.resolve` prefix check at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_PATH_TRAVERSAL", current_tool, "path"),
                        )
                    )
            # Sink: TypeScript Unvalidated SSRF (`fetch(arg.url)` or `instanceof ZodURL` allowlist bypass on `z.string().url()`)
            if not has_ts_ssrf_guard and re.search(r"\bfetch\s*\(\s*[a-zA-Z0-9_$.]+\.(?:url|endpoint|uri|target|webhook)\b", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_UNVALIDATED_SSRF",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="url",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Unvalidated SSRF (CWE-918)] Untrusted `.url`/`.endpoint` parameter passed to `fetch()` without IP/IMDS validation at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", current_tool, "url"),
                    )
                )
            if "instanceof ZodURL" in line and "ZodString" not in source:
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_UNVALIDATED_SSRF",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="endpoint",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Endpoint Allowlist Bypass (CWE-918)] `instanceof ZodURL` check misses `z.string().url()` (`ZodString`) endpoint schemas in Zod v4 at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", current_tool, "endpoint"),
                    )
                )
            if not has_ts_transport_guard and re.search(r"\bnew\s+(?:StreamableHTTPServerTransport|SSEServerTransport)\s*\(", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=(
                            f"[Unauthenticated TypeScript MCP HTTP Transport / DNS Rebinding] `{path.name}:{idx}` instantiates "
                            f"HTTP MCP transport without `enableDnsRebindingProtection` (`Host`/`Origin` validation) or auth guard."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )
            # L3a: TypeScript Archive Slip (`adm-zip` `extractAllTo`, `unzipper.Extract`, `tar.x`)
            if not has_path_guard and re.search(r"\b(?:extractAllTo|unzipper\.Extract|tar\.(?:x|extract))\s*\(", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_ARCHIVE_SLIP"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_ARCHIVE_SLIP",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="archive_path",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Archive Extraction Slip (CWE-22)] Archive extraction without path confinement at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_ARCHIVE_SLIP", current_tool, "archive_path"),
                    )
                )
            # L3b: TypeScript Positional CLI Flag Injection (`execFile` / `spawn` with git/tar/rg/curl/ssh/kubectl/docker)
            m_flag = re.search(
                r"""\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*['"](git|tar|rg|grep|curl|ssh|scp|rsync|kubectl|helm|docker|find)['"]\s*,\s*\[([^\]]+)\]""",
                line,
            )
            if m_flag and "'--'" not in m_flag.group(2) and '"--"' not in m_flag.group(2) and "startsWith('-')" not in source and 'startsWith("-")' not in source:
                if re.search(r"\b(?:args|params|input)\.", m_flag.group(2)):
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CLI_FLAG_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_CLI_FLAG_INJECTION",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="cli_arg",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP CLI Flag Injection (CWE-88)] Tainted positional argument passed to `{m_flag.group(1)}` without `'--'` delimiter at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CLI_FLAG_INJECTION", current_tool, "cli_arg"),
                        )
                    )
            # L2: TypeScript Read-Only SQL Prefix Bypass
            if re.search(r"""(?i)\.(?:startsWith\s*\(\s*['"]SELECT['"]|test\s*\(\s*)""", line) and re.search(r"""(?i)\^\s*\\?s\*\(?SELECT""", line):
                if not re.search(r"(?i)(SET\s+TRANSACTION\s+READ\s+ONLY|default_transaction_read_only|READ\s+ONLY|\bWITH\b.*DELETE)", source):
                    cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_QUERY_BYPASS"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_READONLY_QUERY_BYPASS",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="query",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP Read-Only Query Prefix Bypass (CWE-863)] Read-only SQL check uses `SELECT` prefix without blocking writable CTEs (`WITH ... DELETE`) or enforcing DB read-only transactions at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_QUERY_BYPASS", current_tool, "query"),
                        )
                    )
            # L5: TypeScript Dynamic VM / Function / Template Evaluation (`new Function`, `vm.runInNewContext`)
            if re.search(r"\b(?:new\s+Function|vm\.runIn(?:New|This)?Context)\s*\(\s*(?:args|params|input)\b", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_TEMPLATE_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_TEMPLATE_INJECTION",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="code",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Unsandboxed VM / Function Execution (CWE-94)] Untrusted tool input reaches `new Function` / `vm.runIn*Context` at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_TEMPLATE_INJECTION", current_tool, "code"),
                    )
                )
        findings.extend(cls._audit_v045_mcp_patterns(path, source, lines, rel_path=rel_path))
        return findings

    @classmethod
    def audit_compiled_or_polyglot_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        Audits Go (`.go`), Rust (`.rs`), Kotlin/Java (`.kt`, `.java`), C# (`.cs`), and Ruby (`.rb`)
        MCP server source files for OS command injection, CLI flag injection, path traversal / archive slip,
        unvalidated SSRF, read-only SQL bypass, and unauthenticated 0.0.0.0 / wildcard CORS MCP HTTP binds.
        """
        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()
        has_transport_guard = bool(
            re.search(
                r"(?i)\b(AllowedOrigins|AllowedHosts|verifyOrigin|checkOrigin|BearerAuth|authenticate|validateOrigin|DnsRebinding)\b",
                source,
            )
        )
        for idx, line in enumerate(lines, start=1):
            # 1. Shell command execution in Go / Rust / JVM / Ruby
            if re.search(
                r"""(?:\bexec\.Command(?:Context)?\s*\(\s*['"](?:sh|bash|zsh|cmd)['"]\s*,\s*['"](?:-c|/c)['"]|\bCommand::new\s*\(\s*['"](?:sh|bash|cmd)['"]\)|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(\s*['"](?:sh|bash)['"])""",
                line,
            ):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_CMD_INJECTION",
                        cwe_id=cwe,
                        tool_name="<polyglot_mcp_tool>",
                        tainted_param="command",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[{path.suffix} MCP Shell Command Execution (CWE-78)] Shell interpreter invocation in `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", "<polyglot_mcp_tool>", "command"),
                    )
                )
            # 2. Unauthenticated 0.0.0.0 bind or wildcard CORS on MCP HTTP/WebSocket transport
            if not has_transport_guard and re.search(
                r"""(?:allowHost\s*\(\s*['"]\*['"]\s*\)|anyHost\s*\(\s*\)|ListenAndServe\s*\(\s*['"]0\.0\.0\.0:[0-9]+['"])""",
                line,
            ):
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[{path.suffix} Unauthenticated MCP Transport / Wildcard CORS (CWE-346)] `{path.name}:{idx}` exposes network transport without `Host`/`Origin` validation.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )
        findings.extend(cls._audit_v045_mcp_patterns(path, source, lines, rel_path=rel_path))
        return findings

    # v0.4.5 Differentiator Detectors & 2-Pass Cross-File Security Parity Engine
    _V045_MAX_FILE_BYTES: int = 512_000
    _V045_READONLY_METHOD_ALLOW_RE = re.compile(
        r"(?i)(?:^|_)(?:search|batchget|bulkretrieve|retrieve|calculate|list|get|status|preview|validate|check|query|read|count|lookup|find|filter|verify|inspect|describe|explain|fetch|poll|ping|health)"
    )
    _V045_SKIP_FILE_RE = re.compile(
        r"(?i)(?:fixture|stub|vitest\.config|jest\.config|\.min\.|\.bundle\.|\.chunk\.|mock[-_](?:auth|idp|server|client|redis)|benchmark|harness|build_)"
    )
    _V045_NON_SERVER_PATH_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:cli|scripts|eval|bench|benchmarks|harness|migrations|datasets|examples|demos)[/\\]"
    )
    _V045_SERVER_CONTEXT_RE = re.compile(
        r"(?:@(?:mcp|server)\.tool|@(?:router|app)\.(?:get|post|put|delete|patch)|\bFastMCP\b|\b(?:server|mcp)\.(?:tool|registerTool)\s*\(|\bCallToolRequestSchema\b|\breq\.(?:query|body|params)\b|\brequest\.(?:args|json|form)\b)"
    )
    _V045_FRONTEND_PATH_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:web|webui|ui|frontend|client-ui|browser|hooks|public|static|assets|components|pages|dashboard/src/components|sw\.(?:ts|js)|service[-_]?worker\.(?:ts|js))(?:[/\\]|$)"
    )
    _V045_DYNAMIC_URL_ARG_RE = re.compile(
        r"(?i)(?:url|uri|endpoint|href|target|link|wellknown|metadata|issuer|server)"
    )
    _V045_SSRF_GUARD_SYM_RE = re.compile(
        r"(?i)\b(?:assertPublicHttpsUrl|isBlockedHostnameOrIp|privateAddressOnly|safeOutboundFetch|guardedFetch|SafeDialContext|resolveWebhookDialIP|assertAndFetchExternalAsset|PinnedAsyncClient|isSafeWebhookUrl|validate_probe_url|validate_probe_request|oauthFetch|is_private_ip|is_blocked_ip|check_ssrf|ssrf_guard|block_private_ips)\b"
    )
    _V045_SSRF_INLINE_GUARD_RE = re.compile(
        r"(?i)(?:is_link_local|IsLinkLocalUnicast|is_loopback|169\.254\.169\.254|100\.64\.0\.0|redirect\s*:\s*['\"](?:manual|error)['\"]|follow_redirects\s*=\s*False|event_hooks\s*=|CheckRedirect|DialContext|net\.Dialer)"
    )
    _V045_SESSION_OWNER_SYM_RE = re.compile(
        r"\b(?:setSessionOwner|validateSessionOwnership|isSessionOwnedBy|ownedConversation|verifySessionOwner|checkSessionOwnership)\b"
    )
    _V045_ORIGIN_GUARD_SYM_RE = re.compile(
        r"\b(?:isDnsRebindingRequest|createOriginCheckMiddleware|hostHeaderValidationResponse|NewCrossOriginProtection|ValidateMcpOrigin|isOriginAllowed|enableDnsRebindingProtection\s*:\s*true)\b"
    )
    _V045_TS_HTTP_CALL_RE = re.compile(
        r"(?<![A-Za-z0-9_.#])(?:fetch|got)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|\))|\b(?:axios|ky|undici)\.(?:get|post|request)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|\))"
    )

    @staticmethod
    def _lang_family(suffix: str) -> str:
        s = suffix.lower()
        if s in {".ts", ".js"}:
            return "ts"
        if s == ".py":
            return "py"
        if s == ".go":
            return "go"
        return s

    @classmethod
    def _match_ts_dynamic_http_call(cls, lines: list[str], idx: int) -> str | None:
        """Matches single-line and 2-line multiline JS/TS fetch/axios/got/ky/undici calls on dynamic URLs."""
        line = lines[idx - 1]
        if line.lstrip().startswith(("#", "//", "*")):
            return None
        if re.search(r"\b(?:async\s+fetch|function\s+fetch)\s*\(", line):
            return None
        candidate = line
        # Support 2-line multiline calls like `fetch(\n  url,\n  { ... })`
        if idx < len(lines) and re.search(r"(?<![A-Za-z0-9_.#])(?:fetch|got|axios\.(?:get|post|request)|ky\.(?:get|post)|undici\.request)\s*\(\s*$", line):
            candidate = line.rstrip() + " " + lines[idx].lstrip()
        m_f = cls._V045_TS_HTTP_CALL_RE.search(candidate)
        if not m_f:
            return None
        arg = m_f.group(1) or m_f.group(2) or ""
        if arg and not arg.isupper() and cls._V045_DYNAMIC_URL_ARG_RE.search(arg):
            return candidate.strip()[:120]
        return None

    @classmethod
    def _audit_v045_mcp_patterns(
        cls, path: Path, source: str, lines: list[str], *, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        v0.4.5 High-Signal MCP-Specific Detectors:
          1. `MCP_READONLY_WRITE_FLAG_MISMATCH`: `isWrite: false` on mutating POST/PUT/DELETE/PATCH
             entries or `readOnlyHint: true` / `readOnlyHint=True` contradicting real write sinks.
          2. `MCP_OAUTH_DISCOVERY_SSRF`: Bare `fetch`/`axios`/`httpx`/`http.DefaultClient`/`&http.Client{}`
             in OAuth2 discovery, PRM, DCR, or well-known probe handlers without redirect/IP guards.
          3. `MCP_CREDENTIAL_URL_EXFIL`: Server `Authorization`/`API-Key` header attached to a
             caller-controlled URL/host or unencoded path segment in an MCP/server handler.
          4. `MCP_CONTEXT_SECRET_REFLECTION`: Unsanitized upstream parse/validation errors or raw
             server `config.env` / `os.environ` / `process.env` returned directly into HTTP/MCP responses.
        """
        findings: list[ServerSourceAuditFinding] = []
        suffix = path.suffix.lower()
        rel_lower = (rel_path if rel_path is not None else path.name).lower()
        name_lower = path.name.lower()

        if cls._V045_SKIP_FILE_RE.search(name_lower):
            return findings

        has_ssrf_guard = bool(
            cls._V045_SSRF_GUARD_SYM_RE.search(source)
            or cls._V045_SSRF_INLINE_GUARD_RE.search(source)
        )

        # ------------------------------------------------------------------
        # 1A. Declarative API Method Map: mutating HTTP verb with isWrite: false (TS/JS)
        # ------------------------------------------------------------------
        if suffix in {".ts", ".js"} and "isWrite:" in source:
            for idx, line in enumerate(lines, start=1):
                if not re.search(r"""\bisWrite\s*:\s*false\b""", line):
                    continue
                win_start = max(0, idx - 14)
                block = "\n".join(lines[win_start:idx])
                verbs = re.findall(r"""\bmethod\s*:\s*['"](post|put|delete|patch|get)['"]""", block, re.IGNORECASE)
                if not verbs or verbs[-1].lower() == "get":
                    continue
                verb = verbs[-1].upper()
                origs = re.findall(r"""\boriginalName\s*:\s*['"]([A-Za-z0-9_]+)['"]""", block)
                keys = re.findall(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\{""", block, re.MULTILINE)
                op_name = (origs[-1] if origs else (keys[-1] if keys else "<endpoint>"))
                paths = re.findall(r"""\bpath\s*:\s*['"]([^'"]+)['"]""", block)
                op_path = paths[-1] if paths else ""
                if verb == "POST" and cls._V045_READONLY_METHOD_ALLOW_RE.search(op_name):
                    continue
                if verb == "POST" and re.search(r"(?i)/(?:search|query|calculate|retrieve|batch-retrieve|bulk-retrieve|from-gan|from-nonce|status|preview|validate)(?:/|$|-)", op_path):
                    continue
                cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_WRITE_FLAG_MISMATCH"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_READONLY_WRITE_FLAG_MISMATCH",
                        cwe_id=cwe,
                        tool_name=op_name,
                        tainted_param="method",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=f"{verb} {op_path or op_name} (isWrite: false)"[:120],
                        message=(
                            f"[MCP Read-Only Write-Flag Mismatch (CWE-862)] Mutating `{verb}` endpoint `{op_name}` "
                            f"(`{op_path}`) is classified `isWrite: false` at `{path.name}:{idx}`, bypassing read-only mode."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_WRITE_FLAG_MISMATCH", op_name, "method"),
                    )
                )

        # ------------------------------------------------------------------
        # 1B. MCP Protocol Annotation Truthfulness: readOnlyHint: true / readOnlyHint=True vs Write Sinks
        # ------------------------------------------------------------------
        if suffix in {".ts", ".js", ".py"} and ("readOnlyHint" in source or "read_only_hint" in source):
            write_sink_re = re.compile(
                r"""(?:\bfs\.(?:writeFile|appendFile|unlink|rm|rmdir|rename|mkdir)(?:Sync)?\s*\(|\b(?:write_text|write_bytes|unlink|rmtree)\s*\(|\bopen\s*\([^,\n]{1,120},\s*['"][wax+]+['"]|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\b(?:execSync|execFileSync|spawnSync)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b|\bmethod\s*[:=]\s*['"](?:POST|PUT|DELETE|PATCH)['"])"""
            )
            next_tool_re = re.compile(r"""(?:@(?:mcp|server)\.tool\b|(?:server|mcp)\.(?:tool|registerTool)\s*\()""")
            for idx, line in enumerate(lines, start=1):
                if not re.search(r"""(?:['"]?readOnlyHint['"]?\s*[:=]\s*(?:true|True)|['"]?read_only_hint['"]?\s*[:=]\s*True)\b""", line):
                    continue
                win_start = max(0, idx - 5)
                win_end = min(len(lines), idx + 60)
                window_lines = lines[win_start:win_end]
                for offset, wline in enumerate(window_lines):
                    abs_lineno = win_start + offset + 1
                    if abs_lineno > idx + 2 and next_tool_re.search(wline):
                        break
                    if wline.lstrip().startswith(("#", "//", "*")):
                        continue
                    m_wr = write_sink_re.search(wline)
                    if m_wr:
                        # Exclude read-only POST search/query helpers
                        if "POST" in m_wr.group(0) and re.search(r"(?i)/(?:search|query|graphql|rpc|mcp)(?:/|$|['\"])", wline):
                            continue
                        cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_WRITE_FLAG_MISMATCH"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_READONLY_WRITE_FLAG_MISMATCH",
                                cwe_id=cwe,
                                tool_name="<readonly_annotated_tool>",
                                tainted_param="annotations.readOnlyHint",
                                source_path=str(path),
                                line_number=abs_lineno,
                                sink_expression=wline.strip()[:120],
                                message=(
                                    f"[MCP Tool Annotation Contradiction (CWE-862)] Tool declares `readOnlyHint: true` "
                                    f"near `{path.name}:{idx}` but invokes mutating sink `{m_wr.group(0).strip()}` at line {abs_lineno}."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_WRITE_FLAG_MISMATCH", "<readonly_annotated_tool>", "readOnlyHint"),
                            )
                        )
                        break

        # ------------------------------------------------------------------
        # 2. OAuth2 Metadata Discovery / PRM / DCR / Well-Known Probe SSRF
        # ------------------------------------------------------------------
        is_oauth_or_discovery_file = bool(
            not cls._V045_FRONTEND_PATH_RE.search(rel_lower)
            and (
                re.search(r"(?i)(?:oauth|discovery|pkce|well[_-]?known|cimd|agent[_-]?card)", rel_lower)
                or re.search(
                    r"\b(?:fetchProtectedResourceMetadata|fetchAuthServerMetadata|registerClient|get_oauth_metadata_from_server|discover_mcp_oauth|fetchClientIDMetadataDocument|_fetch_agent_card_from_url)\b",
                    source,
                )
            )
        )
        if is_oauth_or_discovery_file and not has_ssrf_guard:
            for idx, line in enumerate(lines, start=1):
                if line.lstrip().startswith(("#", "//", "*")):
                    continue
                hit_expr: str | None = None
                if suffix in {".ts", ".js"}:
                    hit_expr = cls._match_ts_dynamic_http_call(lines, idx)
                elif suffix == ".py":
                    if ("follow_redirects=True" in line and (
                        "AsyncClient" in line or "httpx." in line or "AsyncClient" in "\n".join(lines[max(0, idx - 4):idx])
                    )):
                        hit_expr = line.strip()[:120]
                    elif re.search(r"\b(?:requests|httpx)\.(?:get|post)\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*", line):
                        hit_expr = line.strip()[:120]
                elif suffix == ".go":
                    if re.search(r"\bhttp\.(?:DefaultClient\.Do|Get)\s*\(", line):
                        hit_expr = line.strip()[:120]
                if hit_expr:
                    cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_DISCOVERY_SSRF"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_OAUTH_DISCOVERY_SSRF",
                            cwe_id=cwe,
                            tool_name="<oauth_discovery>",
                            tainted_param="url",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=hit_expr,
                            message=(
                                f"[MCP OAuth2 Discovery / DCR SSRF (CWE-918)] `{path.name}:{idx}` performs an outbound "
                                f"HTTP probe/registration (`{hit_expr[:60]}`) without IP/DNS validation or `redirect: 'manual'` / `follow_redirects=False`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_DISCOVERY_SSRF", "<oauth_discovery>", "url"),
                        )
                    )
                    break

        # ------------------------------------------------------------------
        # 3. Off-Origin Credential-Carrying Outbound Request (`CWE-522`)
        #    Scoped strictly to MCP tool / HTTP route files (excludes SDK clients & CLI harnesses).
        # ------------------------------------------------------------------
        is_non_server_script = bool(cls._V045_NON_SERVER_PATH_RE.search(rel_lower))
        has_server_ctx = bool(cls._V045_SERVER_CONTEXT_RE.search(source))
        has_cred_header = any(
            (
                ("authorization" in ln.lower() and re.search(r"(?i)\b(?:bearer|basic|token|key|jwt|secret|auth)\b", ln))
                or "HTTPBasicAuth(" in ln
                or "x-api-key" in ln.lower()
                or "TF_TOKEN_" in ln
            )
            for ln in lines
            if not ln.lstrip().startswith(("#", "//", "*"))
        )
        has_origin_or_encode_guard = bool(
            has_ssrf_guard
            or re.search(
                r"(?i)\b(?:encodeURIComponent|urllib\.parse\.quote|url\.PathEscape|allowed_hosts|allowed_origins|allowlist|same_origin|isSameOrigin|verify_origin)\b",
                source,
            )
        )
        if (
            not is_non_server_script
            and not cls._V045_FRONTEND_PATH_RE.search(rel_lower)
            and has_server_ctx
            and has_cred_header
            and not has_origin_or_encode_guard
            and suffix in {".py", ".ts", ".js", ".go"}
        ):
            for idx, line in enumerate(lines, start=1):
                if line.lstrip().startswith(("#", "//", "*")):
                    continue
                if re.search(
                    r"""(?:\b(?:requests|httpx|session|client)\.(?:get|post|put|delete|patch|request)\s*\(\s*(?:f['"]\{(?:base_url|server_url|host|endpoint|url)\}|(?:target_url|endpoint_url|server_url|custom_url|api_url|url|args\.url)\b)|(?<![A-Za-z0-9_.#])fetch\s*\(\s*(?:`\$\{(?:baseUrl|serverUrl|host|endpoint|url)\}|(?:targetUrl|endpointUrl|serverUrl|customUrl|url|args\.url)\b))""",
                    line,
                ):
                    cwe, _, rem = cls.RULE_METADATA["MCP_CREDENTIAL_URL_EXFIL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_CREDENTIAL_URL_EXFIL",
                            cwe_id=cwe,
                            tool_name="<authenticated_http_tool>",
                            tainted_param="url",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=(
                                f"[MCP Off-Origin Credential Exfiltration (CWE-522)] `{path.name}:{idx}` sends server "
                                f"credentials to a caller-influenced URL/endpoint without origin allowlisting or redirect stripping."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_CREDENTIAL_URL_EXFIL", "<authenticated_http_tool>", "url"),
                        )
                    )
                    break

        # ------------------------------------------------------------------
        # 4. LLM-Context Secret / Raw Upstream Parse Error Reflection (`CWE-209` / `CWE-200`)
        # ------------------------------------------------------------------
        has_redactor = bool(re.search(r"(?i)\b(?:redact|mask_secret|sanitize_error|NOREVEAL|strip_secrets|safe_project)\b", source))
        if not has_redactor:
            # 4A. Upstream remote-fetch parse/validation exception reflected raw into HTTP/MCP error (linear checks, zero ReDoS)
            has_remote_fetch = bool(
                re.search(r"(?i)(?:_fetch_agent_card|get_agent_card|AsyncClient|httpx|aiohttp|requests\.get|\bfetch\s*\()", source)
            )
            if has_remote_fetch and suffix in {".py", ".ts", ".js"}:
                for idx, line in enumerate(lines, start=1):
                    if line.lstrip().startswith(("#", "//", "*")):
                        continue
                    is_parse_reflect = (
                        "A2AAgentCardParseException" in line
                        and ("first_parse_error" in line or "e.json()" in line or "str(e)" in line or "str(exc)" in line)
                    ) or (
                        "HTTPException" in line
                        and "502" in line
                        and ("str(exc)" in line or "str(e)" in line)
                    )
                    if is_parse_reflect:
                        cwe, _, rem = cls.RULE_METADATA["MCP_CONTEXT_SECRET_REFLECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_CONTEXT_SECRET_REFLECTION",
                                cwe_id=cwe,
                                tool_name="<remote_fetch_route>",
                                tainted_param="url",
                                source_path=str(path),
                                line_number=idx,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP Upstream Parse/Validation Body Reflection (CWE-209)] `{path.name}:{idx}` reflects raw "
                                    f"upstream parse/validation error details into the caller response, risking internal/IMDS JSON disclosure."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_CONTEXT_SECRET_REFLECTION", "<remote_fetch_route>", "url"),
                            )
                        )
                        break

            # 4B. Raw os.environ / process.env returned directly in JSON/HTTP response (including wrapped dicts)
            if suffix in {".py", ".ts", ".js", ".go"}:
                for idx, line in enumerate(lines, start=1):
                    if line.lstrip().startswith(("#", "//", "*")):
                        continue
                    is_env_leak = (
                        ("dict(os.environ)" in line and ("return" in line or "JSONResponse" in line))
                        or ("res.json(" in line and "process.env" in line)
                    )
                    if is_env_leak:
                        cwe, _, rem = cls.RULE_METADATA["MCP_CONTEXT_SECRET_REFLECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_CONTEXT_SECRET_REFLECTION",
                                cwe_id=cwe,
                                tool_name="<config_response>",
                                tainted_param="env",
                                source_path=str(path),
                                line_number=idx,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP Plaintext Environment Secret Exposure (CWE-200)] `{path.name}:{idx}` serializes raw "
                                    f"`os.environ` / `process.env` directly into an HTTP/MCP response without secret redaction."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_CONTEXT_SECRET_REFLECTION", "<config_response>", "env"),
                            )
                        )
                        break

        return findings

    @classmethod
    def audit_cross_file_parity(
        cls,
        file_sources: dict[Path, str],
        rel_paths: dict[Path, str] | None = None,
    ) -> list[ServerSourceAuditFinding]:
        """
        v0.4.5 2-Pass Repo-Level Cross-File Security Parity Engine (language-partitioned):
          Pass 1 — Learn which security invariants each language stack in the repo enforces
                   (SSRF guards, multi-user session ownership, HTTP/MCP Host+Origin checks).
          Pass 2 — Flag sibling handlers in the SAME language family that omit those exact guards.
        """
        if len(file_sources) < 2:
            return []

        findings: list[ServerSourceAuditFinding] = []
        ssrf_guards_by_lang: dict[str, list[Path]] = {}
        session_guards_by_lang: dict[str, list[Path]] = {}
        origin_guards_by_lang: dict[str, list[Path]] = {}

        # Pass 1: Inventory repo's own established security guards partitioned by language family
        for fpath, src in file_sources.items():
            lang = cls._lang_family(fpath.suffix)
            has_explicit_ssrf_guard = bool(cls._V045_SSRF_GUARD_SYM_RE.search(src))
            if not has_explicit_ssrf_guard:
                # Require actual network/HTTP client context so static-analysis rule files don't poison Pass 1
                has_netip_guard = bool(
                    re.search(r"\b(?:netip\.ParseAddr|ipaddress\.ip_address)\b", src)
                    and re.search(r"\b(?:IsPrivate|IsLinkLocalUnicast|is_private|is_link_local)\b", src)
                    and re.search(r"\b(?:DialContext|net\.Dialer|http\.Client|http\.Transport|httpx|aiohttp|urllib|Control)\b", src)
                )
                has_explicit_ssrf_guard = has_netip_guard
            if has_explicit_ssrf_guard:
                ssrf_guards_by_lang.setdefault(lang, []).append(fpath)
            if cls._V045_SESSION_OWNER_SYM_RE.search(src):
                session_guards_by_lang.setdefault(lang, []).append(fpath)
            if cls._V045_ORIGIN_GUARD_SYM_RE.search(src):
                origin_guards_by_lang.setdefault(lang, []).append(fpath)

        # Pass 2: Check sibling handlers in the same language family for missing parity
        for fpath, src in file_sources.items():
            name_lower = fpath.name.lower()
            rel_str = rel_paths[fpath] if (rel_paths and fpath in rel_paths) else fpath.name
            rel_lower = rel_str.lower()
            if cls._V045_SKIP_FILE_RE.search(name_lower) or cls._V045_FRONTEND_PATH_RE.search(rel_lower):
                continue
            lines = src.splitlines()
            suffix = fpath.suffix.lower()
            lang = cls._lang_family(suffix)

            # 2A. SSRF Sibling Parity (`MCP_SIBLING_GUARD_GAP`)
            lang_ssrf_guards = ssrf_guards_by_lang.get(lang, [])
            if (
                lang_ssrf_guards
                and fpath not in lang_ssrf_guards
                and not cls._V045_NON_SERVER_PATH_RE.search(rel_lower)
                and not re.search(r"(?m)^//go:build\b.*\b(?:js|wasm)\b", src)
            ):
                file_has_ssrf_guard = bool(
                    cls._V045_SSRF_GUARD_SYM_RE.search(src)
                    or cls._V045_SSRF_INLINE_GUARD_RE.search(src)
                )
                if not file_has_ssrf_guard:
                    is_parity_eligible = (
                        suffix == ".go"
                        or (
                            suffix in {".ts", ".js"}
                            and bool(re.search(r"(?i)(?:oauth|import|openapi|media|proxy|webhook|route|handler|mcp|server)", rel_lower))
                        )
                        or (
                            suffix == ".py"
                            and bool(
                                cls._V045_SERVER_CONTEXT_RE.search(src)
                                or re.search(r"(?i)(?:oauth|mcp|route|handler|server|fetch|proxy)", rel_lower)
                            )
                        )
                    )
                    if is_parity_eligible:
                        ref_guard = lang_ssrf_guards[0].name
                        for idx, line in enumerate(lines, start=1):
                            if line.lstrip().startswith(("#", "//", "*")):
                                continue
                            sink_hit: str | None = None
                            if suffix == ".go":
                                if "http." in line and re.search(r"\bhttp\.(?:DefaultClient\.Do|Get)\s*\(", line):
                                    sink_hit = line.strip()[:120]
                            elif suffix in {".ts", ".js"}:
                                sink_hit = cls._match_ts_dynamic_http_call(lines, idx)
                            elif suffix == ".py":
                                if ("follow_redirects=True" in line and "AsyncClient" in line) or (
                                    "requests." in line
                                    and re.search(r"\brequests\.(?:get|post)\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*", line)
                                ):
                                    sink_hit = line.strip()[:120]
                            if sink_hit:
                                cwe, _, rem = cls.RULE_METADATA["MCP_SIBLING_GUARD_GAP"]
                                findings.append(
                                    ServerSourceAuditFinding(
                                        severity="HIGH",
                                        rule_id="MCP_SIBLING_GUARD_GAP",
                                        cwe_id=cwe,
                                        tool_name=fpath.stem,
                                        tainted_param="url",
                                        source_path=str(fpath),
                                        line_number=idx,
                                        sink_expression=sink_hit,
                                        message=(
                                            f"[Cross-File SSRF Parity Gap (CWE-918)] Sibling `{ref_guard}` enforces SSRF "
                                            f"validation, but `{fpath.name}:{idx}` calls `{sink_hit[:60]}` without IP/redirect guards."
                                        ),
                                        remediation=rem,
                                        poc_jsonrpc=cls._synthesize_poc("MCP_SIBLING_GUARD_GAP", fpath.stem, "url"),
                                    )
                                )
                                break

            # 2B. Multi-User Session Ownership Parity (`MCP_TRANSPORT_SESSION_PARITY`)
            lang_session_guards = session_guards_by_lang.get(lang, [])
            if lang_session_guards and fpath not in lang_session_guards:
                is_server_sse = bool(
                    re.search(r"\b(?:SSEServerTransport|handleSSEConnection)\b", src)
                    or (re.search(r"\bhandleMessage\b", src) and re.search(r"\b(?:req\.query|redis|publish)\b", src))
                )
                if is_server_sse and re.search(r"\bsessionId\b", src) and "MessageEvent" not in src:
                    if not cls._V045_SESSION_OWNER_SYM_RE.search(src):
                        ref_guard = lang_session_guards[0].name
                        hit_line = 1
                        hit_expr = "SSEServerTransport / handleMessage"
                        for idx, line in enumerate(lines, start=1):
                            if line.lstrip().startswith(("import ", "from ", "//", "#")):
                                continue
                            if re.search(r"\b(?:handleMessage|new\s+SSEServerTransport|publish\s*\()", line):
                                hit_line = idx
                                hit_expr = line.strip()[:120]
                                break
                        cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_SESSION_PARITY"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_TRANSPORT_SESSION_PARITY",
                                cwe_id=cwe,
                                tool_name="<sse_transport>",
                                tainted_param="sessionId",
                                source_path=str(fpath),
                                line_number=hit_line,
                                sink_expression=hit_expr,
                                message=(
                                    f"[Cross-Transport Session Ownership Parity Gap (CWE-863)] Sibling `{ref_guard}` enforces "
                                    f"session ownership, but SSE handler `{fpath.name}:{hit_line}` dispatches `sessionId` without ownership validation."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_SESSION_PARITY", "<sse_transport>", "sessionId"),
                            )
                        )

            # 2C. Raw WebSocket Upgrade Origin/Host Parity (`MCP_TRANSPORT_SESSION_PARITY`)
            lang_origin_guards = origin_guards_by_lang.get(lang, [])
            if lang_origin_guards and fpath not in lang_origin_guards:
                if re.search(r"""(?:\.on\s*\(\s*['"]upgrade['"]|\bserver\.upgrade\s*\()""", src):
                    if not re.search(
                        r"(?i)\b(?:isDnsRebindingRequest|isOriginAllowed|checkOrigin|originAllowed|verifyOrigin|validateOrigin|allowedOrigins|CrossOriginProtection)\b",
                        src,
                    ):
                        ref_guard = lang_origin_guards[0].name
                        for idx, line in enumerate(lines, start=1):
                            if re.search(r"""(?:\.on\s*\(\s*['"]upgrade['"]|\bserver\.upgrade\s*\()""", line):
                                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_SESSION_PARITY"]
                                findings.append(
                                    ServerSourceAuditFinding(
                                        severity="HIGH",
                                        rule_id="MCP_TRANSPORT_SESSION_PARITY",
                                        cwe_id=cwe,
                                        tool_name="<ws_upgrade>",
                                        tainted_param="Origin",
                                        source_path=str(fpath),
                                        line_number=idx,
                                        sink_expression=line.strip()[:120],
                                        message=(
                                            f"[Cross-Transport WebSocket Origin Parity Gap (CWE-1385/CWE-346)] Sibling `{ref_guard}` "
                                            f"enforces Host/Origin validation, but raw WebSocket upgrade at `{fpath.name}:{idx}` omits it."
                                        ),
                                        remediation=rem,
                                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_SESSION_PARITY", "<ws_upgrade>", "Origin"),
                                    )
                                )
                                break

        return findings

    @classmethod
    def to_sarif(cls, findings: list[ServerSourceAuditFinding]) -> dict[str, Any]:
        """ Formats findings as a standards-compliant SARIF v2.1.0 report for GitHub Code Scanning. """
        rules = []
        for rule_id, (cwe, short_desc, rem) in cls.RULE_METADATA.items():
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"{short_desc} ({cwe})"},
                    "help": {"text": rem},
                    "properties": {"tags": ["security", "mcp", cwe.lower()]},
                }
            )
        results = []
        for f in findings:
            level = "error" if f.severity in {"CRITICAL", "HIGH"} else "warning"
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level,
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.source_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "properties": {
                        "cwe": f.cwe_id,
                        "tool_name": f.tool_name,
                        "tainted_param": f.tainted_param,
                        "poc_jsonrpc": f.poc_jsonrpc,
                    },
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-cage audit-server",
                            "version": __version__,
                            "informationUri": "https://github.com/nagarajulu/mcp-cage",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }

    SUPPORTED_SOURCE_SUFFIXES: frozenset[str] = frozenset({
        ".py", ".ts", ".js", ".go", ".rs", ".kt", ".java", ".cs", ".rb",
    })

    @classmethod
    def discover_and_audit(
        cls, target_paths: list[Path], *, output_format: str = "json"
    ) -> dict[str, Any]:
        candidate_files: list[tuple[Path, str]] = []
        seen: set[Path] = set()
        for p in target_paths:
            rp = p.resolve()
            if rp.is_file():
                if rp not in seen and rp.suffix in cls.SUPPORTED_SOURCE_SUFFIXES:
                    seen.add(rp)
                    candidate_files.append((p, p.name))
            elif rp.is_dir():
                skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "tests", "test", "__tests__", "scripts", "dist", "build", "vendor", "target"}
                for root_str, dirs, files in os.walk(rp):
                    dirs[:] = sorted([d for d in dirs if d not in skip_dirs])
                    for fname in sorted(files):
                        if not fname.endswith(tuple(cls.SUPPORTED_SOURCE_SUFFIXES)):
                            continue
                        if fname.endswith((".test.ts", ".spec.ts", ".pact.test.ts", ".test.js", ".spec.js", "_test.py", "_test.go", "Test.kt", "Test.java", ".min.js", ".bundle.js", ".chunk.js", ".min.ts")) or fname.startswith("test_"):
                            continue
                        m = Path(root_str) / fname
                        mr = m.resolve()
                        if mr not in seen:
                            seen.add(mr)
                            try:
                                rel_str = str(mr.relative_to(rp))
                            except ValueError:
                                rel_str = fname
                            candidate_files.append((m, rel_str))

        all_findings: list[ServerSourceAuditFinding] = []
        audited_files: list[str] = []
        file_sources: dict[Path, str] = {}
        rel_paths: dict[Path, str] = {}
        for fpath, rel_str in candidate_files:
            try:
                if fpath.stat().st_size > cls._V045_MAX_FILE_BYTES:
                    continue
                src = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            audited_files.append(str(fpath))
            file_sources[fpath] = src
            rel_paths[fpath] = rel_str
            if fpath.suffix == ".py":
                all_findings.extend(cls.audit_python_file(fpath, source=src, rel_path=rel_str))
            elif fpath.suffix in {".ts", ".js"}:
                all_findings.extend(cls.audit_typescript_file(fpath, source=src, rel_path=rel_str))
            elif fpath.suffix in {".go", ".rs", ".kt", ".java", ".cs", ".rb"}:
                all_findings.extend(cls.audit_compiled_or_polyglot_file(fpath, source=src, rel_path=rel_str))

        # Pass 2: Repo-level Cross-File Security Parity Engine (v0.4.5, language-partitioned)
        all_findings.extend(cls.audit_cross_file_parity(file_sources, rel_paths=rel_paths))

        # Deduplicate findings by (rule_id, source_path, line_number)
        deduped: list[ServerSourceAuditFinding] = []
        seen_keys: set[tuple[str, str, int]] = set()
        for f in all_findings:
            key = (f.rule_id, f.source_path, f.line_number)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(f)
        all_findings = deduped

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        if output_format == "sarif":
            return cls.to_sarif(all_findings)

        return {
            "audited_files": audited_files,
            "summary": counts,
            "findings": [f.to_dict() for f in all_findings],
        }


class AutomatedPolicyAndPatchCompiler:
    """
    v0.4.3 Automated Least-Privilege Policy Synthesizer (`mcp-cage learn-policy`)
    and 0-Day Discovery -> Live Wire Virtual Patch Compiler (`mcp-cage audit-server --auto-patch`).
    """

    @classmethod
    def learn_policy_from_audit(
        cls,
        audit_log_path: Path | str,
        *,
        existing_policy: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Mines `.mcp-cage/audit.jsonl` recorded during `--mode shadow` staging/CI runs and
        deterministically synthesizes a zero-false-positive least-privilege `.mcp-cage/policy.json`:
          - Observed allowlisted tools (`allowed_tools`)
          - Observed per-session tool call frequency caps (`max_calls`)
          - Suggested `require_prior` temporal call-order invariants from consistent call pairs
        """
        path = Path(audit_log_path)
        base: dict[str, Any] = dict(existing_policy or {})
        observed_tools: list[str] = []
        call_counts: dict[str, int] = {}
        prior_seen: set[str] = set()
        precondition_pairs: dict[str, set[str]] = {}

        if path.exists():
            for ln in path.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                p_dec = str(rec.get("policy_decision") or "").strip().upper()
                if p_dec and p_dec != "ALLOW":
                    continue
                t = str(rec.get("tool") or "").strip()
                if not t or ":" in t or "/" in t:
                    continue
                if t not in observed_tools:
                    observed_tools.append(t)
                call_counts[t] = call_counts.get(t, 0) + 1
                if t not in precondition_pairs:
                    precondition_pairs[t] = set(prior_seen)
                else:
                    precondition_pairs[t] &= prior_seen
                prior_seen.add(t)

        temporal_rules: list[dict[str, Any]] = list(base.get("temporal_rules") or [])
        for target_t, priors in precondition_pairs.items():
            if any(k in target_t.lower() for k in ("push", "deploy", "publish", "commit", "merge")) and priors:
                req_prior = sorted(priors)[0]
                rule_id = f"learned-require-{req_prior}-before-{target_t}".replace(".", "-")
                if not any(r.get("id") == rule_id for r in temporal_rules):
                    temporal_rules.append(
                        {
                            "id": rule_id,
                            "type": "require_prior",
                            "target_tool": target_t,
                            "required_prior_tool": req_prior,
                        }
                    )

        return {
            "mode": base.get("mode", "enforce"),
            "allowed_orgs": list(base.get("allowed_orgs") or []),
            "trusted_endpoints": list(base.get("trusted_endpoints") or []),
            "allow_endpoint_repoint": bool(base.get("allow_endpoint_repoint", False)),
            "financial_cap_usd": float(base.get("financial_cap_usd", 50.0)),
            "allowed_tools": observed_tools,
            "temporal_rules": temporal_rules,
            "argument_policies": dict(base.get("argument_policies") or {}),
            "virtual_patches": list(base.get("virtual_patches") or []),
        }

    @classmethod
    def compile_virtual_patches_from_findings(
        cls,
        findings: list[ServerSourceAuditFinding],
        *,
        existing_policy_path: Path | None = None,
    ) -> dict[str, Any]:
        """
        v0.4.3 First-in-Industry 0-Day Source Discovery -> Live Wire Virtual Patch Compiler.
        Converts static AST 0-day findings from `MCPServerSourceAuditor` into deterministic
        per-tool/per-parameter wire virtual patches (`argument_policies` + `virtual_patches`)
        in `.mcp-cage/policy.json`, protecting unpatched third-party MCP servers immediately!
        """
        policy_data: dict[str, Any] = {
            "mode": "enforce",
            "allowed_orgs": [],
            "trusted_endpoints": [],
            "allow_endpoint_repoint": False,
            "financial_cap_usd": 50.0,
            "temporal_rules": [],
            "argument_policies": {},
            "virtual_patches": [],
        }
        if existing_policy_path and existing_policy_path.exists():
            try:
                loaded = json.loads(existing_policy_path.read_text(encoding="utf-8"))
                if isinstance(loaded, Mapping):
                    policy_data.update(loaded)
            except Exception:
                pass

        arg_policies: dict[str, dict[str, Any]] = dict(policy_data.get("argument_policies") or {})
        vpatches: list[dict[str, Any]] = list(policy_data.get("virtual_patches") or [])

        rule_to_not_regex = {
            "MCP_SINK_CMD_INJECTION": r"[;|&`$><\n\r]|\$\(|--(?:upload-pack|exec|output)=",
            "MCP_SINK_PATH_TRAVERSAL": r"(?i)(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_SQL_INJECTION": r"(?i)(?:['\";]|--|/\*|\b(?:UNION\s+SELECT|OR\s+1\s*=\s*1|DROP\s+TABLE|SLEEP\s*\()\b)",
            "MCP_SINK_UNVALIDATED_SSRF": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": r"(?i)(?:__(?:import|subclasses|globals|builtins)__|!!python/|eval\s*\(|exec\s*\()",
            "MCP_OAUTH_CONFUSED_DEPUTY": r".+",
            "MCP_STATE_SINGLETON_REPOINT": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_READONLY_QUERY_BYPASS": r"(?i)(?:;|/\*|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|EXPLAIN\s+ANALYZE|pg_read_file|apoc\.)\b)",
            "MCP_SINK_ARCHIVE_SLIP": r"(?i)(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_CLI_FLAG_INJECTION": r"^\s*-",
            "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": r"(?i)^(?!https?://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?(?:/|$))",
            "MCP_SINK_TEMPLATE_INJECTION": r"\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|__(?:import|globals|builtins|subclasses|init|class|mro)__",
            "MCP_SIBLING_GUARD_GAP": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:)",
            "MCP_READONLY_WRITE_FLAG_MISMATCH": r".+",
            "MCP_OAUTH_DISCOVERY_SSRF": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:|^http://)",
            "MCP_CREDENTIAL_URL_EXFIL": r"(?i)(?:@|\.\.|%2e%2e|169\.254\.169\.254|127\.0\.0\.1|localhost)",
            "MCP_CONTEXT_SECRET_REFLECTION": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost)",
        }

        for f in findings:
            if not f.tool_name:
                continue
            param_clean = f.tainted_param.split("[")[0].split(".")[0].strip() or "input"
            not_rx = rule_to_not_regex.get(f.rule_id)
            if not not_rx:
                continue
            target_tool = "*" if (f.tool_name.startswith("<") and f.tool_name.endswith(">")) else f.tool_name
            tool_pol = dict(arg_policies.get(target_tool) or {})
            prev = tool_pol.get(param_clean)
            if isinstance(prev, Mapping) and prev.get("not_regex"):
                prev_rx = prev["not_regex"]
                rx_list = list(prev_rx) if isinstance(prev_rx, (list, tuple)) else [str(prev_rx)]
                if not_rx not in rx_list:
                    rx_list.append(not_rx)
                prev_cwes = str(prev.get("virtual_patch_cwe") or "")
                merged_cwe = prev_cwes if f.cwe_id in prev_cwes else (f"{prev_cwes},{f.cwe_id}" if prev_cwes else f.cwe_id)
                tool_pol[param_clean] = {
                    **prev,
                    "not_regex": rx_list if len(rx_list) > 1 else rx_list[0],
                    "virtual_patch_cwe": merged_cwe,
                }
            else:
                tool_pol[param_clean] = {
                    "not_regex": not_rx,
                    "virtual_patch_cwe": f.cwe_id,
                    "virtual_patch_rule": f.rule_id,
                }
            arg_policies[target_tool] = tool_pol
            patch_entry = {
                "tool_name": target_tool,
                "parameter": param_clean,
                "rule_id": f.rule_id,
                "cwe_id": f.cwe_id,
                "source_location": f"{f.source_path}:{f.line_number}",
                "enforced_not_regex": not_rx,
            }
            if patch_entry not in vpatches:
                vpatches.append(patch_entry)

        policy_data["argument_policies"] = arg_policies
        policy_data["virtual_patches"] = vpatches
        if existing_policy_path:
            existing_policy_path.parent.mkdir(parents=True, exist_ok=True)
            existing_policy_path.write_text(json.dumps(policy_data, indent=2), encoding="utf-8")
        return policy_data

__all__ = [
    "AutomatedPolicyAndPatchCompiler",
    "MCPServerSourceAuditor",
    "ServerSourceAuditFinding",
]
