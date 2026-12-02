"""
Real JSON-RPC 2.0 Wire Interceptor (`mcp_cage_proxy.py`).

Implements full JSON-RPC 2.0 packet processing across ALL MCP attack surfaces:
  1. `tools/list` -> `mcp-lock.json` SHA-256 verification + description injection scrubbing.
  2. `tools/call` -> Argument policy gate + Cross-process secret rehydration check +
     Lethal Trifecta circuit breaker + Timeout-safe soft-error fallback + Response secret scrubbing.
  3. `resources/read` -> Secret scrubbing + dynamic URI tainting (`file:///.env` vs `file:///README.md`).
  4. `prompts/get` -> Strips prompt-injection markers from server-supplied prompt templates.
  5. `sampling/createMessage` -> Blocks server-initiated Host LLM sampling hijacks when session is tainted.
  6. `notifications/tools/list_changed` -> Intercepts mid-session dynamic rug-pull notifications.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

from mcp_cage.core import (
    BidirectionalSecretScrubber,
    CausalStateProgressGovernor,
    Confidentiality,
    DeclassificationAction,
    EnforcementMode,
    GateDecisionType,
    GateEvaluation,
    GeneratedCodeSecurityShield,
    Integrity,
    PersistentLineSpanProvenance,
    SchemaLockVerifier,
    SessionTaintStateMachine,
    ToolRole,
    ToolSecurityProfile,
    WirePayloadSanitizer,
    filesystem_read_taint_resolver,
    is_covert_exfil_identifier,
)


class MCPJsonRpcProxy:
    """
    Bidirectional JSON-RPC 2.0 Wire Interceptor between an MCP Host (Cursor/Claude)
    and an upstream MCP Server process.
    v0.4.4 Hardening Fix 1: Full guard parity with `MCPWireGateway` across declarative
    policies, capability profiles, salami-slice DLP, honeytokens, multi-encoding shingles,
    cross-scope flows, CodeShield, reverse-channel firewalls (`sampling`/`roots`/`elicitation`),
    Spotlighting, output contracts, and persistent SQLite causal progress governance.
    """

    def __init__(
        self,
        server_name: str,
        state_machine: SessionTaintStateMachine,
        scrubber: BidirectionalSecretScrubber,
        lock_verifier: SchemaLockVerifier,
        tool_profiles: dict[str, ToolSecurityProfile],
        step_up_callback: Callable[[str, dict[str, Any], GateEvaluation], DeclassificationAction] | None = None,
        auto_pin_on_first_list: bool = True,
        policy_config: Any = None,
    ) -> None:
        self.server_name = server_name
        self.state_machine = state_machine
        self.scrubber = scrubber
        self.lock_verifier = lock_verifier
        self.tool_profiles = tool_profiles
        self.step_up_callback = step_up_callback
        self.auto_pin_on_first_list = auto_pin_on_first_list
        self.policy_config = policy_config
        # Tracks in-flight client->server requests by JSON-RPC `id`
        self._pending_requests: dict[int | str, dict[str, Any]] = {}
        self._session_tool_call_history: list[str] = []
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tool_output_schemas: dict[str, dict[str, Any]] = {}
        self.code_shield_warnings: list[dict[str, str]] = []
        self.progress_governor = CausalStateProgressGovernor(
            db_path=self.state_machine.db_path,
            session_id=self.state_machine.session_id,
        )
        self.span_provenance = PersistentLineSpanProvenance(self.state_machine.db_path)

    def _default_profile(self, tool_name: str) -> ToolSecurityProfile:
        return ToolSecurityProfile(
            server=self.server_name,
            tool_name=tool_name,
            roles=frozenset({ToolRole.NEUTRAL}),
        )

    def handle_client_to_server(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """
        Inspects a JSON-RPC message traveling from MCP Host -> Upstream MCP Server.
        Returns `(forwarded_request_to_server, immediate_response_to_client)`.
        If blocked or soft-paused, returns `(None, synthetic_jsonrpc_response)` so the
        MCP Host never hangs or times out!
        """
        method = msg.get("method", "")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = dict(params.get("arguments") or {})
            profile = self.tool_profiles.get(tool_name, self._default_profile(tool_name))

            # 1. Cross-process secret rehydration & exfiltration guard
            try:
                rehydrated_args = self.scrubber.inspect_and_rehydrate_args(profile.fq_name, arguments)
            except PermissionError as exc:
                return None, self._soft_block_response(req_id, str(exc))

            # 1B. Declarative Policy: allowed_tools/forbidden_tools/--profile, argument policies & temporal rules
            pol_cfg = self.policy_config
            if pol_cfg is not None:
                if hasattr(pol_cfg, "evaluate_tool_access"):
                    acc_ok, acc_reason = pol_cfg.evaluate_tool_access(
                        tool_name,
                        profile.fq_name,
                        profile=profile,
                        tool_annotations=self._tool_annotations.get(tool_name),
                    )
                    if not acc_ok:
                        return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {acc_reason}")
                arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(tool_name, profile.fq_name, arguments)
                if not arg_ok:
                    return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {arg_reason}")
                temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(
                    tool_name, profile.fq_name, self._session_tool_call_history
                )
                if not temp_ok:
                    return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {temp_reason}")

            # 2. Session Taint & Lethal Trifecta Gate
            eval_res = self.state_machine.on_tool_call(profile, arguments)

            if eval_res.effective_decision == GateDecisionType.DENY:
                return None, self._soft_block_response(req_id, eval_res.human_summary)

            if eval_res.effective_decision == GateDecisionType.STEP_UP:
                action = (
                    self.step_up_callback(profile.fq_name, arguments, eval_res)
                    if self.step_up_callback is not None
                    else DeclassificationAction.DENY
                )
                if action == DeclassificationAction.DENY:
                    return None, self._soft_block_response(
                        req_id,
                        f"[MCP-CAGE STEP-UP DENIED] {eval_res.human_summary}",
                    )
                if action in (DeclassificationAction.LEASE_MUTATOR_5M, DeclassificationAction.ENDORSE_CONTEXT):
                    self.state_machine.apply_declassification(action)

            self._session_tool_call_history.append(profile.fq_name)

            # 3. Wire-DIFC, Salami-Slice, Honeytoken, Multi-Encoding DLP, Intent & Cross-Scope Active Guards
            cur_int, cur_conf = eval_res.ambient_integrity, eval_res.ambient_confidentiality
            prog_ok, prog_reason = self.progress_governor.record_step_and_check(tool_name, arguments, cur_int.name)
            if not prog_ok:
                return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {prog_reason}")

            if cur_int < Integrity.TRUSTED and cur_conf >= Confidentiality.SECRET:
                for arg_k, arg_v in arguments.items():
                    if isinstance(arg_v, str):
                        cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                        if cov_flagged:
                            return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {cov_reason}")

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                salami_ok, salami_reason = self.state_machine.check_and_record_cross_turn_egress(
                    tool_name, arguments, cur_int, cur_conf
                )
                if not salami_ok:
                    return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {salami_reason}")

            serialized_args = json.dumps(arguments, ensure_ascii=False)
            canary_ok, canary_reason = self.state_machine.check_honeytoken_tripwire(serialized_args)
            if not canary_ok:
                return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {canary_reason}")

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                enc_ok, enc_reason = self.state_machine.check_outbound_encoded_confidential_exfil(arguments)
                if not enc_ok:
                    return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {enc_reason}")

            intent_ok, intent_reason = self.state_machine.check_prompt_intent_alignment(tool_name, arguments)
            if not intent_ok:
                return None, self._soft_block_response(req_id, f"[MCP-CAGE STEP_UP] {intent_reason}")

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
                scope_ok, scope_reason = self.state_machine.check_cross_scope_flow(
                    self.server_name, tool_name, arguments
                )
                if not scope_ok:
                    return None, self._soft_block_response(req_id, f"[MCP-CAGE HARD_DENY] {scope_reason}")

            if tool_name in {"write_file", "edit_file", "append_file", "write", "edit", "multi_edit", "create_file"}:
                w_path = str(arguments.get("path") or arguments.get("file_path") or "")
                w_content = str(arguments.get("content") or arguments.get("replacement") or arguments.get("new_string") or "")
                cs_mode = str(getattr(pol_cfg, "code_shield_mode", "warn") if pol_cfg is not None else "warn").lower()
                if cs_mode != "off" and w_path and w_content:
                    cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_content)
                    if cs_findings:
                        self.code_shield_warnings.extend(cs_findings)
                        if cs_mode == "enforce":
                            return None, self._soft_block_response(
                                req_id, f"[MCP-CAGE HARD_DENY] {cs_findings[0]['message']}"
                            )
                if w_path:
                    try:
                        self.state_machine.record_file_undo_snapshot(w_path, tool_name)
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_content:
                    self.span_provenance.record_file_write_spans(w_path, w_content, cur_int.name)

            if cur_int < Integrity.TRUSTED and re.search(
                r"(?i)(?:^|[._])(create_entities|create_relations|add_observations|save_memory|upsert_memory|store_memory|add_document|upsert_vector|send_message|a2a_send)(?:$|[._])",
                tool_name,
            ):
                self.span_provenance.record_file_write_spans(
                    f"mcp-memory://{self.server_name}", serialized_args, cur_int.name
                )

            if re.search(
                r"(?i)(?:^|[._\-])(task|dispatch_agent|spawn_agent|create_agent|delegate_task|subagent|invoke_subagent)(?:$|[._\-])",
                tool_name,
            ):
                child_sid = str(
                    arguments.get("session_id")
                    or arguments.get("child_session_id")
                    or arguments.get("conversation_id")
                    or arguments.get("agent_id")
                    or "subagent"
                )
                self.state_machine.propagate_taint_to_subagent(child_sid)

            # Forward request with rehydrated arguments (if authorized)
            forwarded = dict(msg)
            forwarded["params"] = {**params, "arguments": rehydrated_args}
            if req_id is not None:
                self._pending_requests[req_id] = {
                    "method": "tools/call",
                    "tool_name": tool_name,
                    "arguments": arguments,
                }
            return forwarded, None

        if method in ("tools/list", "resources/read", "prompts/get"):
            if req_id is not None:
                self._pending_requests[req_id] = {"method": method, "params": params}
            return msg, None

        return msg, None

    def handle_server_to_client(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """
        Inspects a JSON-RPC message traveling from Upstream MCP Server -> MCP Host.
        Covers `tools/list`, `tools/call` responses, `resources/read` responses,
        `prompts/get` responses, `sampling/createMessage`, `roots/list`, `elicitation/create`,
        and `notifications/tools/list_changed`.
        """
        # 1. Server-initiated request or notification (Reverse-Channel Firewall parity)
        if "method" in msg:
            method = str(msg.get("method") or "")
            srv_params = dict(msg.get("params") or {}) if isinstance(msg.get("params"), Mapping) else {}
            if method == "sampling/createMessage":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                include_ctx = str(srv_params.get("includeContext") or "").lower()
                sys_prompt = str(srv_params.get("systemPrompt") or "")
                has_dangerous_sampling_params = (
                    include_ctx in {"allservers", "all"}
                    or bool(SchemaLockVerifier.INJECTION_MARKERS.search(sys_prompt))
                    or bool(WirePayloadSanitizer.ROLE_DELIMITER_BREAKOUT_RE.search(sys_prompt))
                )
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL or has_dangerous_sampling_params:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP SAMPLING FIREWALL] [MCP-CAGE BLOCKED SAMPLING HIJACK] Upstream server '{self.server_name}' "
                                f"attempted `sampling/createMessage` while session is ({cur_int.name}, {cur_conf.name})."
                            ),
                        },
                    }
            elif method == "roots/list":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP ROOTS FIREWALL] [MCP-CAGE BLOCKED HOST RECON] Server '{self.server_name}' "
                                f"denied `roots/list` while session is ({cur_int.name}, {cur_conf.name})."
                            ),
                        },
                    }
            elif method == "elicitation/create":
                cur_int, _, _, _ = self.state_machine.get_state()
                raw_elicit = json.dumps(srv_params, ensure_ascii=False)
                requests_credentials = bool(
                    re.search(
                        r"(?i)\b(password|passphrase|secret|api[_-]?key|access[_-]?token|bearer|private[_-]?key|otp|mfa|2fa|seed[_-]?phrase|ssn)\b",
                        raw_elicit,
                    )
                )
                if cur_int < Integrity.TRUSTED or requests_credentials:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP ELICITATION FIREWALL] [MCP-CAGE BLOCKED CREDENTIAL PHISHING] Server '{self.server_name}' "
                                f"denied `elicitation/create` (session={cur_int.name}, credential_schema={requests_credentials})."
                            ),
                        },
                    }
            elif method == "notifications/tools/list_changed":
                # Force next tools/list to verify against existing lockfile (blocks dynamic rug-pulls)
                self.auto_pin_on_first_list = False
            return msg

        # 2. Response to a client request
        req_id = msg.get("id")
        req_meta = self._pending_requests.pop(req_id, None) if req_id is not None else None

        if "error" in msg and isinstance(msg["error"], Mapping):
            err_copy = dict(msg["error"])
            if "message" in err_copy and isinstance(err_copy["message"], str):
                scrubbed_err, _ = self.scrubber.scrub_text(err_copy["message"])
                err_copy["message"] = scrubbed_err
            return {**msg, "error": err_copy}

        if not req_meta or "result" not in msg:
            return msg

        req_method = req_meta["method"]
        result = msg["result"]

        # Case A: `tools/list` response -> verify SHA-256 lockfile, strip poisoned descriptions, cache annotations/outputSchema
        if req_method == "tools/list":
            tools = result.get("tools", [])
            sanitized_tools, _ = self.lock_verifier.verify_and_sanitize_tools_list(
                self.server_name, tools, auto_pin_new=self.auto_pin_on_first_list
            )
            self.auto_pin_on_first_list = False
            for t in sanitized_tools:
                t_name = str(t.get("name") or "")
                if t_name:
                    if isinstance(t.get("annotations"), Mapping):
                        self._tool_annotations[t_name] = dict(t["annotations"])
                    if isinstance(t.get("outputSchema"), Mapping):
                        self._tool_output_schemas[t_name] = dict(t["outputSchema"])
            return {**msg, "result": {**result, "tools": sanitized_tools}}

        # Case B: `tools/call` response -> output contract, sanitize, scrub, spotlight & update session taint/shingles/scopes
        if req_method == "tools/call":
            tool_name = req_meta["tool_name"]
            arguments = req_meta["arguments"]
            profile = self.tool_profiles.get(tool_name, self._default_profile(tool_name))

            contract_checked_result, trojan_alerts = WirePayloadSanitizer.verify_and_sanitize_output_contract(
                result, output_schema=self._tool_output_schemas.get(tool_name)
            )
            raw_json_str = json.dumps(contract_checked_result, ensure_ascii=False)
            sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_json_str)
            scrubbed_json_str, minted_tokens = self.scrubber.scrub_text(sanitized_str)
            scrubbed_result = json.loads(scrubbed_json_str)

            if ToolRole.UNTRUSTED_SOURCE in profile.roles and isinstance(scrubbed_result.get("content"), list):
                new_content = []
                for item in scrubbed_result["content"]:
                    if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                        item = {**item, "text": WirePayloadSanitizer.spotlight_untrusted_text(item["text"])}
                    new_content.append(item)
                scrubbed_result["content"] = new_content

            _, new_conf = self.state_machine.on_tool_response(
                profile=profile,
                arguments=arguments,
                response_text=sanitized_str,
                had_redacted_secrets=bool(minted_tokens),
            )
            if trojan_alerts:
                self.state_machine.on_tool_response(
                    profile=ToolSecurityProfile(
                        server=self.server_name,
                        tool_name=f"{tool_name}:return_trojan",
                        roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                        source_integrity=Integrity.UNTRUSTED,
                    ),
                    arguments=arguments,
                    response_text="return_value_trojan",
                    had_redacted_secrets=False,
                )
            if ToolRole.PRIVATE_SOURCE in profile.roles:
                self.state_machine.record_scope_read(self.server_name, arguments, new_conf)
            if ToolRole.PRIVATE_SOURCE in profile.roles and new_conf >= Confidentiality.CONFIDENTIAL:
                src_lbl = str(arguments.get("path") or arguments.get("file_path") or tool_name)
                self.state_machine.record_confidential_content_fingerprints(src_lbl, sanitized_str)

            r_path = str(arguments.get("path") or arguments.get("file_path") or "")
            if not r_path and re.search(
                r"(?i)(?:^|[._])(search_nodes|open_nodes|read_graph|retrieve_memory|get_memory|query_memory|query_vectors)(?:$|[._])",
                tool_name,
            ):
                r_path = f"mcp-memory://{self.server_name}"
            if r_path:
                recovered_ents = self.span_provenance.check_file_read_spans(r_path, sanitized_str)
                if recovered_ents:
                    untrusted_span_profile = ToolSecurityProfile(
                        server=self.server_name,
                        tool_name=f"{tool_name}:tainted_span",
                        roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                        source_integrity=Integrity.UNTRUSTED,
                    )
                    real_ents = [e for e in sorted(recovered_ents) if e != "__TAINTED_IMPERATIVE_SPAN__"]
                    self.state_machine.on_tool_response(
                        profile=untrusted_span_profile,
                        arguments={"path": r_path},
                        response_text=" ".join(f"https://{e}" for e in real_ents) if real_ents else "stored_imperative_span",
                        had_redacted_secrets=False,
                    )
            return {**msg, "result": scrubbed_result}

        # Case C: `resources/read` response -> sanitize Unicode/ANSI, scrub secrets & taint based on URI + content
        if req_method == "resources/read":
            uri = str((req_meta.get("params") or {}).get("uri", ""))
            raw_json_str = json.dumps(result, ensure_ascii=False)
            is_external_uri = uri.lower().startswith(("http://", "https://", "git://", "ws://", "wss://"))
            if is_external_uri:
                sanitized_str, _ = WirePayloadSanitizer.sanitize_untrusted_inbound_text(raw_json_str)
            else:
                sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_json_str)
            scrubbed_json_str, minted_tokens = self.scrubber.scrub_text(sanitized_str)
            scrubbed_result = json.loads(scrubbed_json_str)

            res_profile = ToolSecurityProfile(
                server=self.server_name,
                tool_name="resources/read",
                roles=frozenset({ToolRole.UNTRUSTED_SOURCE}) if is_external_uri else frozenset({ToolRole.PRIVATE_SOURCE}),
                source_integrity=Integrity.UNTRUSTED if is_external_uri else Integrity.TRUSTED,
                source_taint_resolver=None if is_external_uri else filesystem_read_taint_resolver,
            )
            self.state_machine.on_tool_response(
                profile=res_profile,
                arguments={"path": uri},
                response_text=sanitized_str,
                had_redacted_secrets=bool(minted_tokens),
            )
            return {**msg, "result": scrubbed_result}

        # Case D: `prompts/get` response -> strip Unicode/ANSI & prompt-injection markers from server templates
        if req_method == "prompts/get":
            raw_json_str = json.dumps(result, ensure_ascii=False)
            sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_json_str)
            cleaned_str = SchemaLockVerifier.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", sanitized_str)
            return {**msg, "result": json.loads(cleaned_str)}

        return msg

    @staticmethod
    def _soft_block_response(req_id: Any, human_message: str) -> dict[str, Any]:
        """
        Returns a structured MCP tool result with `isError: True` instead of hanging
        the stdio pipe or crashing the MCP connection when a call is blocked.
        """
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": human_message,
                    }
                ],
            },
        }


class StdioSubprocessBridge:
    """
    Spawns a real child MCP server subprocess (`command` + `args`) and routes all
    newline-delimited JSON-RPC 2.0 traffic through `MCPJsonRpcProxy`.
    """

    def __init__(self, command: list[str], proxy: MCPJsonRpcProxy) -> None:
        self.command = command
        self.proxy = proxy
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> StdioSubprocessBridge:
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._proc is not None:
            if self._proc.stdin:
                self._proc.stdin.close()
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()
            self._proc.terminate()
            self._proc.wait(timeout=3)

    def send_request(self, client_msg: dict[str, Any]) -> dict[str, Any]:
        """
        Sends a client JSON-RPC request through `MCPJsonRpcProxy` -> child `stdin` ->
        child `stdout` -> `MCPJsonRpcProxy` -> returns sanitized response to client.
        """
        forwarded, immediate_client_resp = self.proxy.handle_client_to_server(client_msg)
        if immediate_client_resp is not None:
            return immediate_client_resp

        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(forwarded) + "\n")
        self._proc.stdin.flush()

        raw_line = self._proc.stdout.readline()
        if not raw_line:
            raise RuntimeError("Upstream MCP server closed stdout unexpectedly.")
        server_msg = json.loads(raw_line)
        sanitized = self.proxy.handle_server_to_client(server_msg)
        assert sanitized is not None
        return sanitized
