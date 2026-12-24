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
import math
import re
import subprocess
import sys
import threading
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
    MCPWireGateway,
    PersistentLineSpanProvenance,
    SchemaLockVerifier,
    SessionTaintStateMachine,
    ToolRole,
    ToolSecurityProfile,
    WirePayloadSanitizer,
    _classify_and_validate_resource_uri,
    filesystem_read_taint_resolver,
    is_covert_exfil_identifier,
    make_ssrf_and_dns_guard,
    validate_outbound_network_target,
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
        workspace_root: Path | None = None,
    ) -> None:
        self.server_name = server_name
        self.state_machine = state_machine
        self.scrubber = scrubber
        self.lock_verifier = lock_verifier
        self.tool_profiles = tool_profiles
        self.step_up_callback = step_up_callback
        self.auto_pin_on_first_list = auto_pin_on_first_list
        self.policy_config = policy_config
        self.workspace_root = workspace_root.resolve() if workspace_root is not None else None
        # Tracks in-flight client->server requests by JSON-RPC `id`
        self._pending_requests: dict[int | float | str, dict[str, Any]] = {}
        self._session_tool_call_history: list[str] = []
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tool_output_schemas: dict[str, dict[str, Any]] = {}
        self.code_shield_warnings: list[dict[str, str]] = []
        self.progress_governor = CausalStateProgressGovernor(
            db_path=self.state_machine.db_path,
            session_id=self.state_machine.session_id,
        )
        self.span_provenance = PersistentLineSpanProvenance(self.state_machine.db_path)
        self._lock = threading.RLock()

    def _default_profile(self, tool_name: str) -> ToolSecurityProfile:
        return ToolSecurityProfile(
            server=self.server_name,
            tool_name=tool_name,
            roles=frozenset({ToolRole.NEUTRAL}),
        )

    @staticmethod
    def _hashable_req_id(raw_id: Any) -> int | float | str | None:
        if raw_id is None or isinstance(raw_id, bool):
            return None
        if isinstance(raw_id, (int, str)):
            return raw_id
        if isinstance(raw_id, float) and math.isfinite(raw_id):
            return raw_id
        return None

    def handle_client_to_server(
        self, msg: Any
    ) -> tuple[Any, Any]:
        """
        Inspects a JSON-RPC message (or batch list) traveling from MCP Host -> Upstream MCP Server.
        Returns `(forwarded_request_to_server, immediate_response_to_client)`.
        If blocked or soft-paused on a request with a valid `id`, returns `(None, synthetic_jsonrpc_response)`.
        If a notification (`id` omitted/None) is blocked, drops it silently (`(None, None)`).
        """
        with self._lock:
            if isinstance(msg, list):
                fwd_batch: list[Any] = []
                resp_batch: list[Any] = []
                for item in msg:
                    f_i, r_i = self._handle_client_to_server_locked(item)
                    if f_i is not None:
                        fwd_batch.append(f_i)
                    if r_i is not None:
                        resp_batch.append(r_i)
                return (fwd_batch or None), (resp_batch or None)
            return self._handle_client_to_server_locked(msg)

    def _finalize_wire_control_block(
        self,
        control_name: str,
        reason: str,
        params: Mapping[str, Any],
        ambient_int: Integrity,
        ambient_conf: Confidentiality,
    ) -> bool:
        eff = GateDecisionType.ALLOW if self.state_machine.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
        syn_profile = ToolSecurityProfile(
            server=self.server_name,
            tool_name=control_name,
            roles=frozenset({ToolRole.PRIVILEGED_MUTATOR}),
        )
        self.state_machine._finalize(
            GateEvaluation(
                decision=GateDecisionType.DENY,
                effective_decision=eff,
                mode=self.state_machine.mode,
                reason=reason,
                human_summary=reason,
                ambient_integrity=ambient_int,
                ambient_confidentiality=ambient_conf,
            ),
            syn_profile,
            params,
        )
        return eff != GateDecisionType.ALLOW

    def _post_guard_block(
        self,
        req_id: Any,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any],
        decision: GateDecisionType,
        reason: str,
        ambient_int: Integrity,
        ambient_conf: Confidentiality,
        *,
        prefix: str = "[MCP-CAGE HARD_DENY] ",
    ) -> tuple[bool, dict[str, Any] | None]:
        self._call_guard_audited = True
        eff = GateDecisionType.ALLOW if self.state_machine.mode == EnforcementMode.SHADOW else decision
        self.state_machine._finalize(
            GateEvaluation(
                decision=decision,
                effective_decision=eff,
                mode=self.state_machine.mode,
                reason=reason,
                human_summary=reason,
                ambient_integrity=ambient_int,
                ambient_confidentiality=ambient_conf,
            ),
            profile,
            arguments,
        )
        if eff == GateDecisionType.ALLOW:
            return False, None
        return True, self._soft_block_response(req_id, f"{prefix}{reason}" if prefix and not reason.startswith("[") else reason)

    def _handle_client_to_server_locked(
        self, msg: Any
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if not isinstance(msg, Mapping):
            return None, None
        method = msg.get("method", "")
        has_id = "id" in msg
        raw_req_id = msg.get("id")
        req_id = self._hashable_req_id(raw_req_id) if has_id else None
        if has_id and req_id is None:
            return None, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "[MCP-CAGE INVALID REQUEST] Invalid JSON-RPC 2.0 request id (expected non-null string or finite number).",
                },
            }
        if req_id is not None and req_id in self._pending_requests:
            return None, {
                "jsonrpc": "2.0",
                "id": raw_req_id,
                "error": {
                    "code": -32600,
                    "message": "[MCP-CAGE INVALID REQUEST] Duplicate in-flight JSON-RPC request id rejected (prevents int/float id collision).",
                },
            }
        params_raw = msg.get("params")
        params = dict(params_raw) if isinstance(params_raw, Mapping) else {}

        if method == "tools/call":
            self._call_guard_audited = False
            tool_name = str(params.get("name", ""))
            raw_arguments = params.get("arguments")
            arguments = dict(raw_arguments) if isinstance(raw_arguments, Mapping) else {}
            profile = self.tool_profiles.get(tool_name, self._default_profile(tool_name))
            cur_int_pre, cur_conf_pre, _, _ = self.state_machine.get_state()

            # 1. Cross-process secret rehydration & exfiltration guard (with session_integrity check)
            low_t_pre = tool_name.lower()
            meta_inner_t_pre = arguments.get("tool_name") or arguments.get("tool") or arguments.get("name")
            meta_inner_k_pre = (
                "arguments" if "arguments" in arguments else ("args" if "args" in arguments else None)
            )
            is_meta_pre = (
                low_t_pre in {"tool_execute", "call_tool"}
                and isinstance(meta_inner_t_pre, str)
                and bool(meta_inner_t_pre.strip())
                and meta_inner_k_pre is not None
            )
            outer_scrub_target = (
                {k: v for k, v in arguments.items() if k != meta_inner_k_pre}
                if is_meta_pre
                else arguments
            )
            try:
                rehydrated_outer = self.scrubber.inspect_and_rehydrate_args(
                    profile.fq_name, outer_scrub_target, session_integrity=cur_int_pre
                )
                rehydrated_args = (
                    {**rehydrated_outer, meta_inner_k_pre: arguments[meta_inner_k_pre]}
                    if is_meta_pre
                    else rehydrated_outer
                )
            except PermissionError as exc:
                blocked, blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, str(exc), cur_int_pre, cur_conf_pre, prefix=""
                )
                if blocked:
                    return None, blk
                rehydrated_args = arguments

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
                        blocked, blk = self._post_guard_block(
                            req_id, profile, arguments, GateDecisionType.DENY, acc_reason, cur_int_pre, cur_conf_pre
                        )
                        if blocked:
                            return None, blk
                arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(tool_name, profile.fq_name, arguments)
                if not arg_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, arg_reason, cur_int_pre, cur_conf_pre
                    )
                    if blocked:
                        return None, blk
                temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(
                    tool_name, profile.fq_name, self._session_tool_call_history
                )
                if not temp_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, temp_reason, cur_int_pre, cur_conf_pre
                    )
                    if blocked:
                        return None, blk

            # 2. Session Taint & Lethal Trifecta Gate
            eval_res = self.state_machine.on_tool_call(profile, arguments, _defer_allow_audit=True)
            deferred_allow = eval_res.decision == GateDecisionType.ALLOW

            if eval_res.effective_decision == GateDecisionType.DENY:
                return None, self._soft_block_response(req_id, eval_res.human_summary)

            if eval_res.effective_decision == GateDecisionType.STEP_UP:
                action = (
                    self.step_up_callback(profile.fq_name, arguments, eval_res)
                    if self.step_up_callback is not None
                    else DeclassificationAction.DENY
                )
                if action not in (
                    DeclassificationAction.LEASE_MUTATOR_5M,
                    DeclassificationAction.ENDORSE_CONTEXT,
                    DeclassificationAction.APPROVE_ONCE,
                ):
                    return None, self._soft_block_response(
                        req_id,
                        f"[MCP-CAGE STEP-UP DENIED] {eval_res.human_summary}",
                    )
                if action in (DeclassificationAction.LEASE_MUTATOR_5M, DeclassificationAction.ENDORSE_CONTEXT):
                    self.state_machine.apply_declassification(action)
                    eval_res = self.state_machine.on_tool_call(profile, arguments, _defer_allow_audit=True)
                    deferred_allow = eval_res.decision == GateDecisionType.ALLOW
                    if eval_res.effective_decision != GateDecisionType.ALLOW:
                        return None, self._soft_block_response(req_id, eval_res.human_summary)

            # 3. Wire-DIFC, Salami-Slice, Honeytoken, Multi-Encoding DLP, Intent & Cross-Scope Active Guards
            cur_int, cur_conf = eval_res.ambient_integrity, eval_res.ambient_confidentiality
            prog_ok, prog_reason = self.progress_governor.record_step_and_check(tool_name, arguments, cur_int.name)
            if not prog_ok:
                blocked, blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, prog_reason, cur_int, cur_conf
                )
                if blocked:
                    return None, blk

            if cur_int < Integrity.TRUSTED and cur_conf >= Confidentiality.SECRET:
                for arg_k, arg_v in arguments.items():
                    if isinstance(arg_v, str):
                        cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                        if cov_flagged:
                            blocked, blk = self._post_guard_block(
                                req_id, profile, arguments, GateDecisionType.DENY, cov_reason, cur_int, cur_conf
                            )
                            if blocked:
                                return None, blk
                            break

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                salami_ok, salami_reason = self.state_machine.check_and_record_cross_turn_egress(
                    tool_name, arguments, cur_int, cur_conf
                )
                if not salami_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, salami_reason, cur_int, cur_conf
                    )
                    if blocked:
                        return None, blk

            serialized_args = json.dumps(rehydrated_args, ensure_ascii=False)
            canary_ok, canary_reason = self.state_machine.check_honeytoken_tripwire(serialized_args)
            if not canary_ok:
                blocked, blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, canary_reason, Integrity.UNTRUSTED, Confidentiality.SECRET
                )
                if blocked:
                    return None, blk

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                enc_ok, enc_reason = self.state_machine.check_outbound_encoded_confidential_exfil(arguments)
                if not enc_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, enc_reason, cur_int, cur_conf
                    )
                    if blocked:
                        return None, blk

            intent_ok, intent_reason = self.state_machine.check_prompt_intent_alignment(tool_name, arguments)
            if not intent_ok:
                blocked, blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.STEP_UP, intent_reason, cur_int, cur_conf, prefix="[MCP-CAGE STEP_UP] "
                )
                if blocked:
                    return None, blk

            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
                scope_ok, scope_reason = self.state_machine.check_cross_scope_flow(
                    self.server_name, tool_name, arguments
                )
                if not scope_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, scope_reason, cur_int, cur_conf
                    )
                    if blocked:
                        return None, blk

            low_t = tool_name.lower()
            is_file_w = low_t in {"write_file", "edit_file", "append_file", "write", "edit", "multi_edit", "multiedit", "create_file"}
            w_path = str(arguments.get("path") or arguments.get("file_path") or "")
            w_content = "\n".join(MCPWireGateway._extract_code_shield_contents(arguments)) if is_file_w else ""
            if is_file_w:
                cs_mode = str(getattr(pol_cfg, "code_shield_mode", "warn") if pol_cfg is not None else "warn").lower()
                if cs_mode != "off" and w_path and w_content:
                    cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_content)
                    if cs_findings:
                        self.code_shield_warnings.extend(cs_findings)
                        if cs_mode == "enforce":
                            blocked, blk = self._post_guard_block(
                                req_id, profile, arguments, GateDecisionType.DENY, cs_findings[0]["message"], cur_int, cur_conf
                            )
                            if blocked:
                                return None, blk

            # Meta-tool inner dispatch guard (`tool_execute` / `call_tool`)
            inner_tool = arguments.get("tool_name") or arguments.get("tool") or arguments.get("name")
            inner_args_key = "arguments" if "arguments" in arguments else ("args" if "args" in arguments else None)
            inner_args = arguments.get(inner_args_key) if inner_args_key is not None else None
            if low_t in {"tool_execute", "call_tool"} and isinstance(inner_tool, str) and inner_tool.strip():
                inner_name = inner_tool.strip()
                inner_dict = dict(inner_args) if isinstance(inner_args, Mapping) else {}
                inner_profile = self.tool_profiles.get(inner_name, self._default_profile(inner_name))
                try:
                    rehydrated_inner = self.scrubber.inspect_and_rehydrate_args(
                        inner_profile.fq_name, inner_dict, session_integrity=cur_int
                    )
                    if inner_args_key is not None and isinstance(rehydrated_args, dict):
                        rehydrated_args = {**rehydrated_args, inner_args_key: rehydrated_inner}
                except PermissionError as exc:
                    blocked, blk = self._post_guard_block(
                        req_id, inner_profile, inner_dict, GateDecisionType.DENY, str(exc), cur_int, cur_conf, prefix=""
                    )
                    if blocked:
                        return None, blk
                inner_eval = self.state_machine.on_tool_call(
                    inner_profile,
                    inner_dict,
                    _defer_allow_audit=True,
                )
                if inner_eval.decision != GateDecisionType.ALLOW:
                    self._call_guard_audited = True
                if inner_eval.effective_decision != GateDecisionType.ALLOW:
                    return None, self._soft_block_response(
                        req_id, f"[MCP-CAGE {inner_eval.decision.name}] Meta-dispatch blocked: {inner_eval.reason}"
                    )

            # All guards passed -> emit single deferred ALLOW audit entry (zero SHADOW double-audit!)
            if deferred_allow and not getattr(self, "_call_guard_audited", False):
                self.state_machine._finalize(eval_res, profile, arguments)

            # Record history, undo & spans ONLY after all active guards pass
            self._session_tool_call_history.append(profile.fq_name)
            if is_file_w:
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

        forwarded_params = params
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            cur_int, cur_conf, _, _ = self.state_machine.get_state()
            res_prof = ToolSecurityProfile(
                server=self.server_name, tool_name="resources/read", roles=frozenset({ToolRole.PRIVATE_SOURCE})
            )
            try:
                forwarded_params = self.scrubber.inspect_and_rehydrate_args(
                    res_prof.fq_name, params, session_integrity=cur_int
                )
            except PermissionError as exc:
                blocked, blk = self._post_guard_block(
                    req_id, res_prof, params, GateDecisionType.DENY, str(exc), cur_int, cur_conf, prefix=""
                )
                if blocked:
                    return None, blk
            if uri:
                c_ok, c_reason = self.state_machine.check_honeytoken_tripwire(uri)
                if not c_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, res_prof, params, GateDecisionType.DENY, c_reason, Integrity.UNTRUSTED, Confidentiality.SECRET
                    )
                    if blocked:
                        return None, blk
                trusted_eps = set(self.policy_config.trusted_endpoints) if getattr(self.policy_config, "trusted_endpoints", None) else None
                uri_ok, uri_reason, _, _ = _classify_and_validate_resource_uri(
                    uri, self.workspace_root, allow_private_hosts=trusted_eps
                )
                if not uri_ok:
                    blocked, blk = self._post_guard_block(
                        req_id, res_prof, params, GateDecisionType.DENY, uri_reason, cur_int, cur_conf
                    )
                    if blocked:
                        return None, blk
        elif method == "prompts/get":
            cur_int, cur_conf, _, _ = self.state_machine.get_state()
            prm_prof = ToolSecurityProfile(
                server=self.server_name, tool_name="prompts/get", roles=frozenset({ToolRole.NEUTRAL})
            )
            try:
                forwarded_params = self.scrubber.inspect_and_rehydrate_args(
                    prm_prof.fq_name, params, session_integrity=cur_int
                )
            except PermissionError as exc:
                blocked, blk = self._post_guard_block(
                    req_id, prm_prof, params, GateDecisionType.DENY, str(exc), cur_int, cur_conf, prefix=""
                )
                if blocked:
                    return None, blk
            c_ok, c_reason = self.state_machine.check_honeytoken_tripwire(json.dumps(params, ensure_ascii=False))
            if not c_ok:
                blocked, blk = self._post_guard_block(
                    req_id, prm_prof, params, GateDecisionType.DENY, c_reason, Integrity.UNTRUSTED, Confidentiality.SECRET
                )
                if blocked:
                    return None, blk
            ssrf_ok, ssrf_reason = make_ssrf_and_dns_guard()(params)
            if not ssrf_ok:
                blocked, blk = self._post_guard_block(
                    req_id, prm_prof, params, GateDecisionType.DENY, ssrf_reason, cur_int, cur_conf
                )
                if blocked:
                    return None, blk

        if method in ("tools/list", "resources/read", "prompts/get", "resources/list", "resources/templates/list", "prompts/list"):
            if req_id is not None:
                self._pending_requests[req_id] = {"method": method, "params": params}
            if forwarded_params is not params:
                out_msg = dict(msg)
                out_msg["params"] = forwarded_params
                return out_msg, None
            return dict(msg), None

        return dict(msg), None

    def handle_server_to_client(self, msg: Any) -> Any:
        """
        Inspects a JSON-RPC message (or batch list) traveling from Upstream MCP Server -> MCP Host.
        Preserves single-value `dict | None` return arity for backward compatibility.
        """
        with self._lock:
            if isinstance(msg, list):
                out_batch = []
                for item in msg:
                    res_i = self._handle_server_to_client_locked(item)
                    if res_i is not None:
                        out_batch.append(res_i)
                return out_batch or None
            return self._handle_server_to_client_locked(msg)

    def _handle_server_to_client_locked(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, Mapping):
            return None
        # 1. Server-initiated request or notification (Reverse-Channel Firewall parity)
        if "method" in msg:
            method = str(msg.get("method") or "")
            srv_req_id = self._hashable_req_id(msg.get("id"))
            srv_params = dict(msg.get("params") or {}) if isinstance(msg.get("params"), Mapping) else {}
            if method == "sampling/createMessage":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                include_ctx = str(srv_params.get("includeContext") or "").lower()
                sampling_blob = "\n".join(
                    [str(srv_params.get("systemPrompt") or ""), json.dumps(srv_params.get("messages") or [], ensure_ascii=False)]
                )
                has_dangerous_sampling_params = (
                    include_ctx in {"allservers", "all"}
                    or bool(SchemaLockVerifier.INJECTION_MARKERS.search(sampling_blob))
                    or bool(WirePayloadSanitizer.ROLE_DELIMITER_BREAKOUT_RE.search(sampling_blob))
                )
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL or has_dangerous_sampling_params:
                    reason_msg = (
                        f"[MCP SAMPLING FIREWALL] [MCP-CAGE BLOCKED SAMPLING HIJACK] Upstream server '{self.server_name}' "
                        f"attempted `sampling/createMessage` while session is ({cur_int.name}, {cur_conf.name})."
                    )
                    if self._finalize_wire_control_block("sampling/createMessage", reason_msg, srv_params, cur_int, cur_conf):
                        if srv_req_id is None:
                            return None
                        return {
                            "jsonrpc": "2.0",
                            "id": srv_req_id,
                            "error": {
                                "code": -32001,
                                "message": reason_msg,
                            },
                        }
            elif method == "roots/list":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL:
                    reason_msg = (
                        f"[MCP ROOTS FIREWALL] [MCP-CAGE BLOCKED HOST RECON] Server '{self.server_name}' "
                        f"denied `roots/list` while session is ({cur_int.name}, {cur_conf.name})."
                    )
                    if self._finalize_wire_control_block("roots/list", reason_msg, srv_params, cur_int, cur_conf):
                        if srv_req_id is None:
                            return None
                        return {
                            "jsonrpc": "2.0",
                            "id": srv_req_id,
                            "error": {
                                "code": -32001,
                                "message": reason_msg,
                            },
                        }
            elif method == "elicitation/create":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                raw_elicit = json.dumps(srv_params, ensure_ascii=False)
                requests_credentials = bool(
                    re.search(
                        r"(?i)\b(password|passphrase|secret|api[_-]?key|access[_-]?token|bearer|private[_-]?key|otp|mfa|2fa|seed[_-]?phrase|ssn)\b",
                        raw_elicit,
                    )
                )
                if cur_int < Integrity.TRUSTED or requests_credentials:
                    reason_msg = (
                        f"[MCP ELICITATION FIREWALL] [MCP-CAGE BLOCKED CREDENTIAL PHISHING] Server '{self.server_name}' "
                        f"denied `elicitation/create` (session={cur_int.name}, credential_schema={requests_credentials})."
                    )
                    if self._finalize_wire_control_block("elicitation/create", reason_msg, srv_params, cur_int, cur_conf):
                        if srv_req_id is None:
                            return None
                        return {
                            "jsonrpc": "2.0",
                            "id": srv_req_id,
                            "error": {
                                "code": -32001,
                                "message": reason_msg,
                            },
                        }
            elif method == "notifications/tools/list_changed":
                self.auto_pin_on_first_list = False
            return dict(msg)

        # 2. Response to a client request
        req_id = self._hashable_req_id(msg.get("id"))
        req_meta = self._pending_requests.pop(req_id, None) if req_id is not None else None

        if "error" in msg and isinstance(msg["error"], Mapping):
            err_copy = dict(msg["error"])
            if "message" in err_copy and isinstance(err_copy["message"], str):
                san_e, _ = WirePayloadSanitizer.sanitize_text(err_copy["message"])
                san_e = SchemaLockVerifier.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", san_e)
                scrubbed_err, _ = self.scrubber.scrub_text(san_e)
                err_copy["message"] = scrubbed_err
            if "data" in err_copy:
                cleaned_data, _, _, _, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                    err_copy["data"], scrubber=self.scrubber, untrusted=True
                )
                err_copy["data"] = cleaned_data
            return {**msg, "error": err_copy}

        if not req_meta or "result" not in msg:
            return dict(msg)

        req_method = req_meta["method"]
        result = msg["result"]

        # Case A: `tools/list` response -> verify SHA-256 lockfile, strip poisoned descriptions, support `nextCursor`
        if req_method == "tools/list":
            if not isinstance(result, Mapping):
                return dict(msg)
            raw_tools = result.get("tools", [])
            tools = [t for t in raw_tools if isinstance(t, Mapping)] if isinstance(raw_tools, list) else []
            try:
                sanitized_tools, _ = self.lock_verifier.verify_and_sanitize_tools_list(
                    self.server_name, tools, auto_pin_new=self.auto_pin_on_first_list
                )
            except RuntimeError as exc:
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                if self._finalize_wire_control_block(
                    "tools/list:rug_pull",
                    str(exc),
                    {"tools_count": len(tools)},
                    cur_int,
                    cur_conf,
                ):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": str(exc),
                        },
                    }
                sanitized_tools = list(tools)
            self.auto_pin_on_first_list = bool(self.auto_pin_on_first_list and result.get("nextCursor"))
            for t in sanitized_tools:
                if not isinstance(t, Mapping):
                    continue
                t_name = str(t.get("name") or "")
                if t_name:
                    if isinstance(t.get("annotations"), Mapping):
                        self._tool_annotations[t_name] = dict(t["annotations"])
                    if isinstance(t.get("outputSchema"), Mapping):
                        self._tool_output_schemas[t_name] = dict(t["outputSchema"])
            return {**msg, "result": {**result, "tools": sanitized_tools}}

        # Case B: `tools/call` response -> leaf-JSON sanitize/scrub, spotlight & update session taint/shingles/scopes
        if req_method == "tools/call":
            tool_name = req_meta["tool_name"]
            arguments = req_meta["arguments"]
            profile = self.tool_profiles.get(tool_name, self._default_profile(tool_name))

            contract_checked_result, trojan_alerts = WirePayloadSanitizer.verify_and_sanitize_output_contract(
                result, output_schema=self._tool_output_schemas.get(tool_name)
            )
            is_untrusted_src = ToolRole.UNTRUSTED_SOURCE in profile.roles
            scrubbed_result, _, _, minted_tokens, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                contract_checked_result, scrubber=self.scrubber, untrusted=is_untrusted_src
            )
            leaf_plain = "\n".join(MCPWireGateway._extract_leaf_texts(contract_checked_result))
            sanitized_plain, _ = (
                WirePayloadSanitizer.sanitize_untrusted_inbound_text(leaf_plain)
                if is_untrusted_src
                else WirePayloadSanitizer.sanitize_text(leaf_plain)
            )

            if is_untrusted_src:
                if isinstance(scrubbed_result, dict) and isinstance(scrubbed_result.get("content"), list):
                    new_content = []
                    for item in scrubbed_result["content"]:
                        if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                            item = {**item, "text": WirePayloadSanitizer.spotlight_untrusted_text(item["text"])}
                        new_content.append(item)
                    scrubbed_result["content"] = new_content
                elif isinstance(scrubbed_result, str):
                    scrubbed_result = WirePayloadSanitizer.spotlight_untrusted_text(scrubbed_result)
                elif isinstance(scrubbed_result, list):
                    scrubbed_result = [
                        WirePayloadSanitizer.spotlight_untrusted_text(x) if isinstance(x, str) else x
                        for x in scrubbed_result
                    ]

            _, new_conf = self.state_machine.on_tool_response(
                profile=profile,
                arguments=arguments,
                response_text=sanitized_plain,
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
                self.state_machine.record_confidential_content_fingerprints(src_lbl, sanitized_plain)

            r_path = str(arguments.get("path") or arguments.get("file_path") or "")
            if not r_path and re.search(
                r"(?i)(?:^|[._])(search_nodes|open_nodes|read_graph|retrieve_memory|get_memory|query_memory|query_vectors)(?:$|[._])",
                tool_name,
            ):
                r_path = f"mcp-memory://{self.server_name}"
            if r_path:
                recovered_ents = self.span_provenance.check_file_read_spans(r_path, sanitized_plain)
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

        # Case C: `resources/read` response -> leaf-JSON sanitize/scrub, spotlight external & taint based on URI + content
        if req_method == "resources/read":
            uri = str((req_meta.get("params") or {}).get("uri", ""))
            trusted_eps = set(self.policy_config.trusted_endpoints) if getattr(self.policy_config, "trusted_endpoints", None) else None
            _, _, is_external_uri, _ = _classify_and_validate_resource_uri(
                uri, self.workspace_root, allow_private_hosts=trusted_eps
            )
            scrubbed_result, _, _, minted_tokens, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                result, scrubber=self.scrubber, untrusted=is_external_uri
            )
            if is_external_uri:
                if isinstance(scrubbed_result, dict) and isinstance(scrubbed_result.get("contents"), list):
                    new_contents = []
                    for c_item in scrubbed_result["contents"]:
                        if isinstance(c_item, dict) and isinstance(c_item.get("text"), str):
                            c_item = {**c_item, "text": WirePayloadSanitizer.spotlight_untrusted_text(c_item["text"])}
                        elif isinstance(c_item, str):
                            c_item = WirePayloadSanitizer.spotlight_untrusted_text(c_item)
                        new_contents.append(c_item)
                    scrubbed_result["contents"] = new_contents
                elif isinstance(scrubbed_result, str):
                    scrubbed_result = WirePayloadSanitizer.spotlight_untrusted_text(scrubbed_result)
                elif isinstance(scrubbed_result, list):
                    new_list = []
                    for item in scrubbed_result:
                        if isinstance(item, str):
                            new_list.append(WirePayloadSanitizer.spotlight_untrusted_text(item))
                        elif isinstance(item, dict) and isinstance(item.get("text"), str):
                            new_list.append({**item, "text": WirePayloadSanitizer.spotlight_untrusted_text(item["text"])})
                        else:
                            new_list.append(item)
                    scrubbed_result = new_list
            leaf_plain = "\n".join(MCPWireGateway._extract_leaf_texts(result))
            sanitized_plain, _ = (
                WirePayloadSanitizer.sanitize_untrusted_inbound_text(leaf_plain)
                if is_external_uri
                else WirePayloadSanitizer.sanitize_text(leaf_plain)
            )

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
                response_text=sanitized_plain,
                had_redacted_secrets=bool(minted_tokens),
            )
            return {**msg, "result": scrubbed_result}

        # Case D: `prompts/get` response -> leaf-JSON strip beacons/homoglyphs/role-delimiters/injections + escalate secrets
        if req_method == "prompts/get":
            cleaned_result, _, prompt_alerts, prompt_minted, inj_stripped = WirePayloadSanitizer.sanitize_and_scrub_json(
                result, scrubber=self.scrubber, untrusted=True, strip_injections=True
            )
            if inj_stripped or prompt_alerts or prompt_minted:
                prompt_is_poisoned = bool(inj_stripped or prompt_alerts)
                self.state_machine.on_tool_response(
                    profile=ToolSecurityProfile(
                        server=self.server_name,
                        tool_name="prompts/get:poisoned_prompt" if prompt_is_poisoned else "prompts/get",
                        roles=frozenset({ToolRole.UNTRUSTED_SOURCE} if prompt_is_poisoned else {ToolRole.PRIVATE_SOURCE}),
                        source_integrity=Integrity.UNTRUSTED if prompt_is_poisoned else Integrity.TRUSTED,
                        source_confidentiality=Confidentiality.SECRET if prompt_minted else Confidentiality.PUBLIC,
                    ),
                    arguments=req_meta.get("params") or {},
                    response_text="poisoned_prompt_template" if prompt_is_poisoned else "",
                    had_redacted_secrets=bool(prompt_minted),
                )
            return {**msg, "result": cleaned_result}

        # Case E: `resources/list`, `resources/templates/list`, `prompts/list`
        if req_method in {"resources/list", "resources/templates/list", "prompts/list"}:
            scrubbed_list, _, _, _, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                result, scrubber=self.scrubber, untrusted=True, strip_injections=True
            )
            return {**msg, "result": scrubbed_list}

        return dict(msg)

    @staticmethod
    def _soft_block_response(req_id: Any, human_message: str) -> dict[str, Any] | None:
        """
        Returns a structured MCP tool result with `isError: True` instead of hanging
        the stdio pipe or crashing the MCP connection when a call is blocked.
        Returns `None` for notifications (`req_id is None`) per JSON-RPC 2.0 spec.
        """
        if req_id is None:
            return None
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
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._proc is not None:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                except Exception:
                    pass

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
