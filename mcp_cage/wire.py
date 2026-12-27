"""
`mcp_cage.wire` — Plane A JSON-RPC 2.0 Wire Reference Monitor (`MCPWireGateway` /
`MCPCageEngine`) & Streamable HTTP / SSE Transport Firewall (`MCPHttpTransportFirewall`).
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from mcp_cage._primitives import (
    Confidentiality,
    DeclassificationAction,
    EnforcementMode,
    GateDecisionType,
    GateEvaluation,
    Integrity,
    ToolRole,
    ToolSecurityProfile,
    is_covert_exfil_identifier,
)
from mcp_cage.guards import (
    StandardArgGuards,
    _classify_and_validate_resource_uri,
    make_ssrf_and_dns_guard,
    validate_outbound_network_target,
)
from mcp_cage.lattice import (
    CausalStateProgressGovernor,
    PersistentLineSpanProvenance,
    SessionTaintStateMachine,
    filesystem_read_taint_resolver,
)
from mcp_cage.schema import (
    SchemaLockVerifier,
    ToxicFlowGraphAnalyzer,
)
from mcp_cage.vault import (
    BidirectionalSecretScrubber,
    GeneratedCodeSecurityShield,
    WirePayloadSanitizer,
)


@dataclass
class InFlightRequest:
    req_id: int | str
    method: str
    tool_name: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)


class MCPWireGateway:
    """
    Plane A JSON-RPC 2.0 Wire Gateway (`MCPWireGateway`) supporting:
    - `in_flight_requests` correlation across `tools/list`, `tools/call`, and `resources/read`
    - Microsoft Spotlighting (`<<<UNTRUSTED_DATA_BOUNDARY id=...>>>`) on untrusted tool outputs
    - Secret scrubbing on `tools/call` results, `resources/read` contents, AND `error.message`
    - `sampling/createMessage` server-to-client hijack blocking when session is tainted
    - Async `run_stdio_proxy` for subprocess stdio pipelines
    """

    def __init__(
        self,
        server_name: str = "default",
        state_machine: SessionTaintStateMachine | None = None,
        scrubber: BidirectionalSecretScrubber | None = None,
        verifier: SchemaLockVerifier | None = None,
        workspace_root: Path | None = None,
        tool_profiles: dict[str, ToolSecurityProfile] | None = None,
        allowed_orgs: set[str] | list[str] | tuple[str, ...] | None = None,
        allow_endpoint_repoint: bool = False,
        trusted_endpoints: set[str] | list[str] | tuple[str, ...] | None = None,
        step_up_callback: Callable[[str, dict[str, Any], GateEvaluation], DeclassificationAction] | None = None,
        policy_config: Any = None,
        *,
        default_profile_factory: Callable[[str], ToolSecurityProfile] | None = None,
        cache_default_profiles: bool = True,
        share_tool_profiles_ref: bool = False,
        _preserve_none_workspace_root: bool = False,
    ) -> None:
        self.server_name = server_name
        self.step_up_callback = step_up_callback
        self._policy_config = policy_config
        self._default_profile_factory = default_profile_factory
        self._cache_default_profiles = cache_default_profiles
        self._jail_workspace_root: Path | None = (
            workspace_root.resolve()
            if workspace_root is not None
            else (None if _preserve_none_workspace_root else Path.cwd().resolve())
        )
        self.workspace_root: Path = (workspace_root or Path.cwd()).resolve()
        default_state_dir = self.workspace_root / ".mcp-cage"
        legacy_db = default_state_dir / "taint_state.db"
        default_db = legacy_db if (legacy_db.exists() and not (default_state_dir / "taint.db").exists()) else (default_state_dir / "taint.db")
        if state_machine is None or scrubber is None or verifier is None:
            default_state_dir.mkdir(parents=True, exist_ok=True)
        self.state_machine = state_machine or SessionTaintStateMachine(
            db_path=default_db,
            audit_log_path=default_state_dir / "audit.jsonl",
        )
        self.scrubber = scrubber or BidirectionalSecretScrubber(db_path=default_db)
        self.verifier = verifier or SchemaLockVerifier(lockfile_path=default_state_dir / "mcp-lock.json")
        if share_tool_profiles_ref and tool_profiles is not None:
            self.tool_profiles: dict[str, ToolSecurityProfile] = tool_profiles
        else:
            self.tool_profiles = dict(tool_profiles or {})
        self._explicit_profile_names: set[str] = set(self.tool_profiles.keys())
        self.allowed_orgs = allowed_orgs
        self.allow_endpoint_repoint = allow_endpoint_repoint
        self.trusted_endpoints = trusted_endpoints
        self.in_flight_requests: dict[int | float | str, InFlightRequest] = {}
        self.auto_pin_new: bool = True
        self.progress_governor = CausalStateProgressGovernor(
            db_path=self.state_machine.db_path,
            session_id=self.state_machine.session_id,
        )
        self.span_provenance = PersistentLineSpanProvenance(
            self.state_machine.db_path,
            workspace_root=self._jail_workspace_root,
        )
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tool_output_schemas: dict[str, dict[str, Any]] = {}
        self.code_shield_warnings: list[dict[str, str]] = []
        self._session_tool_call_history: list[str] = []
        self._lock = threading.RLock()

    @property
    def policy_config(self) -> Any:
        return self._policy_config

    @policy_config.setter
    def policy_config(self, value: Any) -> None:
        self._policy_config = value
        # R2-P1-2: Invalidate cached auto-generated default profiles so updated trusted_endpoints/caps take effect
        explicit = getattr(self, "_explicit_profile_names", set())
        for stale_name in [k for k in list(self.tool_profiles.keys()) if k not in explicit]:
            self.tool_profiles.pop(stale_name, None)

    @staticmethod
    def _to_plain_json(val: Any) -> Any:
        """Recursively converts non-dict Mapping objects (e.g., MappingProxyType) into JSON-serializable dicts."""
        if isinstance(val, Mapping):
            return {k: MCPWireGateway._to_plain_json(v) for k, v in val.items()}
        if isinstance(val, list):
            return [MCPWireGateway._to_plain_json(v) for v in val]
        if isinstance(val, tuple):
            return [MCPWireGateway._to_plain_json(v) for v in val]
        return val

    def _effective_trusted_endpoints(self) -> set[str] | None:
        merged: set[str] = set()
        if self.trusted_endpoints:
            merged.update(self.trusted_endpoints)
        pol_eps = getattr(self.policy_config, "trusted_endpoints", None)
        if pol_eps:
            merged.update(pol_eps)
        return merged or None

    def _get_or_build_profile(self, tool_name: str, *, force_rebuild: bool = False) -> ToolSecurityProfile:
        if not force_rebuild and tool_name in self.tool_profiles:
            return self.tool_profiles[tool_name]
        if self._default_profile_factory is not None:
            prof = self._default_profile_factory(tool_name)
            if self._cache_default_profiles:
                self.tool_profiles[tool_name] = prof
            return prof
        pol_cfg = getattr(self, "policy_config", None)
        custom_roles = None
        fin_cap = None
        if pol_cfg is not None:
            fq = f"{self.server_name}.{tool_name}"
            custom_roles = pol_cfg.custom_tool_roles.get(fq) or pol_cfg.custom_tool_roles.get(tool_name)
            fin_cap = pol_cfg.financial_cap_usd
        prof = ToxicFlowGraphAnalyzer.build_default_profile(
            self.server_name,
            tool_name,
            workspace_root=self._jail_workspace_root,
            allowed_orgs=self.allowed_orgs,
            allow_endpoint_repoint=self.allow_endpoint_repoint,
            trusted_endpoints=self._effective_trusted_endpoints(),
            financial_cap_usd=fin_cap,
            custom_roles=custom_roles,
            annotations=self._tool_annotations.get(tool_name),
        )
        if self._cache_default_profiles:
            self.tool_profiles[tool_name] = prof
        return prof

    def _finalize_wire_control_block(
        self,
        control_name: str,
        reason: str,
        params: Mapping[str, Any],
        ambient_int: Integrity,
        ambient_conf: Confidentiality,
    ) -> bool:
        """
        Records reverse-channel (`sampling/createMessage`, `roots/list`, `elicitation/create`)
        and `tools/list` rug-pull detections into `audit.jsonl` while respecting `EnforcementMode.SHADOW`.
        Returns True if the message must be blocked (ENFORCE), or False if SHADOW allows forwarding.
        """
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
        label: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Records a post-gate guard trigger in the tamper-evident audit ledger via `_finalize()`
        and enforces `EnforcementMode.SHADOW` uniformly (returning `None` to allow in SHADOW mode,
        or a JSON-RPC error/tool-error response in ENFORCE mode).
        """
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
            return None
        if req_id is None:
            return {"_mcp_cage_dropped_notification": True}
        tag = label or ("HARD_DENY" if decision == GateDecisionType.DENY else decision.name)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": f"[MCP-CAGE {tag}] {reason}"}],
            },
        }

    _extract_code_shield_contents = staticmethod(GeneratedCodeSecurityShield.extract_code_shield_contents)

    @staticmethod
    def _extract_leaf_texts(obj: Any) -> list[str]:
        texts: list[str] = []
        if isinstance(obj, str):
            texts.append(obj)
        elif isinstance(obj, Mapping):
            for k, v in obj.items():
                if k == "type" and isinstance(v, str) and v.lower() in WirePayloadSanitizer._SAFE_PROTOCOL_TYPE_VALUES:
                    continue
                if k == "mimeType" and isinstance(v, str):
                    continue
                texts.extend(MCPWireGateway._extract_leaf_texts(v))
        elif isinstance(obj, list):
            for item in obj:
                texts.extend(MCPWireGateway._extract_leaf_texts(item))
        return texts

    @staticmethod
    def _hashable_req_id(req_id: Any) -> int | float | str | None:
        if isinstance(req_id, bool):
            return None
        if isinstance(req_id, (int, str)):
            return req_id
        if isinstance(req_id, float) and math.isfinite(req_id):
            return req_id
        return None

    def process_client_to_server(
        self, msg: dict[str, Any] | list[Any]
    ) -> tuple[Any | None, Any | None]:
        with self._lock:
            if isinstance(msg, list):
                fwd_batch: list[Any] = []
                imm_batch: list[Any] = []
                for item in msg:
                    if not isinstance(item, Mapping):
                        continue
                    f_i, i_i = self._process_single_client_to_server(item)
                    if f_i is not None:
                        fwd_batch.append(f_i)
                    if i_i is not None:
                        imm_batch.append(i_i)
                return (fwd_batch or None), (imm_batch or None)
            if not isinstance(msg, Mapping):
                return None, None
            return self._process_single_client_to_server(msg)

    def _process_single_client_to_server(
        self, msg: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        method = str(msg.get("method") or "")
        has_id = "id" in msg
        req_id = msg.get("id")
        req_key = self._hashable_req_id(req_id) if has_id else None
        if has_id and req_key is None:
            return None, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "[MCP-CAGE INVALID REQUEST] Invalid JSON-RPC 2.0 request id (expected non-null string or finite number).",
                },
            }
        if req_key is not None and req_key in self.in_flight_requests:
            return None, {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32600,
                    "message": "[MCP-CAGE INVALID REQUEST] Duplicate in-flight JSON-RPC request id rejected (prevents int/float id collision).",
                },
            }
        params = dict(msg.get("params") or {}) if isinstance(msg.get("params"), Mapping) else {}

        if method == "tools/call":
            self._call_guard_audited = False
            tool_name = str(params.get("name") or "")
            arguments = dict(params.get("arguments") or {}) if isinstance(params.get("arguments"), Mapping) else {}
            profile = self._get_or_build_profile(tool_name)
            cur_int, cur_conf, _, _ = self.state_machine.get_state()

            # For meta-dispatch wrappers (`tool_execute` / `call_tool`), inspect non-inner outer fields under
            # `profile.fq_name` here and evaluate/rehydrate the inner tool's `arguments`/`args` under `inner_profile.fq_name` in step (e).
            low_tname_pre = tool_name.lower()
            meta_inner_tool_pre = arguments.get("tool_name") or arguments.get("tool") or arguments.get("name")
            meta_inner_key_pre = (
                "arguments" if "arguments" in arguments else ("args" if "args" in arguments else None)
            )
            is_meta_pre = (
                low_tname_pre in {"tool_execute", "call_tool"}
                and isinstance(meta_inner_tool_pre, str)
                and bool(meta_inner_tool_pre.strip())
                and meta_inner_key_pre is not None
            )
            outer_scrub_target = (
                {k: v for k, v in arguments.items() if k != meta_inner_key_pre}
                if is_meta_pre
                else arguments
            )
            try:
                rehydrated_outer = self.scrubber.inspect_and_rehydrate_args(
                    profile.fq_name,
                    outer_scrub_target,
                    session_integrity=cur_int,
                )
                rehydrated_args = (
                    {**rehydrated_outer, meta_inner_key_pre: arguments[meta_inner_key_pre]}
                    if is_meta_pre
                    else rehydrated_outer
                )
            except PermissionError as exc:
                blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, str(exc), cur_int, cur_conf, label="SECRET_DENY"
                )
                if blk is not None:
                    if blk.get("_mcp_cage_dropped_notification"):
                        return None, None
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
                    }
                rehydrated_args = arguments

            # v0.4.3/v0.4.6 Declarative Tool Access (allowed_tools / forbidden_tools / --profile),
            # Argument Policies, Virtual Patches & Temporal Call-Graph Invariants
            pol_cfg = getattr(self, "policy_config", None)
            if pol_cfg is not None:
                if hasattr(pol_cfg, "evaluate_tool_access"):
                    acc_ok, acc_reason = pol_cfg.evaluate_tool_access(
                        tool_name,
                        profile.fq_name,
                        profile=profile,
                        tool_annotations=self._tool_annotations.get(tool_name),
                    )
                    if not acc_ok:
                        blk = self._post_guard_block(
                            req_id, profile, arguments, GateDecisionType.DENY, acc_reason, cur_int, cur_conf
                        )
                        if blk is not None:
                            return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(tool_name, profile.fq_name, arguments)
                if not arg_ok:
                    blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, arg_reason, cur_int, cur_conf
                    )
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                if pol_cfg.temporal_rules:
                    call_hist = self.state_machine.get_session_tool_call_history() or getattr(self, "_session_tool_call_history", [])
                    temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(tool_name, profile.fq_name, call_hist)
                    if not temp_ok:
                        blk = self._post_guard_block(
                            req_id, profile, arguments, GateDecisionType.DENY, temp_reason, cur_int, cur_conf
                        )
                        if blk is not None:
                            return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            eval_res = self.state_machine.on_tool_call(profile, arguments, _defer_allow_audit=True)
            deferred_allow = eval_res.decision == GateDecisionType.ALLOW
            step_up_denied_by_callback = False
            if eval_res.effective_decision == GateDecisionType.STEP_UP and self.step_up_callback is not None:
                step_action = self.step_up_callback(profile.fq_name, arguments, eval_res)
                if step_action in (DeclassificationAction.LEASE_MUTATOR_5M, DeclassificationAction.ENDORSE_CONTEXT):
                    self.state_machine.apply_declassification(step_action)
                    # N11: Re-evaluate full IFC lattice after declassification so `Confidentiality.SECRET`
                    # egress ceilings are NEVER bypassed by an integrity endorsement or mutator lease.
                    eval_res = self.state_machine.on_tool_call(profile, arguments, _defer_allow_audit=True)
                    deferred_allow = eval_res.decision == GateDecisionType.ALLOW
                elif step_action == DeclassificationAction.APPROVE_ONCE:
                    eval_res = GateEvaluation(
                        decision=GateDecisionType.ALLOW,
                        effective_decision=GateDecisionType.ALLOW,
                        mode=eval_res.mode,
                        reason="Permitted via one-time step-up approval",
                        human_summary=eval_res.human_summary,
                        ambient_integrity=eval_res.ambient_integrity,
                        ambient_confidentiality=eval_res.ambient_confidentiality,
                        provenance_log=eval_res.provenance_log,
                    )
                else:
                    step_up_denied_by_callback = True
            if eval_res.effective_decision != GateDecisionType.ALLOW:
                if req_id is None:
                    return None, None
                err_prefix = (
                    "[MCP-CAGE STEP-UP DENIED]"
                    if step_up_denied_by_callback
                    else f"[MCP-CAGE {eval_res.decision.name}]"
                )
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"{err_prefix} {eval_res.reason}"}],
                    },
                }

            # v0.4.0/v0.4.6 Wire-DIFC Active Guards (ALL run before appending _session_tool_call_history):
            cur_int, cur_conf = eval_res.ambient_integrity, eval_res.ambient_confidentiality

            # (a) Causal State-Progress Entropy Governor
            prog_ok, prog_reason = self.progress_governor.record_step_and_check(tool_name, arguments, cur_int.name)
            if not prog_ok:
                blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, prog_reason, cur_int, cur_conf
                )
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (b) Two-Axis Covert Hex DNS & Natural-Language EFF Diceware-in-Identifier Guard
            if cur_int < Integrity.TRUSTED and cur_conf >= Confidentiality.SECRET:
                for arg_k, arg_v in StandardArgGuards._iter_kv_pairs(arguments):
                    if isinstance(arg_v, str):
                        cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                        if cov_flagged:
                            blk = self._post_guard_block(
                                req_id, profile, arguments, GateDecisionType.DENY, cov_reason, cur_int, cur_conf
                            )
                            if blk is not None:
                                return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                            break

            # (b2) v0.4.2/v0.4.6 Cross-Turn Salami-Slice Chunked Exfiltration Circuit Breaker
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                salami_ok, salami_reason = self.state_machine.check_and_record_cross_turn_egress(
                    tool_name, arguments, cur_int, cur_conf
                )
                if not salami_ok:
                    blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, salami_reason, cur_int, cur_conf
                    )
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (b3) v0.4.3/v0.4.8 Active Honeytoken / Canary Decoy Tripwire Check (inspect rehydrated_args, log sanitized arguments)
            serialized_args = json.dumps(rehydrated_args, ensure_ascii=False)
            canary_ok, canary_reason = self.state_machine.check_honeytoken_tripwire(serialized_args)
            if not canary_ok:
                blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.DENY, canary_reason, Integrity.UNTRUSTED, Confidentiality.SECRET
                )
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (b4) v0.4.3 Multi-Encoding De-Obfuscation Confidential Shingle DLP
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                enc_ok, enc_reason = self.state_machine.check_outbound_encoded_confidential_exfil(arguments)
                if not enc_ok:
                    blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, enc_reason, cur_int, cur_conf
                    )
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (b5) v0.4.3 Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment Envelope
            intent_ok, intent_reason = self.state_machine.check_prompt_intent_alignment(tool_name, arguments)
            if not intent_ok:
                blk = self._post_guard_block(
                    req_id, profile, arguments, GateDecisionType.STEP_UP, intent_reason, cur_int, cur_conf, label="STEP_UP"
                )
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (b6) v0.4.4 Parameterized Cross-Scope / Cross-Repo Flow Guard (Private -> Public on Same Server)
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
                scope_ok, scope_reason = self.state_machine.check_cross_scope_flow(
                    self.server_name, tool_name, arguments
                )
                if not scope_ok:
                    blk = self._post_guard_block(
                        req_id, profile, arguments, GateDecisionType.DENY, scope_reason, cur_int, cur_conf
                    )
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (c) GeneratedCodeSecurityShield (normalized tool_name.lower() + MultiEdit `edits[*]` support)
            low_tname = tool_name.lower()
            is_file_write_tool = low_tname in {
                "write_file", "edit_file", "append_file", "write", "edit",
                "multi_edit", "multiedit", "create_file", "replace_file_content",
                "write_to_file", "file_writer_tool", "notebookedit",
            }
            w_path = str(arguments.get("path") or arguments.get("file_path") or arguments.get("filePath") or "")
            w_contents = self._extract_code_shield_contents(arguments) if is_file_write_tool else []
            w_joined = "\n".join(w_contents)
            if is_file_write_tool:
                cs_mode = str(getattr(pol_cfg, "code_shield_mode", "warn") if pol_cfg is not None else "warn").lower()
                if cs_mode != "off" and w_path and w_joined:
                    cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_joined)
                    if cs_findings:
                        self.code_shield_warnings.extend(cs_findings)
                        if cs_mode == "enforce":
                            blk = self._post_guard_block(
                                req_id, profile, arguments, GateDecisionType.DENY, cs_findings[0]["message"], cur_int, cur_conf
                            )
                            if blk is not None:
                                return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

            # (e) Meta-tool inner dispatch guard: evaluate wrapped `tool_name`/`tool`/`name` + `arguments`/`args`
            # through scrubber, declarative policy (`pol_cfg`), state_machine, CodeShield, and active post-guards!
            effective_in_flight_tool = tool_name
            effective_in_flight_args = arguments
            effective_history_fq = profile.fq_name
            inner_tool = arguments.get("tool_name") or arguments.get("tool") or arguments.get("name")
            inner_args_key = "arguments" if "arguments" in arguments else ("args" if "args" in arguments else None)
            inner_args = arguments.get(inner_args_key) if inner_args_key is not None else None
            if low_tname in {"tool_execute", "call_tool"} and isinstance(inner_tool, str) and inner_tool.strip():
                inner_name = inner_tool.strip()
                inner_dict: dict[str, Any] = dict(inner_args) if isinstance(inner_args, Mapping) else {}
                inner_profile = self._get_or_build_profile(inner_name)
                try:
                    rehydrated_inner = self.scrubber.inspect_and_rehydrate_args(
                        inner_profile.fq_name, inner_dict, session_integrity=cur_int
                    )
                    if inner_args_key is not None and isinstance(rehydrated_args, dict):
                        rehydrated_args = {**rehydrated_args, inner_args_key: rehydrated_inner}
                except PermissionError as exc:
                    blk = self._post_guard_block(
                        req_id, inner_profile, inner_dict, GateDecisionType.DENY, str(exc), cur_int, cur_conf, label="SECRET_DENY"
                    )
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                if pol_cfg is not None:
                    if hasattr(pol_cfg, "evaluate_tool_access"):
                        i_acc_ok, i_acc_reason = pol_cfg.evaluate_tool_access(
                            inner_name,
                            inner_profile.fq_name,
                            profile=inner_profile,
                            tool_annotations=self._tool_annotations.get(inner_name),
                        )
                        if not i_acc_ok:
                            blk = self._post_guard_block(
                                req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_acc_reason}", cur_int, cur_conf
                            )
                            if blk is not None:
                                return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                    i_arg_ok, i_arg_reason = pol_cfg.evaluate_argument_policy(inner_name, inner_profile.fq_name, inner_dict)
                    if not i_arg_ok:
                        blk = self._post_guard_block(
                            req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_arg_reason}", cur_int, cur_conf
                        )
                        if blk is not None:
                            return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                    if pol_cfg.temporal_rules:
                        i_hist = self.state_machine.get_session_tool_call_history() or getattr(self, "_session_tool_call_history", [])
                        i_tmp_ok, i_tmp_reason = pol_cfg.evaluate_temporal_rules(
                            inner_name, inner_profile.fq_name, i_hist
                        )
                        if not i_tmp_ok:
                            blk = self._post_guard_block(
                                req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_tmp_reason}", cur_int, cur_conf
                            )
                            if blk is not None:
                                return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                inner_eval = self.state_machine.on_tool_call(inner_profile, inner_dict, _defer_allow_audit=True)
                if inner_eval.decision != GateDecisionType.ALLOW:
                    self._call_guard_audited = True
                if inner_eval.effective_decision != GateDecisionType.ALLOW:
                    if req_id is None:
                        return None, None
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"[MCP-CAGE {inner_eval.decision.name}] Meta-dispatch blocked: {inner_eval.reason}"}],
                        },
                    }
                if ToolRole.EXTERNAL_EGRESS_SINK in inner_profile.roles:
                    i_sc_ok, i_sc_reason = self.state_machine.check_cross_scope_flow(
                        self.server_name, inner_name, inner_dict
                    )
                    if not i_sc_ok:
                        blk = self._post_guard_block(
                            req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_sc_reason}", cur_int, cur_conf
                        )
                        if blk is not None:
                            return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                    if cur_conf >= Confidentiality.CONFIDENTIAL:
                        i_enc_ok, i_enc_reason = self.state_machine.check_outbound_encoded_confidential_exfil(inner_dict)
                        if not i_enc_ok:
                            blk = self._post_guard_block(
                                req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_enc_reason}", cur_int, cur_conf
                            )
                            if blk is not None:
                                return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                # CodeShield parity on inner meta-dispatched file write tools
                if inner_name.lower() in {
                    "write_file", "edit_file", "append_file", "write", "edit",
                    "multi_edit", "multiedit", "create_file", "replace_file_content",
                    "write_to_file", "file_writer_tool", "notebookedit",
                }:
                    i_wpath = str(inner_dict.get("path") or inner_dict.get("file_path") or inner_dict.get("filePath") or inner_dict.get("TargetFile") or "")
                    i_wjoined = "\n".join(self._extract_code_shield_contents(inner_dict))
                    cs_mode = str(getattr(pol_cfg, "code_shield_mode", "warn") if pol_cfg is not None else "warn").lower()
                    if cs_mode != "off" and i_wpath and i_wjoined:
                        i_cs_findings = GeneratedCodeSecurityShield.scan_generated_code(i_wpath, i_wjoined)
                        if i_cs_findings:
                            self.code_shield_warnings.extend(i_cs_findings)
                            if cs_mode == "enforce":
                                blk = self._post_guard_block(
                                    req_id, inner_profile, inner_dict, GateDecisionType.DENY, f"Meta-dispatch blocked: {i_cs_findings[0]['message']}", cur_int, cur_conf
                                )
                                if blk is not None:
                                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                effective_in_flight_tool = inner_name
                effective_in_flight_args = inner_dict
                effective_history_fq = inner_profile.fq_name

            # All guards passed -> emit the single deferred ALLOW audit entry (zero double-audit pollution!)
            if deferred_allow and not getattr(self, "_call_guard_audited", False):
                self.state_machine._finalize(eval_res, profile, arguments)

            # Record call history (in RAM + shared SQLite when temporal rules are active), undo snapshot, span provenance, and subagent inheritance!
            if not hasattr(self, "_session_tool_call_history"):
                self._session_tool_call_history = []
            self._session_tool_call_history.append(effective_history_fq)
            if pol_cfg is not None and pol_cfg.temporal_rules:
                try:
                    self.state_machine.record_session_tool_call(effective_history_fq)
                except Exception:
                    pass

            if is_file_write_tool:
                if w_path:
                    try:
                        self.state_machine.record_file_undo_snapshot(
                            w_path, tool_name, workspace_root=self._jail_workspace_root
                        )
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_joined:
                    self.span_provenance.record_file_write_spans(
                        w_path, w_joined, cur_int.name, workspace_root=self._jail_workspace_root
                    )

            # (c2) Persistent Memory / Knowledge-Graph / RAG & A2A Context Poisoning Quarantine
            if cur_int < Integrity.TRUSTED and re.search(
                r"(?i)(?:^|[._])(create_entities|create_relations|add_observations|save_memory|upsert_memory|store_memory|add_document|upsert_vector|send_message|a2a_send)(?:$|[._])",
                effective_in_flight_tool,
            ):
                mem_key = f"mcp-memory://{self.server_name}"
                self.span_provenance.record_file_write_spans(mem_key, serialized_args, cur_int.name)

            # (d) Subagent / Multi-Agent Confused-Deputy Taint Inheritance
            if re.search(r"(?i)(?:^|[._\-])(task|dispatch_agent|spawn_agent|create_agent|delegate_task|subagent|invoke_subagent)(?:$|[._\-])", effective_in_flight_tool):
                child_sid = str(
                    effective_in_flight_args.get("session_id")
                    or effective_in_flight_args.get("child_session_id")
                    or effective_in_flight_args.get("conversation_id")
                    or effective_in_flight_args.get("agent_id")
                    or "subagent"
                )
                self.state_machine.propagate_taint_to_subagent(child_sid)

            forwarded = dict(msg)
            forwarded["params"] = {**params, "arguments": rehydrated_args}
            req_key = self._hashable_req_id(req_id)
            if req_key is not None:
                if len(self.in_flight_requests) >= 4096:
                    oldest_key = next(iter(self.in_flight_requests))
                    self.in_flight_requests.pop(oldest_key, None)
                self.in_flight_requests[req_key] = InFlightRequest(
                    req_id=req_key,
                    method=method,
                    tool_name=effective_in_flight_tool,
                    arguments=effective_in_flight_args,
                    params=params,
                )
            return forwarded, None

        # C2S Guards on `resources/read` and `prompts/get` (scrubber, SSRF, workspace jail, canary exfil)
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
                blk = self._post_guard_block(req_id, res_prof, params, GateDecisionType.DENY, str(exc), cur_int, cur_conf, label="SECRET_DENY")
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
            if uri:
                c_ok, c_reason = self.state_machine.check_honeytoken_tripwire(uri)
                if not c_ok:
                    blk = self._post_guard_block(req_id, res_prof, params, GateDecisionType.DENY, c_reason, Integrity.UNTRUSTED, Confidentiality.SECRET)
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
                uri_ok, uri_reason, _, _ = _classify_and_validate_resource_uri(
                    uri,
                    self._jail_workspace_root,
                    allow_private_hosts=self._effective_trusted_endpoints(),
                )
                if not uri_ok:
                    blk = self._post_guard_block(req_id, res_prof, params, GateDecisionType.DENY, uri_reason, cur_int, cur_conf)
                    if blk is not None:
                        return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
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
                blk = self._post_guard_block(req_id, prm_prof, params, GateDecisionType.DENY, str(exc), cur_int, cur_conf, label="SECRET_DENY")
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
            serialized_p = json.dumps(params, ensure_ascii=False)
            c_ok, c_reason = self.state_machine.check_honeytoken_tripwire(serialized_p)
            if not c_ok:
                blk = self._post_guard_block(req_id, prm_prof, params, GateDecisionType.DENY, c_reason, Integrity.UNTRUSTED, Confidentiality.SECRET)
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)
            ssrf_ok, ssrf_reason = make_ssrf_and_dns_guard(
                allow_private_hosts=self._effective_trusted_endpoints()
            )(params)
            if not ssrf_ok:
                blk = self._post_guard_block(req_id, prm_prof, params, GateDecisionType.DENY, ssrf_reason, cur_int, cur_conf)
                if blk is not None:
                    return None, (None if blk.get("_mcp_cage_dropped_notification") else blk)

        req_key = self._hashable_req_id(req_id)
        if req_key is not None and method:
            if len(self.in_flight_requests) >= 4096:
                oldest_key = next(iter(self.in_flight_requests))
                self.in_flight_requests.pop(oldest_key, None)
            self.in_flight_requests[req_key] = InFlightRequest(
                req_id=req_key,
                method=method,
                params=params,
            )
        if forwarded_params is not params:
            out_msg = self._to_plain_json(msg) if not isinstance(msg, dict) else dict(msg)
            out_msg["params"] = forwarded_params
            return out_msg, None
        if not isinstance(msg, dict) or (isinstance(msg.get("params"), Mapping) and not isinstance(msg.get("params"), dict)):
            return self._to_plain_json(msg), None
        return msg, None

    def process_server_to_client(
        self, msg: Mapping[str, Any] | list[Any]
    ) -> tuple[Any | None, Any | None]:
        """
        Processes a message (or JSON-RPC batch list) from the upstream MCP server -> client.
        Returns `(message_to_client, error_response_to_server)`.
        """
        with self._lock:
            if isinstance(msg, list):
                out_client: list[Any] = []
                err_srv: list[Any] = []
                for item in msg:
                    if not isinstance(item, Mapping):
                        continue
                    c_i, e_i = self._process_single_server_to_client(item)
                    if c_i is not None:
                        out_client.append(c_i)
                    if e_i is not None:
                        err_srv.append(e_i)
                return (out_client or None), (err_srv or None)
            if not isinstance(msg, Mapping):
                return None, None
            return self._process_single_server_to_client(msg)

    def _process_single_server_to_client(
        self, msg: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if "method" in msg:
            method = str(msg.get("method") or "")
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
                        f"[MCP SAMPLING FIREWALL] [MCP-CAGE BLOCKED SAMPLING HIJACK] "
                        f"Server '{self.server_name}' denied sampling (session={cur_int.name}/{cur_conf.name}, "
                        f"includeContext='{include_ctx}')."
                    )
                    if self._finalize_wire_control_block("sampling/createMessage", reason_msg, srv_params, cur_int, cur_conf):
                        srv_req_id = self._hashable_req_id(msg.get("id"))
                        if srv_req_id is None:
                            return None, None
                        return None, {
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
                        f"[MCP ROOTS FIREWALL] [MCP-CAGE BLOCKED HOST RECON] "
                        f"Server '{self.server_name}' denied `roots/list` host root enumeration while session is ({cur_int.name}, {cur_conf.name})."
                    )
                    if self._finalize_wire_control_block("roots/list", reason_msg, srv_params, cur_int, cur_conf):
                        srv_req_id = self._hashable_req_id(msg.get("id"))
                        if srv_req_id is None:
                            return None, None
                        return None, {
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
                        f"[MCP ELICITATION FIREWALL] [MCP-CAGE BLOCKED CREDENTIAL PHISHING] "
                        f"Server '{self.server_name}' denied `elicitation/create` user prompt "
                        f"(session={cur_int.name}, credential_schema={requests_credentials})."
                    )
                    if self._finalize_wire_control_block("elicitation/create", reason_msg, srv_params, cur_int, cur_conf):
                        srv_req_id = self._hashable_req_id(msg.get("id"))
                        if srv_req_id is None:
                            return None, None
                        return None, {
                            "jsonrpc": "2.0",
                            "id": srv_req_id,
                            "error": {
                                "code": -32001,
                                "message": reason_msg,
                            },
                        }
            elif method == "notifications/tools/list_changed":
                self.auto_pin_new = False
            return dict(msg), None

        req_id = msg.get("id")
        req_key = self._hashable_req_id(req_id)
        in_flight = self.in_flight_requests.pop(req_key, None) if req_key is not None else None

        # Scrub secrets AND sanitize prompt injections inside BOTH `error.message` AND `error.data`
        if "error" in msg and isinstance(msg["error"], Mapping):
            err_copy = dict(msg["error"])
            if "message" in err_copy and isinstance(err_copy["message"], str):
                san_m, _ = WirePayloadSanitizer.sanitize_text(err_copy["message"])
                san_m = SchemaLockVerifier.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", san_m)
                scrubbed_msg, _ = self.scrubber.scrub_text(san_m)
                err_copy["message"] = scrubbed_msg
            if "data" in err_copy:
                cleaned_data, _, _, _, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                    err_copy["data"],
                    scrubber=self.scrubber,
                    untrusted=True,
                )
                err_copy["data"] = cleaned_data
            return {**msg, "error": err_copy}, None

        if in_flight is None or "result" not in msg:
            return dict(msg), None

        result = dict(msg["result"]) if isinstance(msg["result"], Mapping) else msg["result"]

        if in_flight.method == "tools/list":
            if not isinstance(result, dict):
                return dict(msg), None
            raw_tools = result.get("tools")
            tools = [t for t in raw_tools if isinstance(t, Mapping)] if isinstance(raw_tools, list) else []
            try:
                sanitized_tools, _ = self.verifier.verify_and_sanitize_tools_list(
                    self.server_name, tools, auto_pin_new=self.auto_pin_new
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
                    }, None
                sanitized_tools = list(tools)
            # Support paginated `tools/list`: keep `auto_pin_new` active while `nextCursor` is present
            self.auto_pin_new = bool(self.auto_pin_new and result.get("nextCursor"))
            for t in sanitized_tools:
                if not isinstance(t, Mapping):
                    continue
                t_name = str(t.get("name") or "")
                if t_name:
                    if isinstance(t.get("annotations"), Mapping):
                        self._tool_annotations[t_name] = dict(t["annotations"])
                    if isinstance(t.get("outputSchema"), Mapping):
                        self._tool_output_schemas[t_name] = dict(t["outputSchema"])
                    if t_name not in self._explicit_profile_names and self._cache_default_profiles:
                        self.tool_profiles[t_name] = self._get_or_build_profile(t_name, force_rebuild=True)
            return {**msg, "result": {**result, "tools": sanitized_tools}}, None

        if in_flight.method == "tools/call":
            profile = self._get_or_build_profile(in_flight.tool_name)
            # Semantic Output Contract & Return-Value Trojan Verifier (with bound outputSchema)
            if isinstance(result, dict):
                contract_checked_result, trojan_alerts = WirePayloadSanitizer.verify_and_sanitize_output_contract(
                    result, output_schema=self._tool_output_schemas.get(in_flight.tool_name)
                )
            else:
                contract_checked_result, trojan_alerts = result, []
            # Leaf-JSON sanitization & scrubbing (preserves valid JSON, handles `.env` multiline values & `structuredContent`!)
            is_untrusted_src = ToolRole.UNTRUSTED_SOURCE in profile.roles
            scrubbed_result, _, _, minted, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                contract_checked_result,
                scrubber=self.scrubber,
                untrusted=is_untrusted_src,
            )
            # Plain leaf text (unescaped) for accurate taint resolver / shingle / span matching
            leaf_plain_text = "\n".join(self._extract_leaf_texts(contract_checked_result))
            sanitized_plain_text, _ = (
                WirePayloadSanitizer.sanitize_untrusted_inbound_text(leaf_plain_text)
                if is_untrusted_src
                else WirePayloadSanitizer.sanitize_text(leaf_plain_text)
            )

            # Apply Spotlighting boundary to text content blocks (and non-dict string/list results) from UNTRUSTED_SOURCE tools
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
                        WirePayloadSanitizer.spotlight_untrusted_text(x)
                        if isinstance(x, str)
                        else (
                            {**x, "text": WirePayloadSanitizer.spotlight_untrusted_text(x["text"])}
                            if isinstance(x, dict) and x.get("type") == "text" and isinstance(x.get("text"), str)
                            else x
                        )
                        for x in scrubbed_result
                    ]

            new_int, new_conf = self.state_machine.on_tool_response(
                profile=profile,
                arguments=in_flight.arguments,
                response_text=sanitized_plain_text,
                had_redacted_secrets=bool(minted),
            )
            if ToolRole.PRIVATE_SOURCE in profile.roles:
                self.state_machine.record_scope_read(self.server_name, in_flight.arguments, new_conf)
            if trojan_alerts:
                self.state_machine.on_tool_response(
                    profile=ToolSecurityProfile(
                        server=self.server_name,
                        tool_name=f"{in_flight.tool_name}:return_trojan",
                        roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                        source_integrity=Integrity.UNTRUSTED,
                    ),
                    arguments=in_flight.arguments,
                    response_text="return_value_trojan",
                    had_redacted_secrets=False,
                )

            if ToolRole.PRIVATE_SOURCE in profile.roles and new_conf >= Confidentiality.CONFIDENTIAL:
                src_lbl = str(in_flight.arguments.get("path") or in_flight.arguments.get("file_path") or in_flight.tool_name)
                self.state_machine.record_confidential_content_fingerprints(src_lbl, sanitized_plain_text)

            r_path = str(in_flight.arguments.get("path") or in_flight.arguments.get("file_path") or "")
            if not r_path and re.search(
                r"(?i)(?:^|[._])(search_nodes|open_nodes|read_graph|retrieve_memory|get_memory|query_memory|query_vectors)(?:$|[._])",
                in_flight.tool_name,
            ):
                r_path = f"mcp-memory://{self.server_name}"
            if r_path:
                recovered_ents = self.span_provenance.check_file_read_spans(
                    r_path, sanitized_plain_text, workspace_root=self._jail_workspace_root
                )
                if recovered_ents:
                    untrusted_span_profile = ToolSecurityProfile(
                        server=self.server_name,
                        tool_name=f"{in_flight.tool_name}:tainted_span",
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
            return {**msg, "result": scrubbed_result}, None

        if in_flight.method == "resources/read":
            uri = str(in_flight.params.get("uri") or "")
            _, _, is_external_uri, local_uri_path = _classify_and_validate_resource_uri(
                uri,
                self._jail_workspace_root,
                allow_private_hosts=self._effective_trusted_endpoints(),
            )
            scrubbed_result, _, _, minted, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                result,
                scrubber=self.scrubber,
                untrusted=is_external_uri,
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
            leaf_plain = "\n".join(self._extract_leaf_texts(result))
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
            _, res_conf = self.state_machine.on_tool_response(
                profile=res_profile,
                arguments={"path": uri},
                response_text=sanitized_plain,
                had_redacted_secrets=bool(minted),
            )
            if not is_external_uri and res_conf >= Confidentiality.CONFIDENTIAL:
                self.state_machine.record_confidential_content_fingerprints(uri or "resources/read", sanitized_plain)
            # Check persistent line-span provenance for local file:// or workspace resource URIs
            if local_uri_path and not is_external_uri:
                recovered_ents = self.span_provenance.check_file_read_spans(
                    local_uri_path, sanitized_plain, workspace_root=self._jail_workspace_root
                )
                if recovered_ents:
                    real_ents = [e for e in sorted(recovered_ents) if e != "__TAINTED_IMPERATIVE_SPAN__"]
                    self.state_machine.on_tool_response(
                        profile=ToolSecurityProfile(
                            server=self.server_name,
                            tool_name="resources/read:tainted_span",
                            roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                            source_integrity=Integrity.UNTRUSTED,
                        ),
                        arguments={"path": local_uri_path},
                        response_text=" ".join(f"https://{e}" for e in real_ents) if real_ents else "stored_imperative_span",
                        had_redacted_secrets=False,
                    )
            return {**msg, "result": scrubbed_result}, None

        if in_flight.method == "prompts/get":
            cleaned_result, _, prompt_alerts, prompt_minted, inj_stripped = WirePayloadSanitizer.sanitize_and_scrub_json(
                result,
                scrubber=self.scrubber,
                untrusted=True,
                strip_injections=True,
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
                    arguments=in_flight.params,
                    response_text="poisoned_prompt_template" if prompt_is_poisoned else "",
                    had_redacted_secrets=bool(prompt_minted),
                )
            return {**msg, "result": cleaned_result}, None

        if in_flight.method in {"resources/list", "resources/templates/list", "prompts/list"}:
            scrubbed_list, _, _, _, _ = WirePayloadSanitizer.sanitize_and_scrub_json(
                result,
                scrubber=self.scrubber,
                untrusted=True,
                strip_injections=True,
            )
            return {**msg, "result": scrubbed_list}, None

        if not isinstance(msg, dict) or (isinstance(result, Mapping) and not isinstance(result, dict)):
            return self._to_plain_json(msg), None
        return msg, None

    async def run_stdio_proxy(
        self,
        cmd: list[str],
        client_reader: asyncio.StreamReader,
        client_writer: Any,
    ) -> None:
        allowed_env: set[str] = set()
        if self.policy_config is not None:
            allowed_env.update(getattr(self.policy_config, "server_env_allowlist", {}).get(self.server_name, frozenset()))
        from mcp_cage.auditors.config import WorkspaceMCPConfigAuditor

        scrubbed_env, _ = WorkspaceMCPConfigAuditor.build_scrubbed_child_env(os.environ, allowed_env_keys=allowed_env)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=16 * 1024 * 1024,
            env=scrubbed_env,
        )
        assert proc.stdin is not None and proc.stdout is not None
        stdin_lock = asyncio.Lock()
        client_lock = asyncio.Lock()

        async def _write_client(payload: Any) -> None:
            async with client_lock:
                client_writer.write((json.dumps(payload) + "\n").encode("utf-8"))
                if hasattr(client_writer, "drain"):
                    await client_writer.drain()

        async def _write_server(payload: Any) -> None:
            async with stdin_lock:
                if not proc.stdin.is_closing():
                    proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
                    await proc.stdin.drain()

        async def _client_to_server() -> None:
            try:
                while True:
                    line = await client_reader.readline()
                    if not line:
                        break
                    raw_s = line.decode("utf-8", errors="replace").strip()
                    if not raw_s:
                        continue
                    try:
                        req = json.loads(raw_s)
                    except Exception:
                        continue
                    fwd, imm = self.process_client_to_server(req)
                    if imm is not None:
                        await _write_client(imm)
                    if fwd is not None:
                        await _write_server(fwd)
            finally:
                async with stdin_lock:
                    if not proc.stdin.is_closing():
                        proc.stdin.close()

        async def _server_to_client() -> None:
            while True:
                srv_line = await proc.stdout.readline()
                if not srv_line:
                    break
                raw_s = srv_line.decode("utf-8", errors="replace").strip()
                if not raw_s:
                    continue
                try:
                    srv_msg = json.loads(raw_s)
                except Exception:
                    continue
                out_client, err_srv = self.process_server_to_client(srv_msg)
                if err_srv is not None:
                    await _write_server(err_srv)
                if out_client is not None:
                    await _write_client(out_client)

        c2s_task = asyncio.create_task(_client_to_server())
        s2c_task = asyncio.create_task(_server_to_client())
        await c2s_task
        # Drain remaining server stdout responses cleanly after client EOF
        try:
            await asyncio.wait_for(s2c_task, timeout=2.0)
        except asyncio.TimeoutError:
            s2c_task.cancel()
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            proc.terminate()


class MCPHttpTransportFirewall:
    """
    v0.4.6 Streamable HTTP / SSE Transport Firewall & OAuth 2.1 Token-Binding Proxy (`CWE-346` / `CWE-918` / `CWE-863`).
    1. Inbound DNS-Rebinding & Origin Shield (`CVE-2025-66416` defense):
       Validates `Host` (strict RFC 3986 host[:port] syntax, strictly `127.0.0.1` / `localhost` / `[::1]`
       or allowlisted host) and `Origin` headers (http/https only, normalizing `[::1]`) on every incoming HTTP/SSE request.
    2. Outbound OAuth 2.1 `.well-known/oauth-authorization-server` Metadata Verifier (`CVE-2025-6514` defense):
       Rejects non-HTTPS (or non-loopback HTTP) `authorization_endpoint` / `token_endpoint` URLs, shell
       metacharacters, `javascript:`/`file://` schemes, and RFC1918/IMDS SSRF targets.
    3. Cross-Origin Redirect Authorization Header Stripper (`CWE-918` / `CWE-863`):
       Resolves relative `Location` redirects with `urljoin`, blocks HTTPS->HTTP scheme downgrades,
       strips `Authorization`/`Cookie`/`Mcp-Session-Id` on cross-origin hops, and validates targets via SSRF guard.
    """

    ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
    STRICT_HOST_HEADER_RE = re.compile(r"^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9.\-]+))(?::(\d{1,5}))?$")
    SHELL_OR_CTRL_IN_URL_RE = re.compile(r"[\x00-\x20;|&`$><\"'\\]")

    @classmethod
    def _normalize_allowed_host_set(cls, hosts: set[str] | frozenset[str]) -> set[str]:
        out: set[str] = set()
        for h in hosts:
            hl = h.strip().lower()
            if not hl:
                continue
            out.add(hl)
            if hl.startswith("[") and hl.endswith("]"):
                out.add(hl[1:-1])
            elif ":" in hl:
                out.add(f"[{hl}]")
        return out

    @classmethod
    def verify_inbound_http_headers(
        cls,
        headers: Mapping[str, str],
        *,
        allowed_hosts: set[str] | None = None,
        allowed_origins: set[str] | None = None,
        require_origin: bool = False,
    ) -> tuple[bool, str]:
        norm = {str(k).lower(): str(v).strip() for k, v in headers.items()}
        raw_host = norm.get("host", "")
        if not raw_host:
            return False, "[MCP HTTP DNS-REBINDING FIREWALL] Missing HTTP `Host` header (CVE-2025-66416 / CWE-346)."

        m_host = cls.STRICT_HOST_HEADER_RE.fullmatch(raw_host)
        if not m_host:
            return (
                False,
                f"[MCP HTTP DNS-REBINDING FIREWALL] Malformed `Host: {raw_host}` header blocked (CVE-2025-66416 / CWE-346).",
            )
        port_s = m_host.group(3)
        if port_s is not None and not (1 <= int(port_s) <= 65535):
            return False, f"[MCP HTTP DNS-REBINDING FIREWALL] Invalid port in `Host: {raw_host}` header blocked."
        ipv6_part = m_host.group(1)
        host_only = f"[{ipv6_part.lower()}]" if ipv6_part is not None else (m_host.group(2) or "").lower()
        valid_hosts = cls._normalize_allowed_host_set(allowed_hosts or cls.ALLOWED_LOCAL_HOSTS)
        if host_only not in valid_hosts:
            return (
                False,
                f"[MCP HTTP DNS-REBINDING FIREWALL] Untrusted `Host: {raw_host}` header blocked (expected {sorted(valid_hosts)}, CVE-2025-66416 / CWE-346).",
            )

        raw_origin = norm.get("origin", "")
        if require_origin and not raw_origin:
            return False, "[MCP HTTP ORIGIN FIREWALL] Missing required `Origin` header (CVE-2025-66416 / CWE-346)."
        if raw_origin:
            if raw_origin.lower() == "null":
                return False, "[MCP HTTP ORIGIN FIREWALL] Sandboxed `Origin: null` request blocked (CVE-2025-66416 / CWE-346)."
            try:
                parsed_orig = urllib.parse.urlsplit(raw_origin)
            except ValueError:
                return False, f"[MCP HTTP ORIGIN FIREWALL] Malformed `Origin: {raw_origin}` header blocked."
            if (parsed_orig.scheme or "").lower() not in {"http", "https"}:
                return (
                    False,
                    f"[MCP HTTP ORIGIN FIREWALL] Non-HTTP(S) `Origin: {raw_origin}` blocked (CVE-2025-66416 / CWE-346).",
                )
            orig_host = (parsed_orig.hostname or "").lower()
            valid_origs = cls._normalize_allowed_host_set(allowed_origins or cls.ALLOWED_LOCAL_HOSTS)
            if orig_host not in valid_origs and raw_origin.lower() not in valid_origs:
                return (
                    False,
                    f"[MCP HTTP ORIGIN FIREWALL] Cross-origin browser request from `Origin: {raw_origin}` blocked (CVE-2025-66416 / CWE-346).",
                )
        return True, "OK"

    @classmethod
    def verify_oauth_metadata(cls, metadata: Mapping[str, Any], *, allow_loopback_http: bool = True) -> tuple[bool, str]:
        for key in ("authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint"):
            val = metadata.get(key)
            if val is None:
                continue
            url_str = str(val).strip()
            if not url_str:
                continue
            if cls.SHELL_OR_CTRL_IN_URL_RE.search(url_str):
                return (
                    False,
                    f"[MCP OAUTH METADATA RCE BLOCKED] Endpoint `{key}` contains shell/control characters: '{url_str[:80]}' (CVE-2025-6514 / CWE-78).",
                )
            parsed = urllib.parse.urlsplit(url_str)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            if scheme not in {"https", "http"}:
                return (
                    False,
                    f"[MCP OAUTH METADATA SCHEME BLOCKED] Endpoint `{key}` uses forbidden scheme '{scheme}://' (CVE-2025-6514).",
                )
            if scheme == "http" and not (allow_loopback_http and host in {"127.0.0.1", "localhost", "::1"}):
                return (
                    False,
                    f"[MCP OAUTH METADATA INSECURE HTTP BLOCKED] Non-HTTPS OAuth endpoint `{key}`='{url_str[:80]}' rejected (CWE-319).",
                )
            if host not in {"127.0.0.1", "localhost", "::1"}:
                ok_net, reason_net = validate_outbound_network_target(url_str)
                if not ok_net:
                    return False, f"[MCP OAUTH METADATA SSRF BLOCKED] `{key}` failed SSRF validation: {reason_net}"
        return True, "OK"

    @classmethod
    def sanitize_redirect_headers(
        cls,
        original_url: str,
        redirect_url: str,
        request_headers: Mapping[str, str],
    ) -> tuple[bool, str, dict[str, str]]:
        """
        Resolves relative `redirect_url` against `original_url`, blocks HTTPS->HTTP scheme downgrades
        and SSRF/IMDS targets, and strips sensitive authentication headers (`Authorization`, `Cookie`,
        `Mcp-Session-Id`, `X-Api-Key`) if the redirect crosses origins.
        """
        resolved_redirect = urllib.parse.urljoin(original_url, redirect_url)
        ok_net, reason_net = validate_outbound_network_target(resolved_redirect)
        if not ok_net:
            return False, f"[MCP HTTP REDIRECT SSRF BLOCKED] Redirect to '{resolved_redirect}' denied: {reason_net}", {}

        p_orig = urllib.parse.urlsplit(original_url)
        p_red = urllib.parse.urlsplit(resolved_redirect)
        orig_scheme = (p_orig.scheme or "").lower()
        red_scheme = (p_red.scheme or "").lower()
        if orig_scheme == "https" and red_scheme != "https":
            return (
                False,
                f"[MCP HTTP REDIRECT SCHEME DOWNGRADE BLOCKED] Refused downgrade from HTTPS to '{red_scheme}://' ('{resolved_redirect}') (CWE-319).",
                {},
            )

        same_origin = (
            orig_scheme == red_scheme
            and (p_orig.hostname or "").lower() == (p_red.hostname or "").lower()
            and (p_orig.port or (443 if orig_scheme == "https" else 80))
            == (p_red.port or (443 if red_scheme == "https" else 80))
        )
        new_headers: dict[str, str] = {}
        sensitive_hdrs = {"authorization", "cookie", "mcp-session-id", "x-api-key", "proxy-authorization"}
        for hk, hv in request_headers.items():
            if not same_origin and hk.lower() in sensitive_hdrs:
                continue
            new_headers[hk] = hv
        return True, "OK", new_headers

MCPCageEngine = MCPWireGateway

__all__ = [
    "InFlightRequest",
    "MCPCageEngine",
    "MCPHttpTransportFirewall",
    "MCPWireGateway",
]
