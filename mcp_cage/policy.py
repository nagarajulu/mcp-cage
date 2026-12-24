"""
`mcp_cage.policy` — Declarative Enterprise Policy Configuration Loader
(`.mcp-cage/policy.json` / `mcp-cage.json`).

Allows enterprise AppSec teams to customize enforcement mode (`enforce` vs `shadow`),
tenant organization allowlists (`allowed_orgs`), trusted endpoint hosts
(`trusted_endpoints`), runtime endpoint re-pointing opt-in (`allow_endpoint_repoint`),
and custom tool role overrides (`custom_tool_roles`) without editing Python source.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from mcp_cage.core import (
    BidirectionalSecretScrubber,
    EnforcementMode,
    GateDecisionType,
    GateEvaluation,
    MCPCageEngine,
    SchemaLockVerifier,
    SessionTaintStateMachine,
    ToolRole,
    ToolSecurityProfile,
    ToxicFlowGraphAnalyzer,
)


NAMED_CAPABILITY_PROFILES: dict[str, dict[str, Any]] = {
    "read-only": {
        "description": "Strict read-only mode: blocks all workspace/privileged mutations and external network egress.",
        "forbid_roles": frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK}),
        "require_read_only_hint": True,
        "block_destructive_hint": True,
    },
    "local-dev": {
        "description": "Local developer workspace mode: allows confined local file reads/writes; blocks external egress & open-world tools.",
        "forbid_roles": frozenset({ToolRole.EXTERNAL_EGRESS_SINK}),
        "block_open_world_hint": True,
    },
    "web-research": {
        "description": "Read-only web research mode: permits fetching untrusted web data; blocks all local mutations and outbound messaging/POST sinks.",
        "forbid_roles": frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR}),
        "allow_untrusted_fetch_only": True,
        "block_destructive_hint": True,
    },
    "airgapped": {
        "description": "Strict offline airgapped mode: blocks all external egress sinks AND untrusted external network sources.",
        "forbid_roles": frozenset({ToolRole.EXTERNAL_EGRESS_SINK, ToolRole.UNTRUSTED_SOURCE}),
        "block_open_world_hint": True,
    },
    "ci-audit": {
        "description": "CI security auditor mode: read-only static inspection; blocks all mutations, network egress, and destructive tools.",
        "forbid_roles": frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK}),
        "block_destructive_hint": True,
        "block_open_world_hint": True,
    },
}


@dataclass(frozen=True)
class MCPCagePolicyConfig:
    """
    Declarative policy schema loadable from `.mcp-cage/policy.json` or `mcp-cage.json`.
    Supports v0.4.3/v0.4.4 `allowed_tools`, `forbidden_tools`, `capability_profile`,
    `code_shield_mode`, `hitl_fatigue_limit`, `temporal_rules`, `argument_policies`,
    `virtual_patches`, and `server_env_allowlist`.
    """

    mode: EnforcementMode = EnforcementMode.ENFORCE
    allowed_orgs: frozenset[str] = field(default_factory=frozenset)
    trusted_endpoints: frozenset[str] = field(default_factory=frozenset)
    allow_endpoint_repoint: bool = False
    financial_cap_usd: float = 50.0
    custom_tool_roles: dict[str, frozenset[ToolRole]] = field(default_factory=dict)
    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    forbidden_tools: frozenset[str] = field(default_factory=frozenset)
    capability_profile: str | None = None
    code_shield_mode: str = "warn"
    hitl_fatigue_limit: int = 5
    temporal_rules: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    argument_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    virtual_patches: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    server_env_allowlist: dict[str, frozenset[str]] = field(default_factory=dict)

    @classmethod
    def from_profile(cls, profile_name: str, *, mode: EnforcementMode = EnforcementMode.ENFORCE) -> MCPCagePolicyConfig:
        norm = profile_name.strip().lower()
        if norm not in NAMED_CAPABILITY_PROFILES:
            valid = ", ".join(sorted(NAMED_CAPABILITY_PROFILES))
            raise ValueError(f"Unknown capability profile '{profile_name}'. Valid profiles: {valid}")
        return cls(mode=mode, capability_profile=norm)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MCPCagePolicyConfig:
        raw_mode = str(data.get("mode", "enforce")).strip().lower()
        mode = EnforcementMode.SHADOW if raw_mode == "shadow" else EnforcementMode.ENFORCE

        raw_orgs = data.get("allowed_orgs") or ()
        allowed_orgs = frozenset(str(o).strip() for o in raw_orgs if str(o).strip())

        raw_endpoints = data.get("trusted_endpoints") or ()
        trusted_endpoints = frozenset(str(h).strip().lower() for h in raw_endpoints if str(h).strip())

        allow_repoint = bool(data.get("allow_endpoint_repoint", False))
        raw_fin_cap = data.get("financial_cap_usd", 50.0)
        if isinstance(raw_fin_cap, bool) or not isinstance(raw_fin_cap, (int, float)):
            raise ValueError(f"Invalid financial_cap_usd: expected finite non-negative number, got {raw_fin_cap!r}")
        fin_cap = float(raw_fin_cap)
        if not math.isfinite(fin_cap) or fin_cap < 0.0:
            raise ValueError(f"Invalid financial_cap_usd: must be finite and >= 0, got {raw_fin_cap!r}")

        custom_roles: dict[str, frozenset[ToolRole]] = {}
        raw_roles = data.get("custom_tool_roles") or {}
        if isinstance(raw_roles, Mapping):
            for fq_tool, role_names in raw_roles.items():
                parsed_roles: set[ToolRole] = set()
                if isinstance(role_names, (list, tuple, set)):
                    for r_name in role_names:
                        r_str = str(r_name).strip().upper()
                        if hasattr(ToolRole, r_str):
                            parsed_roles.add(ToolRole[r_str])
                if parsed_roles:
                    custom_roles[str(fq_tool).strip()] = frozenset(parsed_roles)

        raw_allowed = data.get("allowed_tools") or ()
        allowed_tools = frozenset(str(t).strip() for t in raw_allowed if str(t).strip())

        raw_forbidden = data.get("forbidden_tools") or ()
        forbidden_tools = frozenset(str(t).strip() for t in raw_forbidden if str(t).strip())

        raw_profile = str(data.get("capability_profile") or "").strip().lower() or None
        if raw_profile and raw_profile not in NAMED_CAPABILITY_PROFILES:
            valid = ", ".join(sorted(NAMED_CAPABILITY_PROFILES))
            raise ValueError(f"Unknown capability_profile '{raw_profile}'. Valid profiles: {valid}")

        raw_cs_mode = str(data.get("code_shield_mode", "warn")).strip().lower()
        if raw_cs_mode not in {"off", "warn", "enforce"}:
            raise ValueError(f"Invalid code_shield_mode '{raw_cs_mode}'. Expected one of: off, warn, enforce")
        code_shield_mode = raw_cs_mode

        raw_fatigue = data.get("hitl_fatigue_limit", 5)
        if isinstance(raw_fatigue, bool) or not isinstance(raw_fatigue, int):
            raise ValueError(f"Invalid hitl_fatigue_limit: expected positive integer, got {raw_fatigue!r}")
        hitl_fatigue_limit = max(1, raw_fatigue)

        raw_temporal = data.get("temporal_rules") or ()
        temporal_rules = tuple(dict(r) for r in raw_temporal if isinstance(r, Mapping))

        raw_arg_pol = data.get("argument_policies") or {}
        argument_policies: dict[str, dict[str, Any]] = {}
        if isinstance(raw_arg_pol, Mapping):
            for t_name, p_map in raw_arg_pol.items():
                if isinstance(p_map, Mapping):
                    argument_policies[str(t_name).strip()] = dict(p_map)

        raw_vpatches = data.get("virtual_patches") or ()
        virtual_patches = tuple(dict(p) for p in raw_vpatches if isinstance(p, Mapping))

        raw_env_allow = data.get("server_env_allowlist") or {}
        server_env_allowlist: dict[str, frozenset[str]] = {}
        if isinstance(raw_env_allow, Mapping):
            for s_name, env_list in raw_env_allow.items():
                if isinstance(env_list, (list, tuple, set)):
                    server_env_allowlist[str(s_name).strip()] = frozenset(str(x).strip() for x in env_list if str(x).strip())

        return cls(
            mode=mode,
            allowed_orgs=allowed_orgs,
            trusted_endpoints=trusted_endpoints,
            allow_endpoint_repoint=allow_repoint,
            financial_cap_usd=fin_cap,
            custom_tool_roles=custom_roles,
            allowed_tools=allowed_tools,
            forbidden_tools=forbidden_tools,
            capability_profile=raw_profile,
            code_shield_mode=code_shield_mode,
            hitl_fatigue_limit=hitl_fatigue_limit,
            temporal_rules=temporal_rules,
            argument_policies=argument_policies,
            virtual_patches=virtual_patches,
            server_env_allowlist=server_env_allowlist,
        )

    def evaluate_tool_access(
        self,
        tool_name: str,
        fq_name: str,
        profile: ToolSecurityProfile | None = None,
        tool_annotations: Mapping[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """
        v0.4.4 Hardening Fix 3 & Named Capability Profile Gate:
        Enforces `forbidden_tools`, default-deny `allowed_tools` (when configured, e.g. via
        `mcp-cage learn-policy`), and turn-key named `--profile` capability presets
        (`read-only`, `local-dev`, `web-research`, `airgapped`, `ci-audit`) including
        MCP 2025 tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
        """
        if self.forbidden_tools and (tool_name in self.forbidden_tools or fq_name in self.forbidden_tools):
            return (
                False,
                f"[DECLARATIVE POLICY BLOCKED] Tool `{fq_name}` is explicitly listed in `forbidden_tools`.",
            )

        if self.allowed_tools and (tool_name not in self.allowed_tools and fq_name not in self.allowed_tools):
            return (
                False,
                f"[LEAST-PRIVILEGE ALLOWLIST BLOCKED] Tool `{fq_name}` is not in policy `allowed_tools`.",
            )

        if self.capability_profile and self.capability_profile in NAMED_CAPABILITY_PROFILES:
            preset = NAMED_CAPABILITY_PROFILES[self.capability_profile]
            forbid_roles: frozenset[ToolRole] = preset.get("forbid_roles", frozenset())
            ann = tool_annotations if isinstance(tool_annotations, Mapping) else {}

            if preset.get("block_destructive_hint") and ann.get("destructiveHint") is True:
                return (
                    False,
                    f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Tool `{fq_name}` declares MCP annotation `destructiveHint=true`.",
                )
            if preset.get("require_read_only_hint") and ann.get("readOnlyHint") is False:
                return (
                    False,
                    f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Tool `{fq_name}` declares MCP annotation `readOnlyHint=false`.",
                )
            if preset.get("block_open_world_hint") and ann.get("openWorldHint") is True:
                return (
                    False,
                    f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Tool `{fq_name}` declares MCP annotation `openWorldHint=true`.",
                )

            if profile is not None:
                blocked_roles = profile.roles & forbid_roles
                if blocked_roles:
                    names = ", ".join(sorted(r.name for r in blocked_roles))
                    return (
                        False,
                        f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Tool `{fq_name}` requires forbidden role(s): {names}.",
                    )
                if preset.get("allow_untrusted_fetch_only") and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
                    # In web-research mode, allow pure read-only fetch/search tools that are also UNTRUSTED_SOURCE,
                    # but block outbound messaging/comment/upload/email sinks.
                    if ToolRole.UNTRUSTED_SOURCE not in profile.roles or re.search(
                        r"(?i)(post|send|publish|comment|email|upload|webhook|slack|issue|push|delete|create)",
                        tool_name,
                    ):
                        return (
                            False,
                            f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Outbound sink `{fq_name}` is not permitted in read-only web-research mode.",
                        )

            # Fail-closed `read-only` check: unannotated unknown/NEUTRAL tools without `readOnlyHint=true` are blocked
            if preset.get("require_read_only_hint") and ann.get("readOnlyHint") is not True:
                if profile is None or ToolRole.NEUTRAL in profile.roles:
                    return (
                        False,
                        f"[CAPABILITY PROFILE '{self.capability_profile}' BLOCKED] Tool `{fq_name}` lacks MCP annotation `readOnlyHint=true` (fail-closed on unannotated/neutral tool).",
                    )

        return True, "OK"

    @staticmethod
    def _lookup_arg_value(args: Mapping[str, Any], param_name: str) -> tuple[bool, Any]:
        if param_name in args:
            return True, args[param_name]
        for container_key in ("params", "args", "arguments", "input", "payload", "data", "body"):
            nested = args.get(container_key)
            if isinstance(nested, Mapping) and param_name in nested:
                return True, nested[param_name]
        return False, None

    def evaluate_argument_policy(self, tool_name: str, fq_name: str, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Evaluates declarative per-tool `argument_policies` AND standalone `virtual_patches`:
        `required`, `regex`, `not_regex` (str or list[str]), `allowed_values`, `max_length`,
        `min_value`, `max_value`. Merges `fq_name` + `tool_name` + `*` rules without shadowing.
        """
        merged_rules: list[tuple[str, Mapping[str, Any]]] = []
        seen_keys: set[str] = set()
        for key in (fq_name, tool_name, "*"):
            if key in seen_keys:
                continue
            seen_keys.add(key)
            pol = self.argument_policies.get(key)
            if isinstance(pol, Mapping):
                for param_name, rules in pol.items():
                    if isinstance(rules, Mapping):
                        merged_rules.append((param_name, rules))

        for vp in self.virtual_patches:
            if not isinstance(vp, Mapping):
                continue
            vp_tool = str(vp.get("tool_name") or "").strip()
            vp_param = str(vp.get("parameter") or "").strip()
            vp_rx = vp.get("enforced_not_regex") or vp.get("not_regex")
            if not vp_param or not vp_rx:
                continue
            if vp_tool in {fq_name, tool_name, "*"} or (vp_tool.startswith("<") and vp_tool.endswith(">")):
                merged_rules.append(
                    (
                        vp_param,
                        {
                            "not_regex": vp_rx,
                            "virtual_patch_cwe": vp.get("cwe_id") or vp.get("virtual_patch_cwe") or "VIRTUAL_PATCH",
                            "virtual_patch_rule": vp.get("rule_id") or "",
                        },
                    )
                )

        if not merged_rules:
            return True, "OK"

        for param_name, rules in merged_rules:
            found, val = self._lookup_arg_value(args, param_name)
            if not found or val is None or (isinstance(val, str) and not val.strip()):
                if rules.get("required"):
                    return (
                        False,
                        f"[DECLARATIVE ARGUMENT POLICY BLOCKED] Tool `{tool_name}` missing required argument `{param_name}`.",
                    )
                continue
            val_str = str(val)
            # W1-P1-1 (D2): Inspect every list/tuple element individually so `["--upload-pack=id"]`
            # cannot evade anchored `not_regex` virtual patches like `^\s*-`.
            val_candidates = (
                [str(item) for item in val] + [val_str]
                if isinstance(val, (list, tuple))
                else [val_str]
            )
            cwe_tag = str(rules.get("virtual_patch_cwe") or "POLICY")
            if "not_regex" in rules:
                raw_not_rx = rules["not_regex"]
                not_rx_list = raw_not_rx if isinstance(raw_not_rx, (list, tuple)) else [raw_not_rx]
                for rx_item in not_rx_list:
                    if rx_item and any(re.search(str(rx_item), cand) for cand in val_candidates):
                        return (
                            False,
                            f"[DECLARATIVE POLICY / VIRTUAL PATCH BLOCKED ({cwe_tag})] Tool `{tool_name}` argument `{param_name}` matched forbidden pattern `{rx_item}`.",
                        )
            if "regex" in rules:
                req_rx = str(rules["regex"])
                if isinstance(val, (list, tuple)):
                    if not val or not all(re.search(req_rx, str(item)) for item in val):
                        return (
                            False,
                            f"[DECLARATIVE ARGUMENT POLICY BLOCKED] Tool `{tool_name}` argument `{param_name}` failed required pattern `{rules['regex']}`.",
                        )
                elif not re.search(req_rx, val_str):
                    return (
                        False,
                        f"[DECLARATIVE ARGUMENT POLICY BLOCKED] Tool `{tool_name}` argument `{param_name}` failed required pattern `{rules['regex']}`.",
                    )
            if "allowed_values" in rules:
                allowed_list = list(rules["allowed_values"])
                if val not in allowed_list:
                    return (
                        False,
                        f"[DECLARATIVE ARGUMENT POLICY BLOCKED] Tool `{tool_name}` argument `{param_name}`='{val}' not in allowed values {allowed_list}.",
                    )
            if "max_length" in rules and len(val_str) > int(rules["max_length"]):
                return (
                    False,
                    f"[DECLARATIVE ARGUMENT POLICY BLOCKED] Tool `{tool_name}` argument `{param_name}` length {len(val_str)} exceeds max_length {rules['max_length']}.",
                )
            if "min_value" in rules or "max_value" in rules:
                if isinstance(val, bool):
                    return False, f"[DECLARATIVE ARGUMENT POLICY BLOCKED] `{param_name}`={val} is boolean, expected number."
                try:
                    num_val = float(val)
                except (TypeError, ValueError):
                    return False, f"[DECLARATIVE ARGUMENT POLICY BLOCKED] `{param_name}`='{val}' is non-numeric."
                if math.isnan(num_val) or math.isinf(num_val):
                    return False, f"[DECLARATIVE ARGUMENT POLICY BLOCKED] `{param_name}`={val} is non-finite."
                if "min_value" in rules and num_val < float(rules["min_value"]):
                    return False, f"[DECLARATIVE ARGUMENT POLICY BLOCKED] `{param_name}`={num_val} < min_value {rules['min_value']}."
                if "max_value" in rules and num_val > float(rules["max_value"]):
                    return False, f"[DECLARATIVE ARGUMENT POLICY BLOCKED] `{param_name}`={num_val} > max_value {rules['max_value']}."
        return True, "OK"

    @staticmethod
    def _matches_history_entry(history_entry: str, spec: str) -> bool:
        """Exact tool-name or fq_name match (never loose substring matching)."""
        h = history_entry.strip()
        s = spec.strip()
        if not h or not s:
            return False
        if h == s:
            return True
        if "." not in s and h.endswith(f".{s}"):
            return True
        if "." not in h and s.endswith(f".{h}"):
            return True
        return False

    def evaluate_temporal_rules(self, tool_name: str, fq_name: str, call_history: list[str]) -> tuple[bool, str]:
        """
        Evaluates declarative temporal call-graph invariants (`require_prior`, `forbid_after`, `max_calls`)
        against the session's prior tool call history using exact tool/fq_name matching.
        """
        if not self.temporal_rules:
            return True, "OK"
        for rule in self.temporal_rules:
            rtype = str(rule.get("type") or "").strip().lower()
            rid = str(rule.get("id") or rtype)
            target = str(rule.get("target_tool") or rule.get("forbidden_tool") or "").strip()
            if target not in {tool_name, fq_name}:
                continue

            if rtype == "require_prior":
                req_prior = str(rule.get("required_prior_tool") or "").strip()
                if req_prior and not any(self._matches_history_entry(h, req_prior) for h in call_history):
                    return (
                        False,
                        f"[TEMPORAL CALL-GRAPH INVARIANT BLOCKED ({rid})] Tool `{fq_name}` requires prior execution of `{req_prior}` in this session.",
                    )
            elif rtype == "forbid_after":
                trig = str(rule.get("trigger_tool") or "").strip()
                if trig and any(self._matches_history_entry(h, trig) for h in call_history):
                    return (
                        False,
                        f"[TEMPORAL CALL-GRAPH INVARIANT BLOCKED ({rid})] Tool `{fq_name}` is forbidden after `{trig}` was invoked in this session.",
                    )
            elif rtype == "max_calls":
                raw_limit = rule.get("max_calls")
                if raw_limit is None:
                    limit = 1
                elif isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
                    return (
                        False,
                        f"[TEMPORAL RATE-LIMIT INVARIANT BLOCKED ({rid})] Invalid max_calls={raw_limit!r} (fail-closed).",
                    )
                else:
                    limit = max(0, raw_limit)
                prior_count = sum(1 for h in call_history if self._matches_history_entry(h, target))
                if prior_count >= limit:
                    return (
                        False,
                        f"[TEMPORAL RATE-LIMIT INVARIANT BLOCKED ({rid})] Tool `{fq_name}` exceeded session call limit ({prior_count}/{limit}).",
                    )
        return True, "OK"

    @classmethod
    def load_file(cls, path: Path) -> MCPCagePolicyConfig:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, Mapping):
            raise ValueError(f"Expected JSON object in policy file {path}")
        return cls.from_dict(data)

    @classmethod
    def discover(cls, workspace_root: Path, *, state_dir: Path | None = None) -> MCPCagePolicyConfig:
        """
        Discovers `<state_dir>/policy.json`, `.mcp-cage/policy.json`, or `mcp-cage.json`
        in `workspace_root`, falling back to fail-closed zero-config defaults if absent.
        """
        candidates: list[Path] = []
        if state_dir is not None:
            candidates.append(Path(state_dir) / "policy.json")
        candidates.extend([Path(workspace_root) / ".mcp-cage" / "policy.json", Path(workspace_root) / "mcp-cage.json"])
        seen: set[Path] = set()
        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            if candidate.is_file():
                return cls.load_file(candidate)
        return cls()

    def build_engine(
        self,
        *,
        server_name: str,
        workspace_root: Path,
        state_dir: Path | None = None,
        session_id: str = "default",
    ) -> MCPCageEngine:
        resolved_state = Path(state_dir) if state_dir is not None else (Path(workspace_root) / ".mcp-cage")
        resolved_state.mkdir(parents=True, exist_ok=True)
        db_path = resolved_state / "taint.db"
        lock_path = resolved_state / "mcp-lock.json"

        sm = SessionTaintStateMachine(
            db_path=db_path,
            session_id=session_id,
            mode=self.mode,
            hitl_fatigue_limit=self.hitl_fatigue_limit,
        )
        scrubber = BidirectionalSecretScrubber(db_path=db_path)
        verifier = SchemaLockVerifier(lock_path)
        engine = MCPCageEngine(
            server_name=server_name,
            state_machine=sm,
            scrubber=scrubber,
            verifier=verifier,
            workspace_root=Path(workspace_root).resolve(),
            allowed_orgs=set(self.allowed_orgs) if self.allowed_orgs else None,
            allow_endpoint_repoint=self.allow_endpoint_repoint,
            trusted_endpoints=set(self.trusted_endpoints) if self.trusted_endpoints else None,
        )
        engine.policy_config = self  # type: ignore[attr-defined]
        return engine
