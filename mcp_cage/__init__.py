"""
`mcp_cage` — Deterministic Dual-Plane Reference Monitor & Wire-DIFC Security Firewall
for Model Context Protocol (MCP) Servers and Autonomous Coding Agents.

Uses PEP 562 lazy attribute loading (`__getattr__` / `__dir__`) so importing a focused
submodule (e.g., `mcp_cage.guards`, `mcp_cage.hooks`, `mcp_cage.cli`) never eagerly
loads heavyweight static auditors or unrelated layers.
"""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "__version__": ("mcp_cage._primitives", "__version__"),
    # L0: _primitives
    "AUTHORITY_LEXICON": ("mcp_cage._primitives", "AUTHORITY_LEXICON"),
    "BASE64_EXFIL_LABEL_RE": ("mcp_cage._primitives", "BASE64_EXFIL_LABEL_RE"),
    "CANONICAL_UUID_RE": ("mcp_cage._primitives", "CANONICAL_UUID_RE"),
    "Confidentiality": ("mcp_cage._primitives", "Confidentiality"),
    "DeclassificationAction": ("mcp_cage._primitives", "DeclassificationAction"),
    "ENGLISH_BIGRAMS": ("mcp_cage._primitives", "ENGLISH_BIGRAMS"),
    "EnforcementMode": ("mcp_cage._primitives", "EnforcementMode"),
    "GateDecisionType": ("mcp_cage._primitives", "GateDecisionType"),
    "GateEvaluation": ("mcp_cage._primitives", "GateEvaluation"),
    "HEX_EXFIL_LABEL_RE": ("mcp_cage._primitives", "HEX_EXFIL_LABEL_RE"),
    "Integrity": ("mcp_cage._primitives", "Integrity"),
    "SENSITIVE_BAIT_LEXICON": ("mcp_cage._primitives", "SENSITIVE_BAIT_LEXICON"),
    "SourceTaintResolver": ("mcp_cage._primitives", "SourceTaintResolver"),
    "StateTuple": ("mcp_cage._primitives", "StateTuple"),
    "ToolRole": ("mcp_cage._primitives", "ToolRole"),
    "ToolSecurityProfile": ("mcp_cage._primitives", "ToolSecurityProfile"),
    "UNTRUSTED_ENTITY_EMAIL_RE": ("mcp_cage._primitives", "UNTRUSTED_ENTITY_EMAIL_RE"),
    "UNTRUSTED_ENTITY_URL_RE": ("mcp_cage._primitives", "UNTRUSTED_ENTITY_URL_RE"),
    "bigram_transition_plausibility": ("mcp_cage._primitives", "bigram_transition_plausibility"),
    "extract_untrusted_sink_entities": ("mcp_cage._primitives", "extract_untrusted_sink_entities"),
    "is_covert_exfil_identifier": ("mcp_cage._primitives", "is_covert_exfil_identifier"),
    "iterative_fixed_point_unquote": ("mcp_cage._primitives", "iterative_fixed_point_unquote"),
    "shannon_entropy": ("mcp_cage._primitives", "shannon_entropy"),
    # L1: guards
    "CLOUD_METADATA_HOSTS": ("mcp_cage.guards", "CLOUD_METADATA_HOSTS"),
    "DANGEROUS_URI_SCHEMES": ("mcp_cage.guards", "DANGEROUS_URI_SCHEMES"),
    "DNS_CMD_HOST_RE": ("mcp_cage.guards", "DNS_CMD_HOST_RE"),
    "LOCAL_DIR_ONLY_KEYS": ("mcp_cage.guards", "LOCAL_DIR_ONLY_KEYS"),
    "LOOPBACK_HOSTNAMES": ("mcp_cage.guards", "LOOPBACK_HOSTNAMES"),
    "POSIX_CMD_SUBST_RE": ("mcp_cage.guards", "POSIX_CMD_SUBST_RE"),
    "PROTECTED_DOTFILE_WRITE_PATTERNS": ("mcp_cage.guards", "PROTECTED_DOTFILE_WRITE_PATTERNS"),
    "StandardArgGuards": ("mcp_cage.guards", "StandardArgGuards"),
    "URL_IN_TEXT_RE": ("mcp_cage.guards", "URL_IN_TEXT_RE"),
    "WORKSPACE_PATH_KEYS": ("mcp_cage.guards", "WORKSPACE_PATH_KEYS"),
    "cli_flag_injection_guard": ("mcp_cage.guards", "cli_flag_injection_guard"),
    "endpoint_repoint_guard": ("mcp_cage.guards", "endpoint_repoint_guard"),
    "is_safe_workspace_path": ("mcp_cage.guards", "is_safe_workspace_path"),
    "make_endpoint_repoint_guard": ("mcp_cage.guards", "make_endpoint_repoint_guard"),
    "make_ssrf_and_dns_guard": ("mcp_cage.guards", "make_ssrf_and_dns_guard"),
    "make_workspace_path_guard": ("mcp_cage.guards", "make_workspace_path_guard"),
    "mqtt_topic_wildcard_guard": ("mcp_cage.guards", "mqtt_topic_wildcard_guard"),
    "path_command_substitution_guard": ("mcp_cage.guards", "path_command_substitution_guard"),
    "sql_safety_guard": ("mcp_cage.guards", "sql_safety_guard"),
    "url_path_segment_guard": ("mcp_cage.guards", "url_path_segment_guard"),
    "validate_outbound_network_target": ("mcp_cage.guards", "validate_outbound_network_target"),
    # L2: vault
    "BidirectionalSecretScrubber": ("mcp_cage.vault", "BidirectionalSecretScrubber"),
    "DestinationBoundFPEVault": ("mcp_cage.vault", "DestinationBoundFPEVault"),
    "GeneratedCodeSecurityShield": ("mcp_cage.vault", "GeneratedCodeSecurityShield"),
    "WirePayloadSanitizer": ("mcp_cage.vault", "WirePayloadSanitizer"),
    # L2: lattice
    "CausalStateProgressGovernor": ("mcp_cage.lattice", "CausalStateProgressGovernor"),
    "PUBLIC_DOC_PATTERNS": ("mcp_cage.lattice", "PUBLIC_DOC_PATTERNS"),
    "PersistentLineSpanProvenance": ("mcp_cage.lattice", "PersistentLineSpanProvenance"),
    "SENSITIVE_FILE_PATTERNS": ("mcp_cage.lattice", "SENSITIVE_FILE_PATTERNS"),
    "SessionTaintStateMachine": ("mcp_cage.lattice", "SessionTaintStateMachine"),
    "filesystem_read_taint_resolver": ("mcp_cage.lattice", "filesystem_read_taint_resolver"),
    "github_issue_taint_resolver": ("mcp_cage.lattice", "github_issue_taint_resolver"),
    # L3: schema, policy, sandbox
    "DEFAULT_AUDIT_CATALOG": ("mcp_cage.schema", "DEFAULT_AUDIT_CATALOG"),
    "SchemaLockVerifier": ("mcp_cage.schema", "SchemaLockVerifier"),
    "ToxicFlowFinding": ("mcp_cage.schema", "ToxicFlowFinding"),
    "ToxicFlowGraphAnalyzer": ("mcp_cage.schema", "ToxicFlowGraphAnalyzer"),
    "WireDIFCCanonicalizer": ("mcp_cage.schema", "WireDIFCCanonicalizer"),
    "MCPCagePolicyConfig": ("mcp_cage.policy", "MCPCagePolicyConfig"),
    "NAMED_CAPABILITY_PROFILES": ("mcp_cage.policy", "NAMED_CAPABILITY_PROFILES"),
    "SchemaToKernelSandboxCompiler": ("mcp_cage.sandbox", "SchemaToKernelSandboxCompiler"),
    "run_compile_sandbox_cli": ("mcp_cage.sandbox", "run_compile_sandbox_cli"),
    # L4: auditors, wire, hooks
    "ConfigAuditFinding": ("mcp_cage.auditors.config", "ConfigAuditFinding"),
    "WorkspaceMCPConfigAuditor": ("mcp_cage.auditors.config", "WorkspaceMCPConfigAuditor"),
    "SkillAuditFinding": ("mcp_cage.auditors.skills", "SkillAuditFinding"),
    "WorkspaceSkillAndRuleAuditor": ("mcp_cage.auditors.skills", "WorkspaceSkillAndRuleAuditor"),
    "ServerSourceAuditFinding": ("mcp_cage.auditors.source", "ServerSourceAuditFinding"),
    "MCPServerSourceAuditor": ("mcp_cage.auditors.source", "MCPServerSourceAuditor"),
    "AutomatedPolicyAndPatchCompiler": ("mcp_cage.auditors.source", "AutomatedPolicyAndPatchCompiler"),
    "LiveMCPServerProber": ("mcp_cage.auditors.prober", "LiveMCPServerProber"),
    "ForensicAuditInspector": ("mcp_cage.auditors.posture", "ForensicAuditInspector"),
    "WorkspaceCompliancePostureAuditor": ("mcp_cage.auditors.posture", "WorkspaceCompliancePostureAuditor"),
    "InFlightRequest": ("mcp_cage.wire", "InFlightRequest"),
    "MCPCageEngine": ("mcp_cage.wire", "MCPCageEngine"),
    "MCPHttpTransportFirewall": ("mcp_cage.wire", "MCPHttpTransportFirewall"),
    "MCPWireGateway": ("mcp_cage.wire", "MCPWireGateway"),
    "handle_cli_hook": ("mcp_cage.hooks", "handle_cli_hook"),
    # L5: cli
    "main": ("mcp_cage.cli", "main"),
    "run_secbench_cli": ("mcp_cage.cli", "run_secbench_cli"),
}

__all__ = sorted(_LAZY_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
