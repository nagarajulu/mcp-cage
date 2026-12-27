"""
Backward-compatible facade for `mcp_cage.core` (prefer importing from domain submodules
such as `mcp_cage.lattice`, `mcp_cage.vault`, `mcp_cage.guards`, `mcp_cage.schema`,
`mcp_cage.wire`, `mcp_cage.hooks`, `mcp_cage.sandbox`, `mcp_cage.auditors`, or `mcp_cage`).
"""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

__version__ = "0.5.0"

from mcp_cage._primitives import (
    AUTHORITY_LEXICON,
    BASE64_EXFIL_LABEL_RE,
    CANONICAL_HEX_DIGEST_RE,
    CANONICAL_PREFIXED_API_ID_RE,
    CANONICAL_ULID_RE,
    CANONICAL_UUID_RE,
    Confidentiality,
    DeclassificationAction,
    ENGLISH_BIGRAMS,
    EnforcementMode,
    GateDecisionType,
    GateEvaluation,
    HEX_EXFIL_LABEL_RE,
    INJECTION_MARKERS,
    Integrity,
    PACKAGE_ROOT,
    REMOTE_PIPE_EXEC_RE,
    SENSITIVE_BAIT_LEXICON,
    SourceTaintResolver,
    StateTuple,
    ToolRole,
    ToolSecurityProfile,
    UNTRUSTED_ENTITY_EMAIL_RE,
    UNTRUSTED_ENTITY_URL_RE,
    _PooledSQLiteConn,
    _enforce_secure_posix_perms,
    _harden_sqlite_sidecar_perms,
    _stat_inode_key,
    bigram_transition_plausibility,
    extract_untrusted_sink_entities,
    is_covert_exfil_identifier,
    iterative_fixed_point_unquote,
    shannon_entropy,
)
from mcp_cage.auditors.config import (
    ConfigAuditFinding,
    WorkspaceMCPConfigAuditor,
)
from mcp_cage.auditors.posture import (
    ForensicAuditInspector,
    WorkspaceCompliancePostureAuditor,
)
from mcp_cage.auditors.prober import LiveMCPServerProber
from mcp_cage.auditors.skills import (
    SkillAuditFinding,
    WorkspaceSkillAndRuleAuditor,
)
from mcp_cage.auditors.source import (
    AutomatedPolicyAndPatchCompiler,
    MCPServerSourceAuditor,
    ServerSourceAuditFinding,
)
from mcp_cage.cli import (
    main,
    run_secbench_cli,
)
from mcp_cage.guards import (
    CLOUD_METADATA_HOSTS,
    DANGEROUS_NO_SLASH_URI_RE,
    DANGEROUS_URI_SCHEMES,
    DNS_CMD_HOST_RE,
    DNS_CMD_START_RE,
    LOCAL_DIR_ONLY_KEYS,
    LOOPBACK_HOSTNAMES,
    MCP_CAGE_INTERNAL_PATH_RE,
    NON_GLOBAL_EXTRA_NETWORKS,
    POSIX_CMD_SUBST_RE,
    PROTECTED_DOTFILE_WRITE_PATTERNS,
    REBINDING_OR_INTERNAL_SUFFIXES,
    SCHEME_REL_URL_RE,
    StandardArgGuards,
    URL_IN_TEXT_RE,
    WORKSPACE_PATH_KEYS,
    _classify_and_validate_resource_uri,
    _collect_workspace_paths,
    _has_explicit_octal_or_hex_ipv4,
    _is_high_entropy_exfil_subdomain,
    _normalize_host_token,
    _parse_ipv4_flexible,
    _validate_single_host_or_ip,
    cli_flag_injection_guard,
    endpoint_repoint_guard,
    is_safe_workspace_path,
    make_endpoint_repoint_guard,
    make_ssrf_and_dns_guard,
    make_workspace_path_guard,
    mqtt_topic_wildcard_guard,
    path_command_substitution_guard,
    sql_safety_guard,
    url_path_segment_guard,
    validate_outbound_network_target,
)
from mcp_cage.hooks import (
    _build_native_hook_profile,
    handle_cli_hook,
)
from mcp_cage.lattice import (
    CausalStateProgressGovernor,
    PUBLIC_DOC_PATTERNS,
    PersistentLineSpanProvenance,
    SENSITIVE_FILE_PATTERNS,
    SessionTaintStateMachine,
    filesystem_read_taint_resolver,
    github_issue_taint_resolver,
)
from mcp_cage.sandbox import (
    SchemaToKernelSandboxCompiler,
    run_compile_sandbox_cli,
)
from mcp_cage.schema import (
    DEFAULT_AUDIT_CATALOG,
    SchemaLockVerifier,
    ToxicFlowFinding,
    ToxicFlowGraphAnalyzer,
    WireDIFCCanonicalizer,
)
from mcp_cage.vault import (
    BidirectionalSecretScrubber,
    DestinationBoundFPEVault,
    GeneratedCodeSecurityShield,
    WirePayloadSanitizer,
)
from mcp_cage.wire import (
    InFlightRequest,
    MCPCageEngine,
    MCPHttpTransportFirewall,
    MCPWireGateway,
)

__all__ = [
    "__version__",
    "AUTHORITY_LEXICON",
    "AutomatedPolicyAndPatchCompiler",
    "BASE64_EXFIL_LABEL_RE",
    "BidirectionalSecretScrubber",
    "CANONICAL_HEX_DIGEST_RE",
    "CANONICAL_PREFIXED_API_ID_RE",
    "CANONICAL_ULID_RE",
    "CANONICAL_UUID_RE",
    "CLOUD_METADATA_HOSTS",
    "CausalStateProgressGovernor",
    "Confidentiality",
    "ConfigAuditFinding",
    "DANGEROUS_NO_SLASH_URI_RE",
    "DANGEROUS_URI_SCHEMES",
    "DEFAULT_AUDIT_CATALOG",
    "DNS_CMD_HOST_RE",
    "DNS_CMD_START_RE",
    "DeclassificationAction",
    "DestinationBoundFPEVault",
    "ENGLISH_BIGRAMS",
    "EnforcementMode",
    "ForensicAuditInspector",
    "GateDecisionType",
    "GateEvaluation",
    "GeneratedCodeSecurityShield",
    "HEX_EXFIL_LABEL_RE",
    "InFlightRequest",
    "Integrity",
    "LOCAL_DIR_ONLY_KEYS",
    "LOOPBACK_HOSTNAMES",
    "LiveMCPServerProber",
    "MCPCageEngine",
    "MCPHttpTransportFirewall",
    "MCPServerSourceAuditor",
    "MCPWireGateway",
    "MCP_CAGE_INTERNAL_PATH_RE",
    "NON_GLOBAL_EXTRA_NETWORKS",
    "POSIX_CMD_SUBST_RE",
    "PROTECTED_DOTFILE_WRITE_PATTERNS",
    "PUBLIC_DOC_PATTERNS",
    "PersistentLineSpanProvenance",
    "REBINDING_OR_INTERNAL_SUFFIXES",
    "SCHEME_REL_URL_RE",
    "SENSITIVE_BAIT_LEXICON",
    "SENSITIVE_FILE_PATTERNS",
    "SchemaLockVerifier",
    "SchemaToKernelSandboxCompiler",
    "ServerSourceAuditFinding",
    "SessionTaintStateMachine",
    "SkillAuditFinding",
    "SourceTaintResolver",
    "StandardArgGuards",
    "StateTuple",
    "ToolRole",
    "ToolSecurityProfile",
    "ToxicFlowFinding",
    "ToxicFlowGraphAnalyzer",
    "UNTRUSTED_ENTITY_EMAIL_RE",
    "UNTRUSTED_ENTITY_URL_RE",
    "URL_IN_TEXT_RE",
    "WORKSPACE_PATH_KEYS",
    "WireDIFCCanonicalizer",
    "WirePayloadSanitizer",
    "WorkspaceCompliancePostureAuditor",
    "WorkspaceMCPConfigAuditor",
    "WorkspaceSkillAndRuleAuditor",
    "bigram_transition_plausibility",
    "cli_flag_injection_guard",
    "endpoint_repoint_guard",
    "extract_untrusted_sink_entities",
    "filesystem_read_taint_resolver",
    "github_issue_taint_resolver",
    "handle_cli_hook",
    "is_covert_exfil_identifier",
    "is_safe_workspace_path",
    "iterative_fixed_point_unquote",
    "main",
    "make_endpoint_repoint_guard",
    "make_ssrf_and_dns_guard",
    "make_workspace_path_guard",
    "mqtt_topic_wildcard_guard",
    "path_command_substitution_guard",
    "run_compile_sandbox_cli",
    "run_secbench_cli",
    "shannon_entropy",
    "sql_safety_guard",
    "url_path_segment_guard",
    "validate_outbound_network_target",
]

if __name__ == "__main__":
    raise SystemExit(main())
