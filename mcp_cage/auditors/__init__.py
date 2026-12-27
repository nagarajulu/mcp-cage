"""
`mcp_cage.auditors` — Static/Dynamic Auditors, Live Prober, Forensics & Posture Subpackage.
Uses PEP 562 lazy attribute lookup so importing a leaf auditor (`config`, `skills`) never loads
unrelated heavyweight scanners (`source`, `prober`, `posture`).
"""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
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
}

__all__ = sorted(_LAZY_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    return getattr(mod, attr_name)


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
