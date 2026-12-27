"""
`mcp_cage.surfaces` — Runtime Enforcement Surfaces:
  - Plane A: `MCPWireGateway` / `MCPCageEngine` (JSON-RPC stdio/HTTP proxy reference monitor)
  - Plane B: `handle_cli_hook` (PreToolUse / PostToolUse / UserPromptSubmit coding-agent hook)
  - Plane C: `WorkspaceMCPConfigAuditor` (`CurXecute` / `MCPoison` config scanner)
  - Plane D: `SchemaToKernelSandboxCompiler` (macOS Seatbelt `.sb` & Linux `bubblewrap` compiler)
"""

from __future__ import annotations

from mcp_cage.auditors.config import ConfigAuditFinding, WorkspaceMCPConfigAuditor
from mcp_cage.auditors.posture import ForensicAuditInspector, WorkspaceCompliancePostureAuditor
from mcp_cage.auditors.prober import LiveMCPServerProber
from mcp_cage.auditors.skills import SkillAuditFinding, WorkspaceSkillAndRuleAuditor
from mcp_cage.auditors.source import (
    AutomatedPolicyAndPatchCompiler,
    MCPServerSourceAuditor,
    ServerSourceAuditFinding,
)
from mcp_cage.hooks import handle_cli_hook
from mcp_cage.sandbox import SchemaToKernelSandboxCompiler
from mcp_cage.wire import (
    InFlightRequest,
    MCPCageEngine,
    MCPHttpTransportFirewall,
    MCPWireGateway,
)

__all__ = [
    "AutomatedPolicyAndPatchCompiler",
    "ConfigAuditFinding",
    "ForensicAuditInspector",
    "InFlightRequest",
    "LiveMCPServerProber",
    "MCPCageEngine",
    "MCPHttpTransportFirewall",
    "MCPServerSourceAuditor",
    "MCPWireGateway",
    "SchemaToKernelSandboxCompiler",
    "ServerSourceAuditFinding",
    "SkillAuditFinding",
    "WorkspaceCompliancePostureAuditor",
    "WorkspaceMCPConfigAuditor",
    "WorkspaceSkillAndRuleAuditor",
    "handle_cli_hook",
]
