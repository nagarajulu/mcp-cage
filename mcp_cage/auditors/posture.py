"""
`mcp_cage.auditors.posture` — Offline Forensic Causal Attack-Graph Inspector
(`ForensicAuditInspector`) & Live Workspace OWASP Posture Auditor
(`WorkspaceCompliancePostureAuditor`).
"""

from __future__ import annotations

import html
import json
import re
import shlex
import sqlite3
from pathlib import Path
from typing import Any, Mapping

from mcp_cage._primitives import PACKAGE_ROOT, __version__
from mcp_cage.auditors.config import WorkspaceMCPConfigAuditor
from mcp_cage.auditors.skills import WorkspaceSkillAndRuleAuditor
from mcp_cage.lattice import SessionTaintStateMachine


class ForensicAuditInspector:
    """
    v0.4.6 Offline Forensic Causal Trace & Attack-Graph Inspector (`mcp-cage inspect-audit`).
    Verifies the cryptographic SHA-256 / HMAC-SHA256 hash chain of `.mcp-cage/audit.jsonl`
    and compiles zero-dependency forensic reports in 4 formats (`mermaid`, `markdown`, `html`, `sarif`)
    with strict HTML & Mermaid escaping against stored XSS.
    """

    @staticmethod
    def _escape_mermaid_label(raw: Any) -> str:
        text = str(raw).replace("\r", " ").replace("\n", " ")
        return (
            text.replace('"', "'")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("[", "(")
            .replace("]", ")")
        )

    @classmethod
    def inspect(cls, audit_log_path: Path | str, *, output_format: str = "markdown") -> str | dict[str, Any]:
        path = Path(audit_log_path)
        chain_verify = SessionTaintStateMachine.verify_audit_ledger(path)
        entries: list[dict[str, Any]] = []
        if path.exists():
            for ln in path.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    try:
                        entries.append(json.loads(ln))
                    except Exception:
                        pass

        total = len(entries)
        blocked = [e for e in entries if e.get("policy_decision") in {"DENY", "STEP_UP"}]
        trifectas = [e for e in entries if e.get("trifecta") is True]

        # Build Mermaid flowchart TD (with escaped node labels)
        mermaid_lines = ["flowchart TD"]
        prev_node = "START([\"🟢 Session Start (Int:TRUSTED, Conf:PUBLIC)\"])"
        for idx, e in enumerate(entries, start=1):
            seq = e.get("seq", idx)
            tool = cls._escape_mermaid_label(e.get("tool", "tool"))
            dec = cls._escape_mermaid_label(e.get("policy_decision", "ALLOW"))
            a_int = cls._escape_mermaid_label(e.get("ambient_integrity", "TRUSTED"))
            a_conf = cls._escape_mermaid_label(e.get("ambient_confidentiality", "PUBLIC"))
            icon = "🚫" if dec == "DENY" else ("⚠️" if dec == "STEP_UP" else "✅")
            node_id = f"N{idx}"
            label = f"{node_id}[\"#{seq} {icon} {tool} | {dec} (Int:{a_int}, Conf:{a_conf})\"]"
            mermaid_lines.append(f"    {prev_node} --> {label}")
            prev_node = node_id
        mermaid_str = "\n".join(mermaid_lines)

        if output_format == "mermaid":
            return mermaid_str

        if output_format == "sarif":
            results = []
            for e in blocked:
                results.append(
                    {
                        "ruleId": f"MCP_RUNTIME_{e.get('policy_decision', 'DENY')}",
                        "level": "error" if e.get("policy_decision") == "DENY" else "warning",
                        "message": {"text": str(e.get("human_summary") or e.get("tool"))},
                        "properties": {
                            "seq": e.get("seq"),
                            "tool": e.get("tool"),
                            "ambient_integrity": e.get("ambient_integrity"),
                            "ambient_confidentiality": e.get("ambient_confidentiality"),
                            "entry_hash": e.get("entry_hash"),
                        },
                    }
                )
            return {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "mcp-cage inspect-audit", "version": __version__}},
                        "results": results,
                    }
                ],
            }

        if output_format == "html":
            rows_html = "".join(
                f"<tr><td>{html.escape(str(e.get('seq', '')))}</td>"
                f"<td>{html.escape(str(e.get('ts', '')))}</td>"
                f"<td><code>{html.escape(str(e.get('tool', '')))}</code></td>"
                f"<td><strong>{html.escape(str(e.get('policy_decision', '')))}</strong></td>"
                f"<td>{html.escape(str(e.get('ambient_integrity', '')))} / {html.escape(str(e.get('ambient_confidentiality', '')))}</td>"
                f"<td>{html.escape(str(e.get('human_summary', '')))}</td>"
                f"<td><code>{html.escape(str(e.get('entry_hash', ''))[:16])}…</code></td></tr>"
                for e in entries
            )
            chain_badge = "✅ VALID SHA-256 HASH CHAIN" if chain_verify["valid"] else "❌ TAMPERED AUDIT LEDGER"
            return (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                "<title>mcp-cage Forensic Audit Report</title>"
                "<style>body{background:#0b0f19;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;}"
                "table{width:100%;border-collapse:collapse;margin-top:16px;}th,td{border:1px solid #1e293b;padding:8px 10px;text-align:left;font-size:13px;}"
                "th{background:#111827;color:#38bdf8;}pre{background:#111827;padding:14px;border-radius:8px;overflow-x:auto;}</style></head><body>"
                f"<h1>🛡️ mcp-cage v{html.escape(__version__)} Forensic Causal Trace Report</h1>"
                f"<p><strong>Ledger Integrity:</strong> {chain_badge} | <strong>Entries:</strong> {total} | "
                f"<strong>Blocked/Paused:</strong> {len(blocked)} | <strong>Lethal Trifectas:</strong> {len(trifectas)}</p>"
                f"<h2>Causal Mermaid Provenance Graph</h2><pre>{html.escape(mermaid_str)}</pre>"
                f"<h2>Cryptographic Audit Ledger</h2><table><thead><tr><th>Seq</th><th>Timestamp</th><th>Tool</th><th>Decision</th><th>Lattice (Int/Conf)</th><th>Summary</th><th>Entry Hash</th></tr></thead><tbody>{rows_html}</tbody></table>"
                "</body></html>"
            )

        # Default: Markdown
        chain_status = "VALID" if chain_verify["valid"] else f"TAMPERED ({len(chain_verify['errors'])} errors)"
        md = [
            f"# 🛡️ `mcp-cage` v{__version__} Forensic Causal Audit Report",
            f"- **Cryptographic Chain Status:** `{chain_status}` (`head={chain_verify['head_hash'][:16]}...`)",
            f"- **Total Tool Calls Evaluated:** `{total}`",
            f"- **Blocked / Step-Up Calls:** `{len(blocked)}`",
            f"- **Lethal Trifecta Triggers:** `{len(trifectas)}`",
            "",
            "## Causal Attack & Provenance Graph",
            "```mermaid",
            mermaid_str,
            "```",
        ]
        return "\n".join(md)


class WorkspaceCompliancePostureAuditor:
    """
    v0.4.4 Live Workspace Posture & OWASP MCP Top 10 / Agentic AI Top 10 Scorecard (`mcp-cage compliance-report` / `doctor`).
    Unlike static marketing tables, this inspects the user's ACTUAL workspace, IDE MCP configs,
    agent skills, lockfile, policy file, Plane B hooks, planted canaries, and tamper-evident audit ledger
    to report real `ENFORCED` / `PARTIAL` / `UNPROTECTED` status and exact remediation commands.
    """

    @classmethod
    def evaluate_workspace(
        cls,
        workspace_root: Path,
        *,
        state_dir: Path | None = None,
        discover_host: bool = False,
        home_dir: Path | None = None,
    ) -> dict[str, Any]:
        ws = Path(workspace_root).resolve()
        st = Path(state_dir).resolve() if state_dir is not None else (ws / ".mcp-cage")

        cfg_report = WorkspaceMCPConfigAuditor.discover_and_audit(
            ws, discover_host=discover_host, home_dir=home_dir
        )
        skill_report = WorkspaceSkillAndRuleAuditor.discover_and_audit(ws)

        lock_path = st / "mcp-lock.json"
        pinned_tools = 0
        if lock_path.is_file():
            try:
                lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
                if isinstance(lock_data, dict):
                    pinned_tools = sum(1 for k in lock_data if not str(k).endswith("::__raw__"))
            except Exception:
                pass

        audit_path = st / "audit.jsonl"
        audit_res = SessionTaintStateMachine.verify_audit_ledger(audit_path)

        policy_path = next((p for p in (st / "policy.json", ws / "mcp-cage.json") if p.is_file()), None)
        policy_mode = "enforce"
        policy_valid = True
        has_policy = policy_path is not None
        if policy_path is not None:
            try:
                from mcp_cage.policy import MCPCagePolicyConfig
                loaded_pol = MCPCagePolicyConfig.load_file(policy_path)
                policy_mode = loaded_pol.mode.name.lower()
            except Exception:
                policy_valid = False
                policy_mode = "invalid"

        taint_db = st / "taint.db"
        canaries_planted = 0
        if taint_db.is_file():
            try:
                conn = sqlite3.connect(str(taint_db), timeout=5.0)
                try:
                    row = conn.execute("SELECT COUNT(*) FROM canary_tripwires;").fetchone()
                    canaries_planted = int(row[0]) if row else 0
                except Exception:
                    canaries_planted = 0
                finally:
                    conn.close()
            except Exception:
                pass

        # Detect Plane B native hook presence strictly via parsed JSON hook command executables (never substring / `echo`)
        _DANGEROUS_HOOK_ENV_VARS = frozenset(
            {
                "PATH",
                "PYTHONPATH",
                "PYTHONHOME",
                "PYTHONSTARTUP",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "DYLD_INSERT_LIBRARIES",
                "DYLD_LIBRARY_PATH",
                "BASH_ENV",
                "ENV",
            }
        )

        def _is_valid_mcp_cage_hook_cmd(cmd_str: str) -> bool:
            s = cmd_str.strip()
            if not s or any(ch in s for ch in (";", "|", "&", ">", "<", "`", "$(", "\n", "\r")):
                return False
            try:
                toks = shlex.split(s)
            except ValueError:
                toks = s.split()
            # Skip benign leading env assignments (`FOO=bar`) or `env`, but reject loader/PATH hijacks (R3-P0-1)
            idx = 0
            while idx < len(toks) and (toks[idx] == "env" or ("=" in toks[idx] and not toks[idx].startswith("-"))):
                if "=" in toks[idx]:
                    var_name = toks[idx].split("=", 1)[0].strip().upper()
                    if var_name in _DANGEROUS_HOOK_ENV_VARS:
                        return False
                idx += 1
            toks = toks[idx:]
            if len(toks) < 2:
                return False
            exe = toks[0]
            if not WorkspaceMCPConfigAuditor._is_trusted_wrapper_executable(exe):
                return False
            exe_name = Path(exe).name.lower()
            if exe_name in {"mcp-cage", "mcp-cage.exe", "mcp-cage.cmd", "mcp-cage.bat", "mcp_cage"}:
                return toks[1] == "hook"
            if re.match(r"^(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.exe)?$", exe_name):
                if len(toks) >= 4 and toks[1] == "-m" and toks[2] in {"mcp_cage", "mcp_cage.cli", "mcp_cage.__main__"} and toks[3] == "hook":
                    return True
                if len(toks) >= 3 and toks[2] == "hook" and not WorkspaceMCPConfigAuditor.RELATIVE_OR_TMP_EXEC_RE.search(toks[1]):
                    try:
                        sc_res = Path(toks[1]).resolve()
                        pkg_dir = PACKAGE_ROOT
                        if sc_res in {
                            (pkg_dir / "__main__.py").resolve(),
                            (pkg_dir / "cli_runner.py").resolve(),
                            (pkg_dir / "cli.py").resolve(),
                            (pkg_dir.parent / "mcp_cage_cli.py").resolve(),
                        }:
                            return True
                    except Exception:
                        pass
            return False

        def _has_mcp_cage_hook_cmd(node: Any) -> bool:
            if isinstance(node, Mapping):
                cmd_val = node.get("command")
                if isinstance(cmd_val, str) and _is_valid_mcp_cage_hook_cmd(cmd_val):
                    return True
                return any(_has_mcp_cage_hook_cmd(v) for v in node.values())
            if isinstance(node, list):
                return any(_has_mcp_cage_hook_cmd(x) for x in node)
            return False

        hook_files_present: list[str] = []
        for rel in (".claude/settings.json", ".cursor/hooks.json", ".gemini/settings.json"):
            hp = ws / rel
            if hp.is_file():
                try:
                    parsed_hook = WorkspaceMCPConfigAuditor._loads_jsonc(hp.read_text(encoding="utf-8-sig"))
                    if isinstance(parsed_hook, Mapping) and isinstance(parsed_hook.get("hooks"), (Mapping, list)):
                        if _has_mcp_cage_hook_cmd(parsed_hook["hooks"]):
                            hook_files_present.append(rel)
                except Exception:
                    pass

        malformed_config_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") == "MALFORMED_MCP_CONFIG")
        unwrapped_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") == "UNWRAPPED_MCP_SERVER")
        plaintext_secret_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") == "PLAINTEXT_ENV_SECRET")
        rce_or_typo_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") in {"CURXECUTE_RCE_COMMAND", "MCP_SUPPLY_CHAIN_TYPOSQUAT", "MALFORMED_MCP_CONFIG"})
        skill_crit_high = skill_report["summary"].get("CRITICAL", 0) + skill_report["summary"].get("HIGH", 0)
        configs_found = len(cfg_report["audited_files"])

        controls: list[dict[str, str]] = [
            {
                "id": "MCP01 / ASI03",
                "control": "Secret & Token Exposure Control (Config + Subprocess Env Jail + Vault)",
                "status": "UNPROTECTED" if (plaintext_secret_count > 0 or malformed_config_count > 0) else ("ENFORCED" if (configs_found > 0 and unwrapped_count == 0) else "PARTIAL"),
                "evidence": f"plaintext_config_secrets={plaintext_secret_count}, unwrapped_servers={unwrapped_count}, malformed_configs={malformed_config_count}",
                "remediation": "Fix malformed configs, replace hardcoded secrets with ${ENV_VAR}, and run `mcp-cage protect`." if (plaintext_secret_count or unwrapped_count or malformed_config_count) else "Active.",
            },
            {
                "id": "MCP02 / ASI02",
                "control": "Least-Privilege Tool & Capability Enforcement (Plane A Wire + Policy)",
                "status": "UNPROTECTED" if (not policy_valid or malformed_config_count > 0) else ("ENFORCED" if (configs_found > 0 and unwrapped_count == 0 and policy_mode == "enforce") else ("PARTIAL" if has_policy or configs_found == 0 else "UNPROTECTED")),
                "evidence": f"audited_configs={configs_found}, unwrapped_servers={unwrapped_count}, policy_file={bool(has_policy)} ({policy_mode}), policy_valid={policy_valid}",
                "remediation": "Fix invalid policy/config JSON or run `mcp-cage protect --profile local-dev` in enforce mode." if (not policy_valid or malformed_config_count > 0 or unwrapped_count > 0) else "Active.",
            },
            {
                "id": "MCP03 / ASI01",
                "control": "Tool Poisoning, Rug-Pull Pinning & Indirect Prompt Injection Defense",
                "status": "ENFORCED" if (pinned_tools > 0 and skill_crit_high == 0) else ("PARTIAL" if skill_crit_high == 0 else "UNPROTECTED"),
                "evidence": f"pinned_tools={pinned_tools}, skill_rule_crit_high={skill_crit_high}",
                "remediation": "Resolve `mcp-cage audit-skills` findings and wrap servers so `mcp-lock.json` pins tool schemas." if (pinned_tools == 0 or skill_crit_high > 0) else "Active.",
            },
            {
                "id": "MCP04 / ASI04",
                "control": "Supply-Chain Integrity (CurXecute RCE & Package Typosquatting)",
                "status": "UNPROTECTED" if rce_or_typo_count > 0 else ("ENFORCED" if (configs_found > 0 and unwrapped_count == 0) else "PARTIAL"),
                "evidence": f"audited_configs={configs_found}, curxecute_or_typosquat_findings={rce_or_typo_count}",
                "remediation": "Fix CRITICAL findings reported by `mcp-cage audit-config`." if rce_or_typo_count > 0 else ("Wrap MCP configs with `mcp-cage protect`." if configs_found == 0 or unwrapped_count > 0 else "Clean."),
            },
            {
                "id": "MCP05 / ASI05",
                "control": "Command / Path / SQL Execution Containment Across Plane B Native Hooks",
                "status": "ENFORCED" if hook_files_present else "PARTIAL",
                "evidence": f"plane_b_hook_configs={hook_files_present}",
                "remediation": "Configure Plane B lifecycle hooks (`mcp-cage hook <claude|cursor|gemini|agy|codex>`) in `.claude/settings.json` or `.cursor/hooks.json`." if not hook_files_present else "Active.",
            },
            {
                "id": "MCP08 / ASI09",
                "control": "Tamper-Evident Audit Ledger & Active Canary Detection",
                "status": "ENFORCED" if (audit_path.is_file() and audit_res["valid"] and audit_res["entries_checked"] > 0 and canaries_planted > 0) else ("UNPROTECTED" if (audit_path.is_file() and not audit_res["valid"]) else "PARTIAL"),
                "evidence": f"audit_entries={audit_res['entries_checked']}, chain_valid={audit_res['valid']}, canaries_planted={canaries_planted}",
                "remediation": "Run `mcp-cage plant-canaries` and verify `.mcp-cage/audit.jsonl` with `mcp-cage verify-audit`." if (canaries_planted == 0 or not audit_path.is_file() or audit_res["entries_checked"] == 0) else "Active.",
            },
        ]

        summary = {"ENFORCED": 0, "PARTIAL": 0, "UNPROTECTED": 0}
        for c in controls:
            summary[c["status"]] += 1

        return {
            "mcp_cage_version": __version__,
            "workspace": str(ws),
            "state_dir": str(st),
            "summary": summary,
            "controls": controls,
            "config_audit_summary": cfg_report["summary"],
            "skill_audit_summary": skill_report["summary"],
            "audit_ledger_valid": audit_res["valid"],
        }

    @classmethod
    def render_markdown(cls, report: Mapping[str, Any]) -> str:
        s = report["summary"]
        lines = [
            f"# `mcp-cage` Live Workspace Security Posture & OWASP Compliance Report (`v{report['mcp_cage_version']}`)",
            "",
            f"- **Workspace:** `{report['workspace']}`",
            f"- **Scorecard:** **{s['ENFORCED']} ENFORCED** | **{s['PARTIAL']} PARTIAL** | **{s['UNPROTECTED']} UNPROTECTED**",
            "",
            "| Framework ID | Control | Live Status | Evidence | Next Action |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for c in report["controls"]:
            lines.append(
                f"| `{c['id']}` | {c['control']} | **{c['status']}** | `{c['evidence']}` | {c['remediation']} |"
            )
        return "\n".join(lines) + "\n"

__all__ = [
    "ForensicAuditInspector",
    "WorkspaceCompliancePostureAuditor",
]
