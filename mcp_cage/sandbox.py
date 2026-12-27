"""
`mcp_cage.sandbox` — P5 Automated Schema-to-Kernel OS Sandbox Compiler
(`SchemaToKernelSandboxCompiler`: macOS Seatbelt `.sb` & Linux `bubblewrap`/Landlock).
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path
from typing import Optional


class SchemaToKernelSandboxCompiler:
    """
    Compiles MCP server capability schemas / lockfiles into stratified OS kernel
    containment profiles:
      Pi_kernel = Pi_runtime_RO + Pi_secret_DENY + Pi_workspace_RW + Pi_net_EGRESS
    Supports macOS Seatbelt (`/usr/bin/sandbox-exec` SBPL) and Linux Bubblewrap (`bwrap`).
    """

    @staticmethod
    def _escape_sbpl_str(raw: str) -> str:
        """Escapes backslashes, double quotes, and control chars for safe SBPL string literals."""
        cleaned = raw.replace("\x00", "").replace("\r", "").replace("\n", "")
        return cleaned.replace("\\", "\\\\").replace('"', '\\"')

    @classmethod
    def compile_macos_seatbelt_sbpl(
        cls,
        workspace_dir: Path | str,
        extra_secret_dirs: List[Path | str] | None = None,
        allow_network: bool = False,
    ) -> str:
        ws = cls._escape_sbpl_str(os.path.realpath(str(workspace_dir)))
        home = os.path.realpath(str(Path.home()))
        secret_paths = [
            os.path.join(home, ".ssh"),
            os.path.join(home, ".aws"),
            os.path.join(home, ".kube"),
            os.path.join(home, ".gnupg"),
            os.path.join(home, ".config", "gcloud"),
        ]
        if extra_secret_dirs:
            secret_paths.extend(os.path.realpath(str(d)) for d in extra_secret_dirs)

        deny_rules = "\n".join(
            f'(deny file-read* file-write* (subpath "{cls._escape_sbpl_str(sp)}"))' for sp in secret_paths
        )
        net_rule = (
            "(allow network*)"
            if allow_network
            else "(deny network-outbound)\n(deny network-inbound)\n(deny network-bind)"
        )
        return (
            "(version 1)\n"
            "(allow default)\n"
            f"{deny_rules}\n"
            f'(deny file-read* file-write* (subpath "{ws}/.mcp-cage"))\n'
            f'(deny file-write* (subpath "{ws}/.git/hooks"))\n'
            f'(deny file-write* (literal "{ws}/.git/config"))\n'
            f'(deny file-read* file-write* (literal "{ws}/.env"))\n'
            f'(deny file-write* (literal "{ws}/.mcp.json"))\n'
            f'(deny file-write* (literal "{ws}/.cursor/mcp.json"))\n'
            f"{net_rule}\n"
        )

    @staticmethod
    def compile_linux_bwrap_args(
        workspace_dir: Path | str,
        allow_network: bool = False,
    ) -> List[str]:
        ws = os.path.realpath(str(workspace_dir))
        args = [
            "bwrap",
            "--new-session",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--cap-drop", "ALL",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/etc", "/etc",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--bind", ws, ws,
            "--tmpfs", f"{ws}/.mcp-cage",
            "--ro-bind-try", f"{ws}/.git/hooks", f"{ws}/.git/hooks",
            "--ro-bind-try", f"{ws}/.git/config", f"{ws}/.git/config",
            "--ro-bind", "/dev/null", f"{ws}/.env",
            "--die-with-parent",
        ]
        if not allow_network:
            args.append("--unshare-net")
        return args


# ============================================================================
# 7. CLI PERSONA RUNNERS (`compile-sandbox` and `bench`)
# ============================================================================

def run_compile_sandbox_cli(
    workspace: str,
    target_os: str = "auto",
    allow_network: bool = False,
    output_path: Optional[str] = None,
) -> int:
    if target_os == "auto":
        target_os = "macos" if sys.platform == "darwin" else "linux"
    if target_os == "macos":
        profile = SchemaToKernelSandboxCompiler.compile_macos_seatbelt_sbpl(
            workspace_dir=workspace,
            allow_network=allow_network,
        )
    else:
        bwrap_cmd = SchemaToKernelSandboxCompiler.compile_linux_bwrap_args(
            workspace_dir=workspace,
            allow_network=allow_network,
        )
        profile = shlex.join(bwrap_cmd) + " -- <MCP_SERVER_CMD>\n"

    if output_path:
        Path(output_path).write_text(profile)
        print(json.dumps({"status": "ok", "target_os": target_os, "output_path": output_path}, indent=2))
    else:
        print(profile)
    return 0

__all__ = [
    "SchemaToKernelSandboxCompiler",
    "run_compile_sandbox_cli",
]
